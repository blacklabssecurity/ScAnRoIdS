#!/usr/bin/env python3
"""
Project: ScAnRoIdS Red Team Orchestrator
Module: core/dashboard.py
Purpose: Authenticated LAN viewing API, live events and contained artifact downloads.
"""

from datetime import datetime, timezone
from functools import wraps
import ipaddress
import json
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
import secrets
import shlex
import threading
import time
from flask import (
    Flask,
    Response,
    abort,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    stream_with_context,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from core.database import connect, init_db
from config import TACTICAL_SUGGESTIONS, UDP_SUGGESTIONS


def artifact_path(ctx, relative):
    path = (ctx.base_path / relative).resolve()
    if not path.is_relative_to(ctx.base_path.resolve()):
        return None
    parts = path.relative_to(ctx.base_path.resolve()).parts
    if not parts or parts[0] not in ("artifacts", "targets", "pcap", "logs"):
        return None
    if (
        path.name.startswith(".")
        or path.suffix in (".db", ".sqlite3")
        or path.name.startswith("session.db")
    ):
        return None
    return path if path.is_file() else None


def _suggestion(row):
    if row["state"] != "open":
        # An unanswered probe is not proof of an open service. Offer verification
        # only; do not suggest service/version scripts against uncertain results.
        return shlex.join(
            [
                "nmap",
                "-Pn",
                "-n",
                "-sU"
                if row["protocol"] == "udp"
                else "-sY"
                if row["protocol"] == "sctp"
                else "-sT",
                *(["-6"] if ":" in row["ip"] else []),
                "-p",
                str(row["port"]),
                "--reason",
                row["ip"],
            ]
        )
    flags = (
        UDP_SUGGESTIONS
        if row["protocol"] == "udp"
        else TACTICAL_SUGGESTIONS
        if row["protocol"] == "tcp"
        else {}
    ).get(row["port"])
    if not flags:
        return ""
    return shlex.join(
        [
            "nmap",
            "-Pn",
            "-n",
            "-vv",
            "-sU" if row["protocol"] == "udp" else "-sT",
            *(["-6"] if ":" in row["ip"] else []),
            "-sV",
            "-p",
            str(row["port"]),
            *shlex.split(flags),
            row["ip"],
        ]
    )


def recorded_routes(ctx, live_targets):
    """Read saved kernel route samples without consulting current network state."""
    latest = {}
    addresses = [ipaddress.ip_address(target) for target in live_targets]
    for report_path in ctx.dirs["artifacts"].glob("*_capture.json"):
        if not report_path.name.startswith(("discovery_", "audit_")):
            continue
        relative = report_path.relative_to(ctx.base_path).as_posix()
        try:
            if not artifact_path(ctx, relative) or report_path.stat().st_size > 2_000_000:
                continue
            report = json.loads(report_path.read_text())
        except (OSError, ValueError):
            continue
        if not isinstance(report, dict) or not isinstance(report.get("routes"), list):
            continue
        started = report.get("started")
        if not isinstance(started, str) or not isinstance(report.get("targets"), list):
            continue
        for route in report["routes"]:
            if not isinstance(route, dict) or route.get("status") != "known":
                continue
            scope = route.get("target")
            if not isinstance(scope, str) or scope not in report["targets"]:
                continue
            try:
                network = ipaddress.ip_network(scope, strict=False)
                source = ipaddress.ip_address(route.get("source"))
                gateway = ipaddress.ip_address(route["gateway"]) if route.get("gateway") else None
            except ValueError:
                continue
            if source.version != network.version or (
                gateway and gateway.version != network.version
            ):
                continue
            targets = [str(address) for address in addresses if address in network]
            if not targets:
                continue
            key = str(network)
            if key not in latest or started > latest[key]["recorded_at"]:
                latest[key] = dict(
                    interface=route.get("interface"),
                    source=str(source),
                    gateway=str(gateway) if gateway else None,
                    scope=scope,
                    sampled="/" in scope,
                    targets=sorted(targets, key=ipaddress.ip_address),
                    recorded_at=started,
                    artifact=relative,
                )
    retained = {}
    scopes = sorted(map(ipaddress.ip_network, latest), key=lambda scope: scope.prefixlen)
    for scope in scopes:
        route = latest[str(scope)]
        parent = next(
            (
                candidate
                for parent_scope, candidate in reversed(retained.items())
                if parent_scope.version == scope.version and scope.subnet_of(parent_scope)
            ),
            None,
        )
        path_fields = ("source", "gateway", "interface")
        if parent and all(route[field] == parent[field] for field in path_fields):
            continue
        retained[scope] = route

    # Assign each live IP to the most specific visible card. A host-specific
    # route remains distinct when it disagrees with the containing subnet sample.
    assigned = set()
    for route in reversed(retained.values()):
        route["targets"] = [target for target in route["targets"] if target not in assigned]
        assigned.update(route["targets"])
    return [retained[scope] for scope in sorted(retained, key=str) if retained[scope]["targets"]]


def topology(ctx):
    """Only Nmap traceroute provides edges. Discovered hosts are separately identified."""
    with connect(ctx.db_path) as conn:
        observations = [
            json.loads(r[0]) for r in conn.execute("SELECT records FROM imports ORDER BY imported")
        ]
        hosts = [dict(r) for r in conn.execute("SELECT ip,os,hops FROM hosts WHERE state='up'")]
    nodes = {h["ip"]: dict(id=h["ip"], kind="target", os=h["os"], hops=h["hops"]) for h in hosts}
    live_targets = set(nodes)
    edges = set()
    for records in observations:
        for host in records:
            if host["ip"] not in live_targets:
                continue
            previous, previous_ttl = None, None
            for hop in sorted(host.get("trace", []), key=lambda h: int(h.get("ttl", 0))):
                address = hop.get("ipaddr")
                ttl = int(hop.get("ttl", 0))
                if not address:
                    previous, previous_ttl = None, None
                    continue
                nodes.setdefault(address, dict(id=address, kind="hop", os="Unknown", hops=ttl))
                if previous and previous_ttl + 1 == ttl:
                    edges.add((previous, address))
                previous, previous_ttl = address, ttl
    return dict(
        nodes=list(nodes.values()),
        edges=[dict(source=a, target=b) for a, b in sorted(edges)],
        routes=recorded_routes(ctx, live_targets),
    )


def snapshot(ctx):
    with connect(ctx.db_path) as conn:
        meta = dict(conn.execute("SELECT * FROM session_info WHERE id=1").fetchone())
        hosts = [dict(r) for r in conn.execute("SELECT * FROM hosts ORDER BY ip")]
        results = [
            dict(r)
            for r in conn.execute("""SELECT s.* FROM scan_results s JOIN hosts h
                ON h.ip=s.ip WHERE s.state IN ('open','open|filtered','filtered','unfiltered') AND h.state='up' ORDER BY s.ip,s.port,s.protocol""")
        ]
        jobs = [dict(r) for r in conn.execute("SELECT * FROM jobs ORDER BY started DESC LIMIT 500")]
        imports = [
            dict(r)
            for r in conn.execute(
                "SELECT digest,source,imported FROM imports ORDER BY imported DESC"
            )
        ]
    for row in results:
        row["suggestion"] = _suggestion(row)
    active = False
    for job in jobs:
        if job["status"] == "running" and job["heartbeat"]:
            age = (
                datetime.now(timezone.utc) - datetime.fromisoformat(job["heartbeat"])
            ).total_seconds()
            active |= age < 15
    artifacts = []
    for directory in ctx.dirs.values():
        for path in directory.rglob("*"):
            relative = path.relative_to(ctx.base_path).as_posix()
            safe = artifact_path(ctx, relative)
            if safe:
                artifacts.append(dict(path=relative, size=safe.stat().st_size))
            if len(artifacts) >= 5000:
                break
    from modules.analysis import analysis_status
    from core.zombies import candidate_rows, validation_history

    with connect(ctx.db_path) as conn:
        reports = []
        for row in conn.execute(
            "SELECT data FROM specialized_reports WHERE kind='firewalk' ORDER BY created DESC,id DESC LIMIT 20"
        ):
            try:
                reports.append(json.loads(row["data"]))
            except ValueError:
                continue

    return dict(
        zombie_candidates=candidate_rows(ctx),
        zombie_history=validation_history(ctx),
        firewalk_reports=reports,
        analysis=analysis_status(),
        confirmed_open=sum(row["state"] == "open" for row in results),
        uncertain=sum(row["state"] != "open" for row in results),
        meta=meta,
        hosts=hosts,
        results=results,
        jobs=jobs,
        imports=imports,
        active=active,
        artifacts=sorted(artifacts, key=lambda f: f["path"]),
    )


def create_app(ctx, password=None, secure_cookie=False):
    ctx.db_path = init_db(ctx)
    app = Flask(__name__, template_folder="../web/templates", static_folder="../web/static")
    app.secret_key = secrets.token_bytes(32)
    stopping = threading.Event()
    app.extensions["viewer_stopping"] = stopping
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=secure_cookie,
        MAX_CONTENT_LENGTH=16384,
        PERMANENT_SESSION_LIFETIME=28800,
    )
    app.config["PASSWORD_HASH"] = generate_password_hash(password or secrets.token_urlsafe(24))
    attempts = {}
    attempts_lock = threading.Lock()

    def protected(function):
        @wraps(function)
        def wrapped(*args, **kwargs):
            if not session.get("viewer"):
                if request.path.startswith("/api/") or request.path.startswith("/files/"):
                    abort(401)
                return redirect(url_for("login"))
            return function(*args, **kwargs)

        return wrapped

    @app.after_request
    def headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        )
        return response

    @app.route("/login", methods=["GET", "POST"])
    def login():
        error = None
        session.setdefault("csrf", secrets.token_hex(24))
        if request.method == "POST":
            if not secrets.compare_digest(
                request.form.get("csrf", "").encode(), session["csrf"].encode()
            ):
                abort(400)
            address = request.remote_addr or "unknown"
            with attempts_lock:
                cutoff = time.monotonic() - 60
                for key in list(attempts):
                    attempts[key] = [t for t in attempts[key] if t > cutoff]
                    if not attempts[key]:
                        del attempts[key]
                history = attempts.get(address, [])
                if len(history) >= 10:
                    abort(429)
                attempts.setdefault(address, []).append(time.monotonic())
            valid = check_password_hash(
                app.config["PASSWORD_HASH"], request.form.get("password", "")
            )
            if request.form.get("username") == "operator" and valid:
                session.clear()
                session.update(viewer=True, csrf=secrets.token_hex(24))
                session.permanent = True
                with attempts_lock:
                    attempts.pop(address, None)
                return redirect(url_for("index"))
            error = "Invalid credentials"
        return render_template("login.html", error=error, csrf=session["csrf"])

    @app.post("/logout")
    @protected
    def logout():
        if not secrets.compare_digest(
            request.form.get("csrf", "").encode(), session.get("csrf", "").encode()
        ):
            abort(400)
        session.clear()
        return redirect(url_for("login"))

    @app.get("/")
    @protected
    def index():
        return render_template(
            "dashboard.html",
            customer=ctx.customer,
            csrf=session["csrf"],
            session_name=ctx.session_name,
        )

    @app.get("/evidence/<job_id>")
    @protected
    def job_evidence(job_id):
        with connect(ctx.db_path) as conn:
            job = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
            saved = conn.execute(
                "SELECT data FROM job_evidence WHERE job_id=?", (job_id,)
            ).fetchone()
        if job is None:
            abort(404)
        evidence = json.loads(saved["data"]) if saved else None
        files = [["Job output", job["log"]]]
        if evidence:
            files.extend(evidence["artifacts"])
        files = [(label, path) for label, path in files if artifact_path(ctx, path)]
        return render_template("evidence.html", job=job, evidence=evidence, files=files)

    @app.get("/api/state")
    @protected
    def state():
        return jsonify(snapshot(ctx))

    @app.get("/api/topology")
    @protected
    def topology_data():
        return jsonify(topology(ctx))

    @app.get("/api/events")
    @protected
    def events():
        try:
            cursor = max(
                0,
                int(request.headers.get("Last-Event-ID") or request.args.get("after", "0")),
            )
        except ValueError:
            abort(400)

        @stream_with_context
        def stream():
            nonlocal cursor
            end = time.monotonic() + 20
            while not stopping.is_set() and time.monotonic() < end:
                with connect(ctx.db_path) as conn:
                    rows = conn.execute(
                        "SELECT * FROM events WHERE id>? ORDER BY id LIMIT 100",
                        (cursor,),
                    ).fetchall()
                for row in rows:
                    cursor = row["id"]
                    yield f"id: {cursor}\ndata: {json.dumps(dict(row))}\n\n"
                if not rows:
                    yield "retry: 1000\nevent: heartbeat\ndata: {}\n\n"
                    stopping.wait(1)

        return Response(stream(), mimetype="text/event-stream", headers={"X-Accel-Buffering": "no"})

    @app.get("/gallery")
    @protected
    def gallery():
        screenshots = [
            f
            for f in snapshot(ctx)["artifacts"]
            if Path(f["path"]).suffix.lower() in (".png", ".jpg", ".jpeg", ".webp")
        ]
        return render_template("gallery.html", screenshots=screenshots, customer=ctx.customer)

    @app.get("/images/<path:relative>")
    @protected
    def images(relative):
        path = artifact_path(ctx, relative)
        if path is None or path.suffix.lower() not in (
            ".png",
            ".jpg",
            ".jpeg",
            ".webp",
        ):
            abort(404)
        return send_file(path)

    @app.get("/files/<path:relative>")
    @protected
    def files(relative):
        path = artifact_path(ctx, relative)
        if path is None:
            abort(404)
        return send_file(path, as_attachment=True, download_name=path.name)

    return app


class DashboardServer:
    def __init__(self, server, thread, app, handler, channels):
        self.server = server
        self.thread = thread
        self.app = app
        self.handler = handler
        self.channels = channels
        self.effective_port = server.effective_port

    def close(self):
        from waitress.wasyncore import close_all

        self.app.extensions["viewer_stopping"].set()
        try:
            self.server.task_dispatcher.shutdown()
        finally:
            close_all(self.channels)
            self.thread.join(timeout=2)
            logging.getLogger("waitress").removeHandler(self.handler)
            self.app.logger.removeHandler(self.handler)
            self.handler.close()


def start_dashboard(
    ctx, host="127.0.0.1", port=8888, password=None, threads=32, *, secure_cookie=False
):
    """Waitress serves multiple LAN viewers; terminal owns the server lifetime."""
    from waitress import create_server

    app = create_app(ctx, password, secure_cookie=secure_cookie)
    handler = RotatingFileHandler(
        ctx.dirs["logs"] / "dashboard.log", maxBytes=5 * 1024 * 1024, backupCount=3
    )
    proxy = (
        {"trusted_proxy": "127.0.0.1", "trusted_proxy_headers": {"x-forwarded-for"}}
        if secure_cookie and host == "127.0.0.1"
        else {}
    )
    channels = {}
    try:
        server = create_server(app, host=host, port=port, threads=threads, map=channels, **proxy)
    except Exception:
        handler.close()
        raise
    app.logger.addHandler(handler)
    logging.getLogger("waitress").addHandler(handler)
    thread = threading.Thread(target=server.run, name="dashboard", daemon=True)
    thread.start()
    return DashboardServer(server, thread, app, handler, channels)


"""
INPUT: Session context, viewer credentials and persisted scan/event records.
OUTPUT: Viewing-only HTTP interface; no routes can launch, stop or modify scan jobs.
"""
