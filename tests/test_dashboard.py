"""
Project: ScAnRoIdS Red Team Orchestrator
Module: tests/test_dashboard.py
Purpose: Verify authenticated viewing, artifact containment, streaming and topology evidence.
"""

from datetime import datetime, timedelta, timezone
import re
import json
import sys
import pytest
from core.dashboard import create_app, topology
from core.database import connect, event, now
from core.parser import import_scan
from core.runner import run_command


def login(client, password="test-password"):
    response = client.get("/login")
    csrf = re.search(rb'name="csrf" value="([^"]+)"', response.data)[1].decode()
    return client.post("/login", data={"username": "operator", "password": password, "csrf": csrf})


@pytest.fixture
def app(ctx):
    application = create_app(ctx, "test-password")
    application.config["TESTING"] = True
    return application


def test_anonymous_viewer_cannot_read_session(app):
    client = app.test_client()
    assert client.get("/").status_code == 302
    for path in ("/api/state", "/api/topology", "/api/events", "/files/logs/evidence.log"):
        assert client.get(path).status_code == 401


def test_csrf_and_credentials_are_required(app):
    client = app.test_client()
    assert (
        client.post(
            "/login", data={"username": "operator", "password": "test-password"}
        ).status_code
        == 400
    )
    assert b"Invalid credentials" in login(client, "wrong").data
    assert login(client).status_code == 302
    assert client.get("/api/state").status_code == 200


def test_authenticated_api_shows_host_only_inventory_and_specific_tactical_commands(
    app, ctx, fixture_xml
):
    import_scan(fixture_xml, ctx)
    client = app.test_client()
    login(client)
    data = client.get("/api/state").json
    assert len(data["hosts"]) == 3 and len(data["results"]) == 5
    ssh = next(r for r in data["results"] if r["ip"] == "192.0.2.10" and r["port"] == 22)
    snmp = next(r for r in data["results"] if r["protocol"] == "udp")
    assert "ssh-hostkey" in ssh["suggestion"] and "-p 22" in ssh["suggestion"]
    assert "-sU" in snmp["suggestion"] and "snmp-info" in snmp["suggestion"]
    assert not data["active"]


def test_proxy_cookies_are_secure_and_sessions_expire_on_restart(ctx):
    first = create_app(ctx, "test-password", secure_cookie=True)
    client = first.test_client()
    response = login(client)
    cookie = client.get_cookie("session")
    assert cookie is not None and cookie.secure and cookie.http_only
    assert "Secure" in response.headers["Set-Cookie"]

    restarted = create_app(ctx, "new-password", secure_cookie=True).test_client()
    restarted.set_cookie("session", cookie.value, secure=True)
    assert restarted.get("/api/state", base_url="https://localhost").status_code == 401


def test_idle_event_stream_sends_browser_visible_heartbeat(app):
    client = app.test_client()
    login(client)
    response = client.get("/api/events?after=999999", buffered=False)
    try:
        assert b"event: heartbeat" in next(iter(response.response))
    finally:
        response.close()


def test_files_are_authenticated_and_contained(app, ctx, tmp_path):
    path = ctx.dirs["logs"] / "evidence.log"
    path.write_text("evidence")
    outside = tmp_path / "outside.txt"
    outside.write_text("private")
    (ctx.dirs["artifacts"] / "escape.txt").symlink_to(outside)
    client = app.test_client()
    login(client)
    assert client.get("/files/logs/evidence.log").data == b"evidence"
    assert client.get("/files/artifacts/escape.txt").status_code == 404
    assert client.get("/files/artifacts/session.db").status_code == 404
    assert client.get("/files/../session.json").status_code == 404
    assert client.get("/files/.viewer-secret").status_code == 404


def test_dashboard_exposes_no_scan_control_routes(app):
    client = app.test_client()
    login(client)
    for path in ("/api/start", "/api/stop", "/api/scan", "/api/state"):
        assert client.post(path, json={"command": "nmap"}).status_code in (404, 405)


def test_run_evidence_is_authenticated_and_links_only_contained_files(app, ctx, tmp_path):
    raw = ctx.dirs["artifacts"] / "example.xml"
    raw.write_text("<nmaprun/>")
    outside = tmp_path / "outside.txt"
    outside.write_text("private")
    (ctx.dirs["artifacts"] / "escape.txt").symlink_to(outside)
    result = run_command(
        ctx,
        [sys.executable, "-c", "print('synthetic')"],
        evidence={
            "scan": "65",
            "profile": "Domain / DNS Discovery",
            "targets": ["192.0.2.10"],
            "artifacts": [
                ["Nmap XML", "artifacts/example.xml"],
                ["Escape", "artifacts/escape.txt"],
            ],
        },
    )
    client = app.test_client()
    path = f"/evidence/{result['id']}"
    assert client.get(path).status_code == 302
    login(client)
    response = client.get(path)
    assert response.status_code == 200
    assert b"Scan 65" in response.data and b"192.0.2.10" in response.data
    assert b"/files/artifacts/example.xml" in response.data
    assert b"escape.txt" not in response.data
    assert client.get("/evidence/unknown").status_code == 404


def test_event_stream_replays_by_id(app, ctx):
    event(ctx.db_path, "first event")
    event(ctx.db_path, "second event")
    client = app.test_client()
    login(client)
    response = client.get("/api/events?after=1", buffered=False)
    chunk = next(iter(response.response)).decode()
    assert "second event" in chunk and "first event" not in chunk
    response.close()


def test_audit_output_replays_after_discovery_cursor(app, ctx):
    event(ctx.db_path, "Discovery finished")
    with connect(ctx.db_path) as conn:
        cursor = conn.execute("SELECT MAX(id) FROM events").fetchone()[0]
    run_command(
        ctx,
        [sys.executable, "-c", "print('controlled audit stdout')"],
        phase="2 / audit",
        tool="test",
    )
    client = app.test_client()
    login(client)
    response = client.get("/api/events", headers={"Last-Event-ID": str(cursor)}, buffered=False)
    try:
        chunks = iter(response.response)
        assert b"Discovery finished" not in next(chunks)
        assert b"controlled audit stdout" in next(chunks)
    finally:
        response.close()


def test_gallery_shows_saved_screenshots_only_to_authenticated_viewers(app, ctx):
    screenshots = ctx.dirs["artifacts"] / "screenshots"
    screenshots.mkdir()
    (screenshots / "saved.png").write_bytes(b"synthetic screenshot")
    client = app.test_client()
    assert client.get("/gallery").status_code == 302
    login(client)
    assert b"saved.png" in client.get("/gallery").data


def test_topology_requires_traceroute_not_ttl_guesses(ctx, fixture_xml):
    import_scan(fixture_xml, ctx)
    data = topology(ctx)
    assert data["edges"] == [{"source": "192.0.2.1", "target": "192.0.2.10"}]
    assert any(n["id"] == "2001:db8::10" and n["hops"] is None for n in data["nodes"])
    assert not any(e["target"] == "2001:db8::10" for e in data["edges"])


def test_topology_separates_live_targets_and_recorded_next_hops(ctx):
    with connect(ctx.db_path) as conn:
        conn.executemany(
            "INSERT INTO hosts (ip,state,ttl) VALUES (?,?,?)",
            [(f"192.0.2.{idx}", "up" if 1 <= idx <= 35 else "down", 63) for idx in range(256)],
        )
    report = ctx.dirs["artifacts"] / "discovery_example_capture.json"
    report.write_text(
        json.dumps(
            {
                "started": "2026-12-06T00:00:00+00:00",
                "targets": ["192.0.2.0/24"],
                "routes": [
                    {
                        "target": "192.0.2.0/24",
                        "source": "198.51.100.5",
                        "gateway": "198.51.100.1",
                        "status": "known",
                    },
                    {
                        "target": "192.0.2.1",
                        "source": "198.51.100.5",
                        "gateway": "198.51.100.2",
                        "status": "known",
                    },
                ],
            }
        )
    )
    data = topology(ctx)
    assert len(data["nodes"]) == 35
    assert all(node["hops"] is None for node in data["nodes"])
    assert all(node["id"] != "192.0.2.0" for node in data["nodes"])
    assert data["edges"] == []
    (route,) = data["routes"]
    assert route["sampled"] and route["gateway"] == "198.51.100.1"
    assert route["targets"] == [f"192.0.2.{idx}" for idx in range(1, 36)]


def test_topology_consolidates_audits_and_retains_route_changes(ctx):
    with connect(ctx.db_path) as conn:
        conn.executemany(
            "INSERT INTO hosts (ip,state) VALUES (?,'up')",
            [(f"192.0.2.{index}",) for index in range(1, 4)],
        )

    def save(name, scope, gateway, time):
        path = ctx.dirs["artifacts"] / f"{name}_capture.json"
        path.write_text(
            json.dumps(
                {
                    "started": time,
                    "targets": [scope],
                    "routes": [
                        {
                            "target": scope,
                            "source": "198.51.100.5",
                            "gateway": gateway,
                            "interface": "eth0",
                            "status": "known",
                        }
                    ],
                }
            )
        )

    save("discovery_demo", "192.0.2.0/24", "198.51.100.1", "2026-12-06T00:00:00Z")
    save("audit_one", "192.0.2.1", "198.51.100.1", "2026-12-06T00:01:00Z")
    save("audit_two", "192.0.2.2", "198.51.100.1", "2026-12-06T00:01:00Z")
    assert len(topology(ctx)["routes"]) == 1

    save("audit_switch", "192.0.2.2", "198.51.100.2", "2026-12-06T00:02:00Z")
    subnet, changed = topology(ctx)["routes"]
    assert subnet["targets"] == ["192.0.2.1", "192.0.2.3"]
    assert changed["targets"] == ["192.0.2.2"]
    assert changed["gateway"] == "198.51.100.2"

    save("audit_restored", "192.0.2.2", "198.51.100.1", "2026-12-06T00:03:00Z")
    (subnet,) = topology(ctx)["routes"]
    assert subnet["targets"] == ["192.0.2.1", "192.0.2.2", "192.0.2.3"]


def test_stale_heartbeat_is_not_active(app, ctx):
    old = (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat()
    with connect(ctx.db_path) as conn:
        conn.execute(
            "INSERT INTO jobs VALUES (?,?,?,?,?,?,?,?,?,?)",
            ("old", "nmap", "1", "nmap", "running", now(), None, None, "logs/old.log", old),
        )
    client = app.test_client()
    login(client)
    assert client.get("/api/state").json["active"] is False
    with connect(ctx.db_path) as conn:
        conn.execute("UPDATE jobs SET heartbeat=?", (now(),))
    assert client.get("/api/state").json["active"] is True


def test_artifact_and_service_text_is_not_injected_into_html(app, ctx, tmp_path):
    # API payloads are rendered as textContent in the viewer; templates escape labels.
    (ctx.dirs["artifacts"] / "<img onerror=alert(1)>.txt").write_text("fixture")
    client = app.test_client()
    login(client)
    html = client.get("/").data
    assert b"<img onerror=" not in html
    assert client.get("/api/state").status_code == 200
    assert b"script-src 'self'" in client.get("/").headers["Content-Security-Policy"].encode()


def test_logout_requires_post_and_token(app):
    client = app.test_client()
    login(client)
    assert client.get("/logout").status_code == 405
    assert client.post("/logout", data={}).status_code == 400
    with client.session_transaction() as session:
        token = session["csrf"]
    assert client.post("/logout", data={"csrf": token}).status_code == 302
    assert client.get("/api/state").status_code == 401


"""
INPUT: Flask test clients and synthetic session evidence.
OUTPUT: Viewer authentication, containment and observation-accuracy regression checks.
"""
