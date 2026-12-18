#!/usr/bin/env python3
"""
Project: ScAnRoIdS Red Team Orchestrator
Module: core/parser.py
Purpose: Normalize Nmap XML/GNMAP, retain observations and export reproducible target lists.
"""

import hashlib
import ipaddress
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET
from core.database import connect, init_db, now, update_dc_tags, upsert_service


def number(value):
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def os_guess(name, ttl):
    if name and name != "Unknown":
        return name
    if ttl is None or ttl <= 0 or ttl > 255:
        return "Unknown"
    # TTL is an observation, not a reliable OS fingerprint. The label remains
    # explicitly uncertain and does not determine measured network distance.
    if ttl <= 64:
        return "Linux/Unix/IoT (TTL estimate)"
    if ttl <= 128:
        return "Windows (TTL estimate)"
    return "Network device/Unix (TTL estimate)"


def incremental_ipid(value):
    """Accept native and NSE classifications, including NSE punctuation/debug text.

    Nmap ipidseq returns 'Incremental!'; a substring match would incorrectly
    accept 'Broken incremental!', which is a different sequence classification.
    """
    return (
        re.fullmatch(r"incremental!?(?:\s+\[used port \d+\])?", value.strip(), re.IGNORECASE)
        is not None
    )


def service_slug(value):
    return re.sub(r"[^A-Za-z0-9_-]", "_", value or "unknown")[:80] or "unknown"


def numeric_ports(expression):
    """Expand an XML numeric port list, rejecting malformed/out-of-range values."""
    ports = set()
    for term in expression.split(","):
        bounds = term.split("-")
        if len(bounds) > 2 or not all(v.isdigit() for v in bounds):
            raise ValueError("Invalid numeric port list in Nmap XML")
        start, end = int(bounds[0]), int(bounds[-1])
        if not 1 <= start <= end <= 65535:
            raise ValueError("Out-of-range port in Nmap XML")
        ports.update(range(start, end + 1))
    return ports


def grouped_ports(root, host):
    """Recover exact XML extraports where IDs are explicit or uniquely determined.

    Never guess a port ID from an aggregate count or from no-response alone.
    Closed summaries can stay compact; they are not port-interest observations.
    """
    found = []
    scans = {
        scan.get("protocol"): numeric_ports(scan.get("services"))
        for scan in root.findall("scaninfo")
        if scan.get("services") and scan.get("protocol") in ("tcp", "udp", "sctp")
    }
    assigned = {proto: set() for proto in scans}
    for port in host.findall("ports/port"):
        if port.get("protocol") in assigned:
            value = number(port.get("portid"))
            if value is not None and 1 <= value <= 65535:
                assigned[port.get("protocol")].add(value)
    unresolved = []
    for group in host.findall("ports/extraports"):
        state = group.get("state", "unknown")
        reasons = group.findall("extrareasons")
        explicit = False
        for reason in reasons:
            proto = reason.get("proto")
            if reason.get("ports") and proto in ("tcp", "udp", "sctp"):
                ports = numeric_ports(reason.get("ports"))
                assigned.setdefault(proto, set()).update(ports)
                if state in ("open", "open|filtered", "filtered", "unfiltered"):
                    found.extend(
                        (proto, port, state, reason.get("reason", "")) for port in sorted(ports)
                    )
                explicit = True
        if not explicit:
            unresolved.append(group)
    # A single remaining group in a single-transport scan has an exact
    # complement. Multiple anonymous groups cannot be assigned safely.
    if len(unresolved) == 1 and len(scans) == 1:
        group = unresolved[0]
        proto = next(iter(scans))
        ports = scans[proto] - assigned[proto]
        count = number(group.get("count"))
        reason = group.find("extrareasons")
        if count == len(ports) and group.get("state") in (
            "open",
            "open|filtered",
            "filtered",
            "unfiltered",
        ):
            found.extend(
                (
                    proto,
                    port,
                    group.get("state"),
                    reason.get("reason", "") if reason is not None else "",
                )
                for port in sorted(ports)
            )
    return found


def xml_records(path):
    """Parse complete XML before committing. MAC addresses never become scan targets."""
    root = ET.parse(path).getroot()
    if root.tag != "nmaprun":
        raise ValueError("Not an Nmap XML document")
    records = []
    for host in root.findall("host"):
        address = next(
            (
                a.get("addr")
                for a in host.findall("address")
                if a.get("addrtype") in ("ipv4", "ipv6")
            ),
            None,
        )
        if not address:
            continue
        address = str(ipaddress.ip_address(address))
        status = host.find("status")
        state = status.get("state", "unknown") if status is not None else "unknown"
        ttl = number(status.get("reason_ttl")) if status is not None else None
        if ttl == 0:
            ttl = None
        matches = host.findall("os/osmatch")
        best = max(matches, key=lambda m: number(m.get("accuracy")) or 0) if matches else None
        name = best.get("name") if best is not None else None
        distance = host.find("distance")
        # Measured Nmap distance only; observed TTL is not a measured hop count.
        hops = number(distance.get("value")) if distance is not None else None
        record = dict(
            ip=address,
            state=state,
            os=os_guess(name, ttl),
            ttl=ttl,
            hops=hops,
            hostnames=[n.get("name") for n in host.findall("hostnames/hostname") if n.get("name")],
            services=[],
            zombies=[],
            trace=[dict(h.attrib) for h in host.findall("trace/hop")],
        )
        for port in host.findall("ports/port"):
            pnum, proto = number(port.get("portid")), port.get("protocol")
            if pnum is None or not 1 <= pnum <= 65535 or proto not in ("tcp", "udp", "sctp"):
                continue
            pstate = port.find("state")
            if pstate is None:
                continue
            svc = port.find("service")
            service = svc.get("name", "unknown") if svc is not None else "unknown"
            pttl = number(pstate.get("reason_ttl")) or ttl
            record["services"].append(
                dict(
                    ip=address,
                    os=record["os"],
                    port=pnum,
                    protocol=proto,
                    state=pstate.get("state", "unknown"),
                    service=service,
                    reason=pstate.get("reason", ""),
                    ttl=pttl,
                    hops=hops,
                    product=svc.get("product", "") if svc is not None else "",
                    version=svc.get("version", "") if svc is not None else "",
                    scripts=[
                        dict(id=s.get("id", ""), output=s.get("output", ""))
                        for s in port.findall("script")
                    ],
                    service_link=f"{service_slug(service)}_{pnum}_{proto}/hosts_all.txt",
                )
            )
        known = {(service["protocol"], service["port"]) for service in record["services"]}
        for proto, port, state, reason in grouped_ports(root, host):
            if (proto, port) in known:
                continue
            record["services"].append(
                dict(
                    ip=address,
                    os=record["os"],
                    port=port,
                    protocol=proto,
                    state=state,
                    service="unknown",
                    reason=reason,
                    ttl=None,
                    hops=hops,
                    product="",
                    version="",
                    scripts=[],
                    service_link=f"unknown_{port}_{proto}/hosts_all.txt",
                )
            )
        sequence = host.find("ipidsequence")
        candidates = [sequence.get("class", "")] if sequence is not None else []
        candidates += [
            s.get("output", "")
            for s in host.findall("hostscript/script")
            if s.get("id") == "ipidseq"
        ]
        record["zombies"] = [s for s in candidates if incremental_ipid(s)]
        record["host_scripts"] = [
            dict(id=s.get("id", ""), output=s.get("output", ""))
            for s in host.findall("hostscript/script")
        ]
        record["ipid"] = []
        scripts = [s for s in record["host_scripts"] if s["id"] == "ipidseq"]
        for evidence in scripts:
            output = evidence["output"]
            port_match = re.search(
                r"(?:ipidseq\.)?probeport=(\d+)", root.get("args", "")
            ) or re.search(r"\[used port (\d+)\]", output)
            if port_match:
                probe = int(port_match[1])
            else:
                ports = [
                    s
                    for s in record["services"]
                    if s["protocol"] == "tcp" and s["state"] in ("open", "closed")
                ]
                ports.sort(key=lambda s: (s["state"] != "open", s["port"]))
                probe = ports[0]["port"] if ports else None
            port_state = next(
                (
                    s["state"]
                    for s in record["services"]
                    if s["protocol"] == "tcp" and s["port"] == probe
                ),
                None,
            )
            record["ipid"].append(
                dict(
                    classification=output,
                    incremental=incremental_ipid(output),
                    probe_port=probe,
                    port_state=port_state,
                    method="ipidseq",
                )
            )
        if not scripts and sequence is not None:
            output = sequence.get("class", "")
            record["ipid"].append(
                dict(
                    classification=output,
                    incremental=incremental_ipid(output),
                    probe_port=None,
                    port_state=None,
                    method="nmap-os",
                )
            )
        records.append(record)
    return records


def gnmap_records(path):
    """GNMAP has less evidence: missing OS/TTL/scripts remain explicitly unknown."""
    hosts = {}
    for line in Path(path).read_text(errors="replace").splitlines():
        match = re.search(r"^Host: (\S+) \((.*?)\)", line)
        if not match:
            continue
        ip = str(ipaddress.ip_address(match[1]))
        item = hosts.setdefault(
            ip,
            dict(
                ip=ip,
                state="unknown",
                os="Unknown",
                ttl=None,
                hops=None,
                hostnames=[],
                services=[],
                zombies=[],
                trace=[],
            ),
        )
        if match[2] and match[2] not in item["hostnames"]:
            item["hostnames"].append(match[2])
        status = re.search(r"Status: (\S+)", line)
        if status:
            item["state"] = status[1].lower()
        ports = re.search(r"Ports: (.*?)(?:\t|$)", line)
        if not ports:
            continue
        item["state"] = "up"
        for entry in ports[1].split(", "):
            fields = entry.split("/")
            if len(fields) < 7:
                continue
            port, state, proto, _, service, _, product = fields[:7]
            if (
                not port.isdigit()
                or not 1 <= int(port) <= 65535
                or proto not in ("tcp", "udp", "sctp")
            ):
                continue
            item["services"].append(
                dict(
                    ip=ip,
                    os="Unknown",
                    port=int(port),
                    protocol=proto,
                    state=state,
                    service=service or "unknown",
                    reason="",
                    ttl=None,
                    hops=None,
                    product=product,
                    version="",
                    scripts=[],
                    service_link=f"{service_slug(service)}_{port}_{proto}/hosts_all.txt",
                )
            )
    if not hosts:
        raise ValueError("No Nmap host records found in GNMAP")
    return list(hosts.values())


def import_scan(path, ctx):
    """Content-addressed, idempotent import. All DB writes happen in one transaction."""
    path = Path(path)
    if path.stat().st_size > 256 * 1024 * 1024:
        raise ValueError("Scan exceeds 256 MB; split the source scan first")
    records = xml_records(path) if path.suffix.lower() == ".xml" else gnmap_records(path)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    db = init_db(ctx)
    with connect(db) as conn:
        exists = conn.execute(
            "SELECT parser_version FROM imports WHERE digest=?", (digest,)
        ).fetchone()
        if not exists:
            conn.execute(
                "INSERT INTO imports(digest,source,imported,records,parser_version) VALUES (?,?,?,?,3)",
                (digest, path.name, now(), json.dumps(records)),
            )
            for host in records:
                conn.execute(
                    """INSERT INTO hosts VALUES (?,?,?,?,?,?,?) ON CONFLICT(ip) DO UPDATE SET
                    state=excluded.state,os=CASE WHEN excluded.os='Unknown' THEN hosts.os ELSE excluded.os END,
                    ttl=COALESCE(excluded.ttl,hosts.ttl),hops=COALESCE(excluded.hops,hosts.hops),
                    hostnames=CASE WHEN excluded.hostnames='[]' THEN hosts.hostnames ELSE excluded.hostnames END,updated=excluded.updated""",
                    (
                        host["ip"],
                        host["state"],
                        host["os"],
                        host["ttl"],
                        host["hops"],
                        json.dumps(host["hostnames"]),
                        now(),
                    ),
                )
                for service in host["services"]:
                    upsert_service(conn, service, digest)
                if host["state"] == "down":
                    conn.execute(
                        "UPDATE scan_results SET state='host-down' WHERE ip=?",
                        (host["ip"],),
                    )
            update_dc_tags(conn)
        elif exists["parser_version"] < 3:
            # Enrich a legacy import without replaying old state over a newer
            # observation. Existing port identities always retain their state.
            for host in records:
                for service in host["services"]:
                    current = conn.execute(
                        "SELECT 1 FROM scan_results WHERE ip=? AND port=? AND protocol=?",
                        (service["ip"], service["port"], service["protocol"]),
                    ).fetchone()
                    if current is None:
                        upsert_service(conn, service, digest)
            conn.execute(
                "UPDATE imports SET records=?,parser_version=3 WHERE digest=?",
                (json.dumps(records), digest),
            )
            update_dc_tags(conn)
        from core.zombies import record_observations

        imported = conn.execute(
            "SELECT imported FROM imports WHERE digest=?", (digest,)
        ).fetchone()[0]
        record_observations(conn, records, digest, imported)
    export_targets(ctx)
    return len({h["ip"] for h in records if h["state"] == "up"}), sum(
        s["state"] == "open" for h in records if h["state"] == "up" for s in h["services"]
    )


def _write_list(path, values):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text("".join(v + "\n" for v in sorted(set(values))))
    temporary.replace(path)


def export_targets(ctx):
    """Rebuild managed exports; stale service lists are emptied, not reused for planning."""
    from config import SCADA_TCP, SCADA_UDP

    db = init_db(ctx)
    with connect(db) as conn:
        hosts = [dict(r) for r in conn.execute("SELECT * FROM hosts WHERE state='up'")]
        services = [
            dict(r)
            for r in conn.execute(
                "SELECT s.* FROM scan_results s JOIN hosts h ON s.ip=h.ip WHERE s.state='open' AND h.state='up'"
            )
        ]
        imports = [json.loads(r[0]) for r in conn.execute("SELECT records FROM imports")]
        evidence = conn.execute("SELECT hostname, ip FROM domain_srv_evidence").fetchall()
    dc_names = {row["hostname"] for row in evidence}
    dc_ips = {row["ip"] for row in evidence} | {row["ip"] for row in services if row["is_dc"]}
    root = ctx.dirs["targets"]
    groups = {
        "hosts_all.txt": [h["ip"] for h in hosts],
        "hosts_windows.txt": [],
        "hosts_dc.txt": [],
        "hosts_linux.txt": [],
        "hosts_OS-unknown.txt": [],
        "hosts_network.txt": [],
        "hosts_dnsHostnames.txt": [],
        "hosts_ip-dns_mappings.txt": [],
        "zombie_candidates.txt": [],
    }
    for host in hosts:
        os_name = (host["os"] or "Unknown").lower()
        key = (
            "hosts_windows.txt"
            if "windows" in os_name
            else "hosts_linux.txt"
            if "linux" in os_name
            else "hosts_network.txt"
            if any(s in os_name for s in ("cisco", "network device", "router"))
            else "hosts_OS-unknown.txt"
        )
        groups[key].append(host["ip"])
        names = json.loads(host["hostnames"])
        if host["ip"] in dc_ips or any(name.rstrip(".").lower() in dc_names for name in names):
            groups["hosts_dc.txt"].append(host["ip"])
        for name in names:
            groups["hosts_dnsHostnames.txt"].append(name)
            groups["hosts_ip-dns_mappings.txt"].append(host["ip"] + " | " + name)
    for records in imports:
        for host in records:
            if host.get("zombies"):
                groups["zombie_candidates.txt"].append(
                    host["ip"] + " | incremental (candidate; validate before idle scan)"
                )
    for service in services:
        # Legacy records and imported service names never get to select a path.
        service["service_link"] = (
            f"{service_slug(service['service'])}_{int(service['port'])}_{service['protocol']}/hosts_all.txt"
        )
        groups.setdefault(service["service_link"], []).append(service["ip"])
        ports = SCADA_UDP if service["protocol"] == "udp" else SCADA_TCP
        if service["port"] in ports:
            marker = root / Path(service["service_link"]).parent / "SCADA_LOCK"
            marker.parent.mkdir(exist_ok=True)
            marker.write_text(
                "Industrial service port: explicitly review before version enumeration.\n"
            )
    # Only touch files generated by this exporter (never arbitrary operator files).
    for old in root.glob("*_*_*/hosts_all.txt"):
        groups.setdefault(old.relative_to(root).as_posix(), [])
    for relative, values in groups.items():
        destination = (root / relative).resolve()
        if not destination.is_relative_to(root.resolve()):
            raise ValueError("Target export path escaped session")
        _write_list(destination, values)


def parse_results(xml_path, gnmap_path, ctx):
    errors = []
    for path in (Path(xml_path), Path(gnmap_path)):
        try:
            hosts, services = import_scan(path, ctx)
            return True, hosts, services
        except (OSError, ET.ParseError, ValueError) as exc:
            errors.append(f"{path.name}: {exc}")
    from core.ui import log_error

    log_error("; ".join(errors))
    return False, 0, 0


def pre_flight_check(ctx):
    """Rehydrate every original scan artifact, including legacy names and fallback files."""
    paths = sorted(
        p
        for p in ctx.dirs["artifacts"].glob("*.xml")
        if not p.name.startswith(("gowitness_targets_", "zombie_check_"))
    )
    paths += [
        p
        for p in sorted(ctx.dirs["artifacts"].glob("*.gnmap"))
        if not p.with_suffix(".xml").exists()
        and not p.name.startswith(("gowitness_targets_", "zombie_check_"))
    ]
    for path in paths:
        parse_results(path.with_suffix(".xml"), path.with_suffix(".gnmap"), ctx)
    export_targets(ctx)
    with connect(init_db(ctx)) as conn:
        return (
            conn.execute("SELECT COUNT(*) FROM hosts WHERE state='up'").fetchone()[0],
            conn.execute(
                "SELECT COUNT(*) FROM scan_results s JOIN hosts h ON s.ip=h.ip WHERE s.state='open' AND h.state='up'"
            ).fetchone()[0],
        )


def get_host_telemetry(ctx, ip, host_node=None, gnmap_path=None):
    with connect(init_db(ctx)) as conn:
        row = conn.execute("SELECT os,ttl,hops FROM hosts WHERE ip=?", (ip,)).fetchone()
    return dict(row) if row else dict(os="Unknown", ttl=None, hops=None)


"""
INPUT: Nmap XML or GNMAP and a session context.
OUTPUT: Normalized current results, immutable import observations and target-list exports.
"""
