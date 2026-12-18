"""Collect operator-approved DNS SRV evidence from one resolver."""

import ipaddress
import re

from core.database import connect
from core.parser import export_targets
from modules.tools import artifact_output, execute


def dns_name(value):
    name = value.rstrip(".").lower()
    labels = name.split(".")
    if (
        len(name) > 253
        or len(labels) < 2
        or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)
    ):
        raise ValueError("Enter a fully qualified DNS name")
    return name


def srv_evidence(output, question, domain):
    hosts = set()
    addresses = {}
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[2] != "IN":
            continue
        owner = parts[0].rstrip(".").lower()
        kind = parts[3]
        if owner == question and kind == "SRV" and len(parts) == 8 and parts[6] == "389":
            target = parts[7].rstrip(".").lower()
            if target.endswith("." + domain):
                hosts.add(dns_name(target))
        elif kind in ("A", "AAAA") and len(parts) == 5:
            try:
                address = ipaddress.ip_address(parts[4])
            except ValueError:
                continue
            if address.version == (4 if kind == "A" else 6):
                addresses.setdefault(owner, set()).add(str(address))
    return [(host, ip) for host in sorted(hosts) for ip in sorted(addresses.get(host, {""}))]


def lookup_domain_controllers(ctx, domain, resolver):
    domain = dns_name(domain)
    resolver = str(ipaddress.ip_address(resolver))
    question = f"_ldap._tcp.dc._msdcs.{domain}"
    result = execute(
        ctx,
        [
            "dig",
            "-r",
            f"@{resolver}",
            f"{question}.",
            "SRV",
            "+time=3",
            "+tries=1",
            "+noall",
            "+comments",
            "+answer",
            "+additional",
        ],
        timeout=10,
    )
    report = artifact_output(
        ctx, result, "domain_dns", f"Domain: {domain}\nResolver: {resolver}\n", scope=domain
    )
    if not result or result["status"] != "completed":
        return report
    output = result["log"].read_text(errors="replace")
    if not re.search(r"^;; ->>HEADER<<- .*status: (?:NOERROR|NXDOMAIN),", output, re.MULTILINE):
        return report
    records = srv_evidence(output, question, domain)
    with connect(ctx.db_path) as conn:
        conn.execute(
            "DELETE FROM domain_srv_evidence WHERE domain=? AND resolver=?", (domain, resolver)
        )
        conn.executemany(
            "INSERT INTO domain_srv_evidence VALUES (?,?,?,?)",
            [(domain, resolver, host, ip) for host, ip in records],
        )
    export_targets(ctx)
    return report
