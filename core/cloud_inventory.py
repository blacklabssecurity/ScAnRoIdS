"""Import read-only AWS Config query exports and correlate session observations."""

import ipaddress
import json
from pathlib import Path

from core.database import connect, now
from core.runner import identifier


def endpoint_key(value):
    value = value.strip().rstrip(".").lower()
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value


def import_aws_config(ctx, path):
    path = Path(path)
    with path.open("rb") as source:
        payload = source.read(16 * 1024 * 1024 + 1)
    if len(payload) > 16 * 1024 * 1024:
        raise ValueError("AWS Config export exceeds 16 MiB")
    export = json.loads(payload)
    if not isinstance(export, dict) or not isinstance(export.get("Results"), list):
        raise ValueError("Expected AWS Config query JSON with a Results array")
    if export.get("NextToken"):
        raise ValueError("AWS Config export is paginated; provide a complete Results array")

    with connect(ctx.db_path) as conn:
        observations = {}
        for row in conn.execute("""SELECT h.ip, h.hostnames, s.port, s.protocol, s.service
                FROM hosts h JOIN scan_results s ON s.ip = h.ip
                WHERE h.state = 'up' AND s.state = 'open'
                ORDER BY h.ip, s.protocol, s.port"""):
            service = (row["ip"], row["port"], row["protocol"], row["service"])
            for name in [row["ip"], *json.loads(row["hostnames"])]:
                observations.setdefault(endpoint_key(name), set()).add(service)

    assets = []
    for index, entry in enumerate(export["Results"], 1):
        row = json.loads(entry) if isinstance(entry, str) else entry
        required = ("accountId", "resourceId", "resourceType")
        if not isinstance(row, dict) or any(
            not isinstance(row.get(field), str) or not row[field].strip() for field in required
        ):
            raise ValueError(
                f"AWS Config result {index} needs accountId, resourceId and resourceType"
            )
        configuration = row.get("configuration") or {}
        if isinstance(configuration, str):
            configuration = json.loads(configuration)
        if not isinstance(configuration, dict):
            raise ValueError(f"AWS Config result {index} has invalid configuration")
        values = [
            configuration.get(field)
            for field in (
                "privateIpAddress",
                "publicIpAddress",
                "privateDnsName",
                "publicDnsName",
                "dNSName",
                "dnsName",
            )
        ]
        endpoint = configuration.get("endpoint")
        if isinstance(endpoint, dict):
            values.append(endpoint.get("address"))
        keys = sorted(
            {endpoint_key(value) for value in values if isinstance(value, str) and value.strip()}
        )
        matches = set().union(*(observations.get(key, set()) for key in keys))
        assets.append(
            {
                "account": row["accountId"],
                "resource_id": row["resourceId"],
                "resource_type": row["resourceType"],
                "region": row.get("awsRegion"),
                "observed_at": row.get("configurationItemCaptureTime"),
                "endpoints": keys,
                "status": "endpoint-matched" if matches else "unmatched",
                "observed_services": [
                    {"ip": ip, "port": port, "protocol": transport, "service": service}
                    for ip, port, transport, service in sorted(matches)
                ],
            }
        )

    report = {
        "provider": "aws",
        "source": "AWS Config query export",
        "source_filename": path.name,
        "imported_at": now(),
        "resources": assets,
    }
    artifact = ctx.dirs["artifacts"] / f"aws_inventory_{identifier()}.json"
    with artifact.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2)
        output.write("\n")
    return artifact
