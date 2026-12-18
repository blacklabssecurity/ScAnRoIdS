"""Load the repository's operator-facing cloud exposure catalog."""

from pathlib import Path
import re


CATALOG = Path(__file__).resolve().parents[1] / "data" / "cloud-services"


def cloud_port_scope(provider):
    ports = {"tcp": set(), "udp": set()}
    seen = set()
    for line_number, line in enumerate(CATALOG.read_text().splitlines(), 1):
        record, _, comment = line.partition("#")
        if not record.strip():
            continue
        _, endpoint, _ = record.split()
        number, protocol = endpoint.split("/")
        port = int(number)
        tags = set(re.findall(r"\[([A-Z0-9]+)\]", comment))
        key = protocol, port
        if protocol not in ports or not 1 <= port <= 65535 or key in seen or not tags:
            raise ValueError(f"Invalid cloud services catalog entry on line {line_number}")
        seen.add(key)
        if provider == "ALL" or provider in tags or "ALL" in tags:
            ports[protocol].add(port)
    if not all(ports.values()):
        raise ValueError(f"Missing TCP or UDP cloud services for {provider}")
    tcp = ",".join(map(str, sorted(ports["tcp"])))
    udp = ",".join(map(str, sorted(ports["udp"])))
    return f"T:{tcp},U:{udp}"
