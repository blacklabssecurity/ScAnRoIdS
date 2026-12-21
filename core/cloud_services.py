"""Build Nmap service databases from the shared cloud exposure catalog."""

from pathlib import Path
import re
from tempfile import NamedTemporaryFile


CATALOG = Path(__file__).resolve().parents[1] / "data" / "cloud-services"
PROVIDER_FILES = {
    "AWS": "aws-services",
    "AZURE": "azure-services",
    "GCP": "gcp-services",
    "K8S": "k8s-services",
}


def catalog_rows():
    rows = []
    seen = set()
    valid_tags = {*PROVIDER_FILES, "ALL"}
    for line_number, line in enumerate(CATALOG.read_text().splitlines(), 1):
        record, _, comment = line.partition("#")
        if not record.strip():
            continue
        try:
            _, endpoint, frequency = record.split()
            number, protocol = endpoint.split("/")
            port = int(number)
            weight = float(frequency)
        except ValueError as exc:
            raise ValueError(f"Invalid cloud services catalog entry on line {line_number}") from exc
        tags = set(re.findall(r"\[([A-Z0-9]+)\]", comment))
        key = protocol, port
        if (
            protocol not in ("tcp", "udp")
            or not 1 <= port <= 65535
            or not 0 <= weight <= 1
            or key in seen
            or not tags
            or not tags <= valid_tags
        ):
            raise ValueError(f"Invalid cloud services catalog entry on line {line_number}")
        seen.add(key)
        rows.append((protocol, port, tags, line))
    return rows


def cloud_service_profile(provider, rows=None):
    rows = catalog_rows() if rows is None else rows
    selected = [row for row in rows if provider == "ALL" or provider in row[2] or "ALL" in row[2]]
    tcp = sorted(port for protocol, port, _, _ in selected if protocol == "tcp")
    udp = sorted(port for protocol, port, _, _ in selected if protocol == "udp")
    if not tcp or not udp:
        raise ValueError(f"Missing TCP or UDP cloud services for {provider}")
    database = CATALOG
    if provider != "ALL":
        database = CATALOG.with_name(PROVIDER_FILES[provider])
        contents = (
            "# Generated from cloud-services\n" + "\n".join(row[3] for row in selected) + "\n"
        )
        if not database.is_file() or database.read_text() != contents:
            with NamedTemporaryFile(mode="w", dir=database.parent, delete=False) as output:
                temporary = Path(output.name)
                try:
                    output.write(contents)
                    output.flush()
                    temporary.chmod(0o644)
                    temporary.replace(database)
                finally:
                    temporary.unlink(missing_ok=True)
    return database, f"T:{','.join(map(str, tcp))},U:{','.join(map(str, udp))}"


if __name__ == "__main__":
    source_rows = catalog_rows()
    for provider in PROVIDER_FILES:
        database, _ = cloud_service_profile(provider, source_rows)
        print(f"Cloud service database: {database.relative_to(CATALOG.parent.parent)}")
