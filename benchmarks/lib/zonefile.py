"""DNS text shared by benchmark zone files and dynamic updates."""
from __future__ import annotations

from collections.abc import Iterable


def with_trailing_dot(name: str) -> str:
    """Append the DNS root dot when the supplied name has none."""
    return name if name.endswith(".") else name + "."


def build_record_data(record: dict) -> str:
    """Build record data for a benchmark zone file or nsupdate command."""
    record_type, value = record["type"], record["value"]

    if record_type == "MX":
        return f'{record.get("priority", 10)} {with_trailing_dot(value)}'

    if record_type == "TXT":
        value = value.replace("\\", "\\\\").replace('"', '\\"')
        value = value.replace("\n", "\\010").replace("\r", "\\013")
        return f'"{value}"'

    if record_type == "CNAME":
        return with_trailing_dot(value)

    return value


def build_record_line(record: dict) -> str:
    """Render one record line for a full zone file or a records-only import."""
    return (f'{record["name"]} {record.get("ttl", 3600)} IN {record["type"]} '
            f'{build_record_data(record)}')


def build_zone_file(zone_name: str, serial: int, records: Iterable[dict]) -> str:
    """Build a benchmark zone file, preserving the supplied record order."""
    lines = [
        "$TTL 3600",
        f"@ IN SOA ns1.{zone_name}. admin.{zone_name}. ( {serial} 3600 600 604800 3600 )",
        f"@ IN NS ns1.{zone_name}.",
        "ns1 IN A 127.0.0.1",
    ]

    for record in records:
        lines.append(build_record_line(record))

    return "\n".join(lines) + "\n"
