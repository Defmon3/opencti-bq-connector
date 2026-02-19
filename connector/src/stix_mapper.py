"""
Map BQ pentest_events rows to STIX 2.1 objects via pycti helpers.

call_type → STIX object(s):
  http / https  → Url + IPv4-Addr + Network-Traffic
  nmap          → IPv4-Addr + Network-Traffic (port/protocol)
  shodan        → IPv4-Addr + Domain-Name (if hostname present)
  dns           → Domain-Name + IPv4-Addr
  default       → IPv4-Addr
"""

from __future__ import annotations

from typing import Any

from pycti import OpenCTIConnectorHelper
from stix2 import (
    Bundle,
    DomainName,
    IPv4Address,
    NetworkTraffic,
    URL,
    Note,
)


def row_to_bundle(row: dict[str, Any], helper: OpenCTIConnectorHelper) -> Bundle:
    objects = []

    ip = row.get("ip")
    port = row.get("port")
    url = row.get("url")
    hostname = row.get("hostname")
    call_type = (row.get("call_type") or "").lower()
    protocol = _protocol(call_type, port)

    ip_obj = None
    if ip:
        ip_obj = IPv4Address(value=ip)
        objects.append(ip_obj)

    domain_obj = None
    if hostname:
        domain_obj = DomainName(value=hostname)
        objects.append(domain_obj)

    if ip_obj and port:
        dst = IPv4Address(value=ip) if not ip_obj else ip_obj
        traffic = NetworkTraffic(
            dst_ref=dst.id,
            dst_port=int(port),
            protocols=[protocol],
            extensions={} if call_type not in ("http", "https") else None,
        )
        objects.append(traffic)

    if url:
        objects.append(URL(value=url))

    # Attach a note with raw context so nothing is lost
    if objects:
        note_content = _format_note(row)
        note = Note(
            abstract=f"Pentest event [{row.get('engagement_id', '')}]",
            content=note_content,
            object_refs=[o.id for o in objects],
        )
        objects.append(note)

    return Bundle(objects=objects, allow_custom=True)


# ── Helpers ────────────────────────────────────────────────────────────────

def _protocol(call_type: str, port: int | None) -> str:
    if call_type in ("http", "https"):
        return "tcp"
    if call_type == "dns":
        return "udp"
    if port and int(port) == 443:
        return "tcp"
    return "tcp"


def _format_note(row: dict[str, Any]) -> str:
    lines = [f"**{k}:** {v}" for k, v in sorted(row.items()) if v not in (None, "")]
    return "\n".join(lines)
