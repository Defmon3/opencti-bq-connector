"""
Pull enrichment data from OpenCTI for discovered IPs and write back to BQ.

For each unique IP in recent pentest_events:
  - Query OpenCTI for known threat actors, malware, campaigns linked to that IP
  - Write a summary row back to BQ with call_type='opencti_enrichment'
"""

from __future__ import annotations

import uuid
from typing import Any

import pendulum
from loguru import logger as log
from pycti import OpenCTIConnectorHelper

import bq_client


def enrich_ips(helper: OpenCTIConnectorHelper, ips: list[str], engagement_id: str) -> None:
    if not ips:
        return

    rows = []
    for ip in set(ips):
        hits = _query_opencti(helper, ip)
        if not hits:
            continue

        rows.append({
            "engagement_id": engagement_id,
            "call_type": "opencti_enrichment",
            "status": "info",
            "ip": ip,
            "raw": str(hits),
            "ts": pendulum.now("UTC").isoformat(),
            "ingested_at": pendulum.now("UTC").isoformat(),
            "event_id": str(uuid.uuid4()),
        })
        log.info(f"Enrichment found for {ip}: {len(hits)} objects")

    bq_client.write_enrichment(rows)


def _query_opencti(helper: OpenCTIConnectorHelper, ip: str) -> list[dict[str, Any]]:
    """Return threat intel objects linked to this IP from OpenCTI."""
    try:
        results = helper.api.stix_cyber_observable.list(
            filters={
                "mode": "and",
                "filters": [{"key": "value", "values": [ip]}],
                "filterGroups": [],
            }
        )
        return results or []
    except Exception as e:
        log.warning(f"OpenCTI query failed for {ip}: {e}")
        return []
