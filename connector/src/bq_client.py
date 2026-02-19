"""
BigQuery client — fetch new pentest events and write enrichment back.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Generator

import pendulum
from google.cloud import bigquery
from loguru import logger as log

PROJECT = os.environ["GCP_PROJECT"]
DATASET = os.environ["BQ_DATASET"]
TABLE   = os.environ["BQ_TABLE"]
FULL    = f"{PROJECT}.{DATASET}.{TABLE}"

_client: bigquery.Client | None = None


def client() -> bigquery.Client:
    global _client
    if _client is None:
        _client = bigquery.Client(project=PROJECT)
    return _client


def fetch_since(since: datetime) -> Generator[dict, None, None]:
    """Yield all pentest_events with ts >= since."""
    ts = pendulum.instance(since).isoformat()
    query = f"""
        SELECT *
        FROM `{FULL}`
        WHERE ts >= TIMESTAMP('{ts}')
        ORDER BY ts ASC
    """
    log.info(f"BQ fetch since {ts}")
    for row in client().query(query).result():
        yield dict(row)


def write_enrichment(rows: list[dict]) -> None:
    """Stream enrichment rows back to BQ (call_type='opencti_enrichment')."""
    if not rows:
        return
    errors = client().insert_rows_json(FULL, rows)
    if errors:
        log.error(f"BQ enrichment insert errors: {errors}")
    else:
        log.info(f"BQ enrichment: inserted {len(rows)} rows")
