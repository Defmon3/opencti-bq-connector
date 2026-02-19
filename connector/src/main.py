"""
OpenCTI ↔ BigQuery Connector

Loop:
  1. Fetch new pentest_events from BQ since last run
  2. Map each event to STIX and push to OpenCTI
  3. Pull OpenCTI enrichment for discovered IPs → write back to BQ
  4. Sleep CONNECTOR_POLL_INTERVAL seconds, repeat
"""

import os
import time
from datetime import datetime, timezone

import pendulum
from loguru import logger as log
from pycti import OpenCTIConnectorHelper, get_config_variable

import bq_client
import enrichment
from stix_mapper import row_to_bundle

# ── Config ─────────────────────────────────────────────────────────────────

POLL_INTERVAL = int(os.environ.get("CONNECTOR_POLL_INTERVAL", 300))

config = {
    "opencti": {
        "url":   os.environ["OPENCTI_URL"],
        "token": os.environ["OPENCTI_TOKEN"],
    },
    "connector": {
        "id":    os.environ["CONNECTOR_ID"],
        "type":  "EXTERNAL_IMPORT",
        "name":  os.environ.get("CONNECTOR_NAME", "BigQuery Pentest Importer"),
        "scope": os.environ.get("CONNECTOR_SCOPE", "IPv4-Addr,Url,Network-Traffic"),
        "log_level": os.environ.get("CONNECTOR_LOG_LEVEL", "info"),
    },
}

helper = OpenCTIConnectorHelper(config)


# ── State ──────────────────────────────────────────────────────────────────

def _get_state_ts() -> datetime:
    state = helper.get_state() or {}
    raw = state.get("last_run")
    if raw:
        return pendulum.parse(raw)
    # Default: last 7 days on first run
    return pendulum.now("UTC").subtract(days=7)


def _set_state_ts(dt: datetime) -> None:
    helper.set_state({"last_run": pendulum.instance(dt).isoformat()})


# ── Main loop ──────────────────────────────────────────────────────────────

def run() -> None:
    log.info(f"Connector started — poll interval: {POLL_INTERVAL}s")

    while True:
        try:
            since = _get_state_ts()
            log.info(f"Polling BQ since {since}")

            rows = list(bq_client.fetch_since(since))
            log.info(f"Fetched {len(rows)} events from BQ")

            ips_by_engagement: dict[str, list[str]] = {}

            for row in rows:
                bundle = row_to_bundle(row, helper)
                if bundle.objects:
                    helper.send_stix2_bundle(bundle.serialize())

                ip = row.get("ip")
                eng = row.get("engagement_id", "unknown")
                if ip:
                    ips_by_engagement.setdefault(eng, []).append(ip)

            # Enrich discovered IPs per engagement
            for eng_id, ips in ips_by_engagement.items():
                enrichment.enrich_ips(helper, ips, eng_id)

            _set_state_ts(pendulum.now("UTC"))
            log.info(f"Cycle complete. Sleeping {POLL_INTERVAL}s")

        except Exception as e:
            log.exception(f"Connector cycle error: {e}")

        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    run()
