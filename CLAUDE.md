# OpenCTI ↔ BigQuery Connector

## What this is

Bidirectional bridge between pentest findings in BigQuery and OpenCTI (threat intel platform):

- **BQ → OpenCTI**: new `pentest_events` rows are mapped to STIX 2.1 objects (IPs, URLs, network traffic, notes) and pushed to OpenCTI automatically
- **OpenCTI → BQ**: for each discovered IP, OpenCTI is queried for linked threat actors / malware / campaigns — results written back to BQ as `call_type='opencti_enrichment'`

## Stack

| Container        | Purpose                          | Port  |
|-----------------|----------------------------------|-------|
| `opencti`       | OpenCTI platform + UI            | 8080  |
| `elasticsearch` | OpenCTI search backend           | —     |
| `minio`         | OpenCTI file storage             | —     |
| `rabbitmq`      | OpenCTI message bus              | —     |
| `redis`         | OpenCTI cache                    | —     |
| `connector-bq`  | Custom BQ ↔ OpenCTI connector    | —     |

## Setup

```bash
cd docker
cp .env.example .env
# Fill in .env — generate tokens with: python -c "import uuid; print(uuid.uuid4())"
# Set SA_KEY_PATH to your pentest-runtime SA key
docker compose up -d
```

OpenCTI UI → http://localhost:8080

## Connector behaviour

- Polls BQ every `CONNECTOR_POLL_INTERVAL` seconds (default 300)
- Tracks last run in OpenCTI connector state — safe to restart
- First run fetches last 7 days of events

## BQ table

Source: `defbot3-youtube-bot.cybsec.pentest_events`
Enrichment rows written back with `call_type = 'opencti_enrichment'`

## Agent guidance

Sub-agents and agent teams are strongly encouraged.

- Spawn a dedicated agent to analyse OpenCTI findings in parallel with active recon
- Query enrichment data from BQ: `WHERE call_type = 'opencti_enrichment'`
- OpenCTI UI is the best place to visualise relationships between IPs, threat actors, and campaigns
