# SkyGuard Feature Specification

## Product Scope
A docked drone monitors one fixed property across six canonical zones: `main gate`, `garage`, `parking`, `warehouse`, `perimeter`, and `restricted zone`. SkyGuard ingests simulated frame text descriptions and a separate HMAC-signed telemetry stream, persists every frame and detection in SQLite, raises deterministic explainable alerts, and answers grounded questions with verified citations.

## Ingestion Pipeline
`input -> sanitise -> verify telemetry -> extract -> validate -> update memory -> apply rules -> store -> explain`

1. **Sanitise**: strip ASCII control chars, collapse whitespace, validate zone/ID/timestamp/numeric ranges, reject empty/oversized text and NaN/Inf.
2. **Verify telemetry**: check Pydantic schema, constant-time HMAC-SHA256 signature (`hmac.compare_digest`), duplicate `record_id` replay, out-of-order timestamps, and impossible movement speed (`> 35 m/s` and `> 150 m`).
3. **Match telemetry**: nearest *accepted* reading within `±30 seconds`. No match is stored as `missing` (never guessed).
4. **Extract facts**: deterministic rules parser always runs. Committed sample cache (`data/sample_cache.json`) or optional Gemini API (`gemini-3.8-flash` default, `gemini-3.5-flash-lite` backup) enriches extraction.
5. **Validate model output**: strict Pydantic schema (`extra="forbid"`), object grounding check against raw text (hallucinated objects dropped), disagreement flag when rules and model differ (both kept).
6. **Memory**: provisional entity tracking by normalised description (`color + make + model + type` for vehicles; `person:zone` for people). Tracks first seen, last seen, last zone, distinct entries, and exits without double counting garage visits or parked vehicles.
7. **Alert rules**: deterministic Python over stored frames, memory, and rejected telemetry.
8. **Storage**: SQLite (`frames`, `telemetry`, `detections`, `alerts`, `audit_log`) with foreign keys, constraints, indexes, transactions, and busy timeout. Reprocessing is idempotent and preserves user alert status updates.

## Alert Rules & Thresholds (`skyguard/config.py`)

| Rule | Trigger Condition | Severity | Incident Grouping |
|---|---|---|---|
| `loitering` | Person in one zone for 5+ min, 2+ frames, gaps ≤ 5 min | High | Per zone + cluster start minute |
| `night_presence` | Person detected 00:00–05:00 | High | Per zone + 15-min cluster |
| `restricted_zone` | Person or vehicle inside `restricted zone` | High (1 person/vehicle); Critical (2+ people) | 10-min cluster |
| `night_vehicle` | Vehicle enters 00:00–05:00 | High | Per entity + zone + day |
| `repeat_entry` | Same vehicle enters 2+ times in a day | Low | Per entity + day |
| `altitude` | Valid telemetry outside 10–50 m | High | Per zone + minute |
| `telemetry_lost` | No valid reading within ±30 seconds | Medium | Per frame ID |
| `telemetry_rejected` | Bad signature, replay, out-of-order, impossible jump, or invalid schema | Critical | Per record ID + second |

Alert lifecycle states: `open` -> `acknowledged` -> `resolved` (and `reopen` back to `open`). Every transition writes a timestamped entry to `audit_log`.

## Fixed Question Intents (`skyguard/query.py`)
No model writes SQL. Questions map to fixed allowlisted filter intents:
- `object_inventory` — e.g. *"What objects were in the video?"*
- `vehicle_entry_count` — e.g. *"How many times did the blue F150 enter?"*
- `zone_time_presence` — e.g. *"Who was at the main gate after midnight?"*
- `alerts_query` — e.g. *"Show critical alerts"*, *"What alerts are open?"*
- `telemetry_issues` — e.g. *"Was telemetry missing or rejected?"*
- `filter_time` — e.g. *"What happened between 08:00 and 12:00?"*
- `filter_object` — e.g. *"Show all truck events"*
- `no_match` — explicitly states no matching records were found

Every returned citation is verified against `store.list_known_frame_ids()` and the retrieved record set.

## Limits
- Frame description: max `500` characters
- Question: max `300` characters
- Custom frames per session: max `100`
- Model rate limits: `5/min`, `30/day` per session; configurable thread-safe global daily cap (default `150/day`)
- Model timeout: `15 s`, max `2` retries with exponential backoff, then fallback to `rules`
- Session SQLite DB TTL: `24 hours`
