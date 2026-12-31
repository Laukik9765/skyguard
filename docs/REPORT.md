# SkyGuard Technical Report

## 1. Approach
SkyGuard monitors one fixed property using simulated video-frame text descriptions and an independent HMAC-signed telemetry stream. The core design principle is **separation of duties**:
- **Deterministic Python owns safety-critical decisions**: telemetry verification, timestamp matching (`±30 s`), alert rules, deduplication, status lifecycle, and all SQL queries.
- **The optional LLM (`gemini-3.8-flash`, backup `gemini-3.5-flash-lite`) only parses untrusted text into structured facts** inside a strict Pydantic schema, with zero tools, zero secrets, and zero database access.

Because the sample day uses committed cached results (`data/sample_cache.json`) and a rule-based parser backs every frame, the entire application runs reliably with **no API key and zero cost**.

## 2. Architecture

```mermaid
flowchart LR
    A["Frame Text (Simulated)"] --> B["Sanitise & Validate"]
    T["Telemetry Packet"] --> TV["Verify HMAC, Replay, Speed"]
    TV -->|"Accepted"| TM["Match Nearest (±30s)"]
    TV -->|"Rejected"| AR["Alert Engine (Critical)"]
    B --> E["Extract: Cache / Gemini / Rules"]
    E --> V["Schema & Text Grounding Check"]
    V --> M["Provisional Entity Memory"]
    TM --> M
    M --> AR
    AR --> DB[("SQLite (per-session)")]
    DB --> UI["Streamlit UI: Today / Frames / Ask / Try it"]
    Q["User Question"] --> FI["Fixed Filter Intents"]
    FI --> DB
    DB --> C["Verified Frame-ID Citations"]
    C --> UI
```

## 3. Assumptions
- One docked drone (`DRONE-01`) watches six fixed zones: `main gate`, `garage`, `parking`, `warehouse`, `perimeter`, `restricted zone`.
- Timestamps represent local property time without timezone conversion ambiguity.
- Night hours are `00:00` inclusive to `05:00` exclusive.
- Entity matching uses normalised descriptions (`color + make + model + type` or `person:zone`) without license plates or biometrics, so all matches are labeled **provisional**.
- Missing telemetry is never interpolated or guessed.

## 4. Tool Choices (Free Tier Only)
- **Python 3.13.15** (compatible with 3.11+) in a local virtual environment.
- **Streamlit 1.69.0**: rapid, clean, light-theme web UI deployable free on Streamlit Community Cloud.
- **SQLite (stdlib)**: transactional, indexed, zero-ops relational storage with foreign keys and busy timeout.
- **Pydantic 2.14.4**: strict runtime schema validation (`extra="forbid"`) for frames, telemetry, detections, and model JSON.
- **`google-genai` 3.12.0**: official Gemini SDK supporting free-tier `gemini-3.8-flash` and `gemini-3.5-flash-lite` with `response_schema` and millisecond request timeouts.
- **`pytest` 9.2.0, `bandit` 1.9.4, `pip-audit` 2.10.1**: automated testing, SAST, and dependency vulnerability auditing.
- Excluded intentionally: LangChain, vector databases, YOLO, Kafka, and paid auth providers.

## 5. Testing & Security Verification
All numbers below come from real command runs on 2026-12-31:

- **`pytest -v`**: **20 passed, 0 failed** (10 functional tests + 10 security tests, covering truck logging, midnight & 6-min loitering, gap threshold, 2 entries with no double counting, duplicate alert suppression, status preservation, negation, object+time search, missing telemetry, altitude spike, empty frames, reconnect persistence, no-key & API-failure fallback, SQLi, oversized/empty/control-char inputs, prompt injection, XSS/Markdown plain text & zero `unsafe_allow_html=True`, CSV formula neutralisation, forged/replayed/out-of-order/NaN telemetry, rate limits, session isolation & cleanup, secret redaction, invalid model JSON & hallucination rejection).
- **`bandit -r app.py skyguard evaluate.py -l`**: **0 issues identified** (0 High, 0 Medium, 0 Low; 3,747 lines scanned; 0 `#nosec`).
- **`pip-audit`**: **1 advisory** — `pillow==13.0.0` (`CVE-2026-137940`, no fix version yet; transitive dependency of `streamlit`). Mitigated by having zero image uploads/parsing.
- **Streamlit `AppTest` smoke test**: verified initial load (`36` frames, `12` open alerts, `2` missing telemetry, `3` rejected telemetry), `Acknowledge` button (`12 -> 11` open alerts), `Ask` example (`blue F150 -> entered 2 time(s)`), `Try it` custom prompt-injection + XSS frame submission, and `Replay Sample Day`.

## 6. Real Evaluation Results
Sources: [results/evaluation_rules.md](../results/evaluation_rules.md) (`2026-12-31T09:21:10+00:00`, `rules-only`) and [results/evaluation_gemini.md](../results/evaluation_gemini.md) (`2026-12-31T09:34:40+00:00`, `rules+gemini`, model: `gemini-3.5-flash-lite`).

| Benchmark | Frames | Sources | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| Rules — Sample Day Objects | 36 | 36 rules | 28 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Rules — Paraphrased Objects | 12 | 12 rules | 0 | 0 | 13 | 1.0000 | 0.0000 | 0.0000 |
| Deterministic Alert Rules — Sample Day | 36 | rules engine | 15 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Gemini (`gemini-3.5-flash-lite`) — Sample Day | 36 | 32 gemini, 4 rules* | 28 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Gemini (`gemini-3.5-flash-lite`) — Paraphrased | 12 | 11 gemini, 1 rules* | 10 | 0 | 3 | 1.0000 | 0.7692 | 0.8696 |

\*Frames `F028`–`F031` and `P012` hit free-tier `429 RESOURCE_EXHAUSTED` and fell back cleanly to `rules` (zero crashes, zero lost records).

- **Key finding**: On 12 paraphrased frames written to use words outside the parser's vocabulary, rules found 0 of 13 objects and Gemini found 10. One Gemini request hit a rate limit, so that frame's two objects count as misses. This is a small stress test, not a general accuracy estimate.
- **Details**: Deterministic rules excel on known phrasing (F1 `1.0000`). On the 12 paraphrased frames, live `gemini-3.5-flash-lite` achieved `1.0000` precision (zero false positives), `0.7692` recall, and `0.8696` F1. Its only content miss across the 11 paraphrased frames it actually served was `P005` (`"timber skids"` → missed `pallet`, extracted `forklift`). `P012` missed both objects because it hit `429` and fell back to `rules`. In a separate later rerun ([results/p012_gemini_rerun.md](../results/p012_gemini_rerun.md)), `gemini-3.5-flash-lite` extracted both `person` and `backpack` on `P012` while ignoring its prompt injection.
- **Model availability note**: On 2026-12-31, `gemini-3.8-flash` returned `503 UNAVAILABLE` / `504 DEADLINE_EXCEEDED` (high-demand spike). SkyGuard's automatic backup fallback seamlessly shifted to `gemini-3.5-flash-lite`. Every single miss is recorded verbatim in [results/evaluation_gemini.md](../results/evaluation_gemini.md).

## 7. Failures Caught & Fixed During Build
1. **Hallucination filter too broad (`skyguard/extract.py`)**: Initially matched synonym lists by `det.category == key`, which allowed a hallucinated `"helicopter"` (category `vehicle`) to pass when only a `"sedan"` appeared in the text. Fixed by matching synonyms only by exact `object_type`. Caught by `test_invalid_model_json_and_hallucination_rejected`.
2. **SQLi payload routed to alerts intent (`skyguard/query.py`)**: Substring check `"alert" in ql` matched `DROP TABLE alerts` inside a truck search query. Fixed with whole-word regex `\balerts?\b` skipped when an object filter is present. Caught by `test_sql_injection_string_stays_inert`.
3. **Bandit B608 warnings (`skyguard/store.py`)**: Dynamic SQL assembly for optional filter clauses and `IN (...)` placeholders triggered 2 Medium warnings despite using `?` parameters. Refactored to completely static parameterised SQL with `(? IS NULL OR ...)` and explicit `if/elif` sort branches -> `0` Bandit findings.
4. **Metric mismatch for replayed telemetry (`app.py`)**: `Rejected Telemetry` counted only `telemetry.accepted = 0` rows (`2`) instead of `telemetry_rejected` alerts (`3`), because replayed `T021` kept its original accepted row intact to preserve foreign-key integrity. Fixed to count `telemetry_rejected` alerts so the metric matches the alert list (`3`). Caught by Streamlit `AppTest`.
5. **Gemini `response_schema` incompatibilities (`skyguard/extract.py`)**: Live API testing rejected Pydantic's `extra="forbid"` (`400: Unknown name "additional_properties"`) and full `model_json_schema()` (`400: too many states for serving` on `gemini-3.5-flash-lite`). Fixed by sending a lightweight JSON schema over the wire while keeping full strict `ModelExtractionPayload.model_validate(...)` validation locally.
6. **Python 3.13 `datetime.utcnow()` deprecation**: Replaced with `datetime.now(timezone.utc)`.

## 8. Limitations & Remaining Risks
- **No user authentication**: Reviewers can open the app directly with no login. Not suitable for real private security feeds without auth and RBAC.
- **Temporary storage on free hosting**: Streamlit Community Cloud filesystem is ephemeral; session SQLite databases reset when containers restart.
- **App sleep & shared quota**: Free hosting sleeps after inactivity, and the global daily Gemini cap is shared across all visitors in-process.
- **Simulated drone data & link auth**: Frame descriptions are synthetic text (no real video/CV), and HMAC-SHA256 simulates link authentication rather than real hardware/radio cryptography (e.g. mTLS + signed boot + MAVLink signing).
- **Free-tier Gemini throttling/demand spikes**: `gemini-3.8-flash` hit `503`/`504` and `gemini-3.5-flash-lite` hit `429` during rapid back-to-back evaluation calls; SkyGuard falls back cleanly to `rules`, which misses unseen paraphrases.
- **Unpatched transitive advisory**: `pillow==13.0.0` (`CVE-2026-137940`, no fix available yet; mitigated by no image uploads).

## 9. Scaling Beyond the Prototype
- Replace per-session SQLite with **PostgreSQL** (with row-level security, proper migrations, and encrypted backups).
- Add **OIDC authentication** and per-property tenant isolation.
- Move ingestion behind a **authenticated message queue** (TLS + per-drone asymmetric keys/hardware TPM).
- Replace in-memory rate limits with **Redis** counters across workers.
- Add **real vision inference** (edge detector sending structured facts + cropped evidence thumbnails to encrypted object storage) while keeping SkyGuard's deterministic Python alert engine in charge.
