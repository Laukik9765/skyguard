# SkyGuard Build Plan

## Goal
Build a free, secure, single-property drone event-monitoring app ("SkyGuard") in Python + Streamlit + SQLite + Pydantic + optional Gemini API (`google-genai`), matching every requirement in `SKYGUARD_BUILD_v2.md`.

## Key Assumptions & Plain-Language Decisions
1. **No paid services or external databases**: SQLite gives full SQL indexing, foreign keys, transactions, and zero setup cost. Each browser session gets its own temporary SQLite file (`runtime/sessions/<random-id>.db`), cleaned up after 24 hours, so concurrent visitors cannot affect each other.
2. **Works with zero API key**: A deterministic rule-based parser extracts objects, color, make, model, count, activity, and zone from frame text. When `GEMINI_API_KEY` is present and rate limits allow, Gemini (`gemini-3.8-flash` by default, `gemini-3.5-flash-lite` backup) adds structured extraction and plain-English explanations. The sample day uses committed cached results (`data/sample_cache.json`) so initial page loads make zero API calls.
3. **Model never controls alerts or SQL**: Deterministic Python (`skyguard/rules.py`) decides every alert using thresholds in `skyguard/config.py`. Prompt injections inside frame descriptions can affect text extraction at most, never suppress/edit/create alerts. User questions map to fixed filter intents and parameterised SQL (`skyguard/store.py` + `skyguard/query.py`).
4. **Telemetry trust simulation**: Telemetry records are signed with HMAC-SHA256 and checked with `hmac.compare_digest`. Bad signatures, replayed `record_id`s, out-of-order timestamps, and impossible speed/position jumps are rejected and raise a `Critical` `telemetry_rejected` alert. This simulates drone link authentication for the demo and is not real hardware/radio security.
5. **Provisional entity matching**: Because simulated frames have no license plates or biometric IDs, repeated sightings (such as the blue Ford F150) are linked by normalized description (`color + make + model + type`, or `object_type` fallback for people/animals in a zone). The UI labels these matches as provisional.
6. **Exact telemetry matching**: Frames match the nearest *valid* telemetry record within 30 seconds. If none exists, telemetry is stored as `missing` (never guessed) and a `Medium` `telemetry_lost` alert is raised.
7. **One ongoing incident = one alert**: Alert deduplication groups active/matching incidents by rule, zone, and entity/time window (e.g., `loitering` and `night_presence` for the 00:01–00:07 main gate person each produce one alert citing `F001`, `F002`, `F003`).
8. **Supply chain & security hygiene**: Minimal pinned dependencies (`streamlit`, `google-genai`, `pydantic`, `pytest`, `pip-audit`, `bandit`). Stdlib `.env` loading keeps dependencies shorter. No `unsafe_allow_html=True` on dynamic content, CSV formula neutralisation, strict input length/control-char/numeric validation, and secret redaction across logs and error messages.
9. **Simulated data only**: All 36 main frames and 10 paraphrased evaluation frames are synthetic. The UI warns users not to enter personal information because Gemini free-tier inputs may be used by Google to improve models.
10. **Python runtime**: Built in a local Python 3.13 virtual environment (`.venv`). Compatible with Python 3.11+.

## Build Stages
1. Config, Pydantic schemas, sample data (36 frames + telemetry + labels + paraphrased eval set).
2. Security helpers (sanitising, rate limits, HMAC verification, CSV safety, redaction) and SQLite store.
3. Extraction (rules parser + Gemini client with cache/retry/timeout/validation), entity memory, deterministic alert rules, pipeline runner.
4. Search, daily summary, fixed-intent question answering with verified frame citations.
5. Minimal light-theme Streamlit UI (`Today`, `Frames`, `Ask`, `Try it`) and `.streamlit/config.toml`.
6. Offline/live Gemini evaluation script (`evaluate.py`) saving real results under `results/`.
7. Full pytest suite (functional + security), `pip-audit`, `bandit`, and live app smoke test across every page.
8. Documentation (`README.md`, `docs/FEATURE_SPEC.md`, `docs/SECURITY.md`, `docs/REPORT.md`, `docs/VIDEO_OUTLINE.md`), pinned `requirements.txt`, and final secret scan.
