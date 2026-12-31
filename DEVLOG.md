# SkyGuard Development Log

Tracks major decisions, failures, and fixes during the build.

## 2026-12-31 — Build Start & Setup
- **Decision**: Use Python 3.13.15 in `.venv` (Python 3.11+ required; 3.13 is installed with full wheel support for Streamlit and Pydantic).
- **Decision**: Confirm `gemini-3.8-flash` (default) and `gemini-3.5-flash-lite` (backup) are free-tier eligible via Google AI Studio documentation search. Free-tier inputs may be used by Google to improve products.
- **Decision**: Skip `python-dotenv` and load `.env` directly with stdlib code in `skyguard/config.py` to keep the dependency list minimal.
- **Failure & Fix**: First `pip install` inside sandbox failed with DNS resolution error for `pypi.org`; retried with network access and installed `streamlit==1.69.0`, `google-genai==3.12.0`, `pydantic==2.14.4`, `pytest==9.2.0`, `bandit==1.9.4`, `pip-audit==2.10.1`.
- **Verification**: Checked Streamlit 1.69.0 config keys (`enableXsrfProtection`, `enableCORS`, `showErrorDetails`, `toolbarMode`, `theme.*`) and confirmed `google-genai` 3.12.0 `HttpOptions.timeout` is in **milliseconds** (`15000` for 15 s).

## 2026-12-31 — Implementation & Testing Fixes
- **Decision**: Store generated per-session SQLite files and rotating audit logs under `runtime/` (excluded by `.gitignore`).
- **Decision**: Add `pytest.ini` (`pythonpath = .`) so bare `pytest` works identically to `python -m pytest`.
- **Failure & Fix**: `test_invalid_model_json_and_hallucination_rejected` caught a real bug in `check_detection_supported_by_text` (`skyguard/extract.py`): matching synonyms by `det.category == key` allowed hallucinated `"helicopter"` (`vehicle`) to pass when only `"sedan"` was in the frame text. Fixed to match by `obj == key` only.
- **Failure & Fix**: `test_sql_injection_string_stays_inert` caught overly broad `"alert" in ql` routing in `skyguard/query.py` (`DROP TABLE alerts` routed a truck question to alerts). Fixed with `\balerts?\b` skipped when an object keyword is present.
- **Failure & Fix**: `bandit` flagged 2 Medium B608 warnings in `skyguard/store.py` (dynamic filter clause assembly and `IN (...)` placeholders) and 1 Low B101 warning (`assert` in `skyguard/query.py`). Refactored `store.py` to completely static parameterised SQL and removed the `assert`. Result: `bandit -r app.py skyguard evaluate.py -l` reports **0 issues at all severities**.
- **Failure & Fix**: `pip-audit` reported `pillow==13.0.0` `CVE-2026-137940` (transitive dependency of `streamlit==1.69.0`) with **no fix version available**. Recorded transparently in `docs/SECURITY.md`; mitigated because SkyGuard accepts zero image uploads.
- **Failure & Fix**: Streamlit `AppTest` caught `Rejected Telemetry` metric showing `2` instead of `3` (because replayed `T021` kept `accepted=1` in the `telemetry` table to preserve foreign keys). Fixed `app.py` to count `telemetry_rejected` alerts (`3`), matching the alerts list.
- **Failure & Fix**: Replaced deprecated `datetime.utcnow()` calls in `skyguard/store.py` and `skyguard/pipeline.py` with `datetime.now(timezone.utc)`.
- **Failure & Fix**: Live Gemini evaluation initially failed with `400 INVALID_ARGUMENT` (`Unknown name "additional_properties"` from Pydantic `extra="forbid"`) and then `400` (`too many states for serving` with full `model_json_schema()` on `gemini-3.5-flash-lite`). Fixed by sending a lightweight `_GEMINI_RESPONSE_SCHEMA` over the wire while still validating strictly via `ModelExtractionPayload.model_validate(...)` locally.
- **Observation**: During live evaluation on 2026-12-31, `gemini-3.8-flash` returned `503`/`504` high-demand errors; automatic backup fallback switched cleanly to `gemini-3.5-flash-lite`.
- **Result**: Saved real live Gemini evaluation in `results/evaluation_gemini.json` and `results/evaluation_gemini.md` (`gemini-3.5-flash-lite`, Sample Day F1 `1.0000` with 32 gemini / 4 rules fallback on `429`; Paraphrased F1 `0.8696`, Recall `0.7692`, Precision `1.0000` with 11 gemini / 1 rules fallback on `429` at `P012`).
- **Fixes (TDD, 5 failing tests first)**: Fixed existential `"was there / were there"` zone misrouting, unknown objects falling back to prior zone events, clause-scoped negation across contrastive conjunctions, added configurable deterministic `suspicious_activity` rule (`weapon`, `breaking in`, `climbing`, `fighting`, `smoke`), and ordered summary alerts so intrusions precede telemetry faults. Saved post-fix rerun separately in `results/evaluation_after_fixes.*` (`36 passed`, `bandit` `0` issues).
- **Polish fixes (4 tests added)**: Routed `"Were there any drone problems?"` to all 3 telemetry/drone alert types with evidence IDs, added `"not a single person"` / `"not armed"` negations, added `gun`/`knife`/bounded `"breaking a ... window"` patterns (no false positives on `"breaking for lunch"` or `"not armed"`), and folded `F028`'s climbing detail into its single `restricted_zone` alert. Saved rerun in `results/evaluation_latest.*` (`40 passed`, `bandit` `0` issues, Alert Rules `TP=15, FP=0, FN=0`).
- **Scaling note**: Documented that per-frame processing slows as the day grows because `recompute_memory_and_alerts()` rescans stored frames on each batch.
