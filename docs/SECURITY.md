# SkyGuard Security Documentation

No system is immune to every attack. This document records each targeted threat, the defence implemented, the test verifying it, and what residual risk remains.

## Threat Matrix

| Threat | Defence Implemented | Verification Test / Check | Remaining Risk |
|---|---|---|---|
| **API key / secret leak** | Keys live only in `.env` (local) or Streamlit Secrets (cloud). Both are in `.gitignore`. `redact_secrets()` masks configured keys and `AIza...` patterns in logs and error strings. Never sent to browser. | `test_secret_absent_from_logs_and_errors`; git history & file scan | If a key leaks externally, deleting a commit is not enough — revoke and rotate it in Google AI Studio. |
| **SQL injection** | Every SQL query in `skyguard/store.py` is completely static and parameterised (`?`). Sorting uses fixed `if/elif` branches. Server generates session DB path from validated hex session ID. | `test_sql_injection_string_stays_inert`; `bandit` (0 B608 findings) | SQLite files live on ephemeral local disk on free hosting. |
| **Prompt injection** | System instructions are separated from frame text wrapped in `<frame_text>` tags. Gemini has zero tools, zero DB access, and zero alert permissions. Deterministic Python decides all alerts; even an empty model response cannot suppress an alert. | `test_prompt_injection_cannot_suppress_alert` (frame `F033` + hijacked mock model) | Prompt injection could still influence free-text *summary* wording when live Gemini is enabled; facts and alerts remain protected. |
| **XSS / HTML / Markdown injection** | Zero `unsafe_allow_html=True` calls across `app.py` and `skyguard/`. Untrusted text is rendered via `st.text(...)` or table cells (`st.dataframe`), never `st.markdown(...)`. | `test_html_markdown_kept_plain_and_no_unsafe_html` | Depends on Streamlit's built-in escaping for `st.text` and `st.dataframe`. |
| **CSV formula injection** | `sanitize_csv_cell()` prefixes a single quote (`'`) to any cell starting with `=`, `+`, `-`, `@`, `\t`, or `\r`. | `test_csv_formula_neutralised` | Spreadsheet apps vary in how they interpret quoted cells. |
| **Oversized / malformed input** | Description ≤ 500 chars, question ≤ 300 chars, custom frames ≤ 100/session. Control chars stripped; empty input, NaN, Inf, and out-of-range coordinates rejected. Simple non-backtracking regexes only. No file uploads, URL fetches, `eval`, `exec`, `pickle`, or shell commands on input. | `test_oversized_empty_and_control_char_inputs_rejected` | Public unauthenticated demo allows repeated session resets. |
| **Spoofed / replayed / teleported telemetry** | HMAC-SHA256 verified with `hmac.compare_digest`. Rejects bad signatures, duplicate `record_id`s, out-of-order timestamps, and impossible speed/position jumps (`> 35 m/s` and `> 150 m`). Rejected packets raise `Critical` `telemetry_rejected` alerts and are never used. | `test_forged_replayed_out_of_order_and_nan_telemetry_rejected` | **Simulated only**: HMAC demo key is used when `SKYGUARD_TELEMETRY_SECRET` is unset. Not real hardware/radio drone authentication. |
| **Model hallucination / invalid JSON** | Strict Pydantic schema (`extra="forbid"`). Unsupported model objects dropped via text grounding (`check_detection_supported_by_text`); disagreement with rules keeps both supported sets and flags the frame. | `test_invalid_model_json_and_hallucination_rejected` | Synonyms in grounding check are heuristic and may still miss rare paraphrases. |
| **Abuse / quota exhaustion** | Per-session caps (`5/min`, `30/day`) + thread-safe global daily cap (default `150/day`). Input-hash cache + committed sample cache (`0` calls on load). Timeout `15 s`, max `2` retries with backoff, fallback to `rules`. | `test_rate_limits_enforced`, `test_no_key_and_api_failure_fallback` | Global cap is in-memory per process; restarts or multi-worker deployments reset it. |
| **Cross-session data bleed** | Each browser session gets a random 128-bit hex session ID and isolated SQLite file under `runtime/sessions/<id>.db`. Files older than 24 hours are purged. | `test_sessions_isolated_and_cleanup` | No login/auth: a visitor with no auth can view their own demo session. |
| **Information disclosure in errors/logs** | `.streamlit/config.toml` sets `showErrorDetails = "none"`, `enableXsrfProtection = true`, `enableCORS = true`, `toolbarMode = "minimal"`. Bounded rotating log (`1 MB`, 2 backups) excludes secrets and full user descriptions. | Code review + Streamlit config verification | Local logs sit on host disk; free hosting logs are managed by the platform. |
| **Supply chain / static analysis** | Minimal pinned dependencies (`streamlit==1.69.0`, `google-genai==3.12.0`, `pydantic==2.14.4`). Ran `bandit` and `pip-audit`. | `bandit` (0 findings at Low/Medium/High); `pip-audit` (recorded below) | See `pip-audit` advisory below. |

## Security Scan Results (2026-12-31)
- **`bandit -r app.py skyguard evaluate.py -l`**: **0 issues identified** (High: 0, Medium: 0, Low: 0; 0 `#nosec` suppressions; 3,747 lines scanned).
- **`pip-audit`**: 1 advisory found in transitive dependency `pillow==13.0.0` (`CVE-2026-137940`, **no fix version available** as of 2026-12-31). `pillow` is pulled in transitively by `streamlit==1.69.0`. **Mitigation / rationale**: SkyGuard disables file uploads and never decodes or processes user-supplied images. Monitor for a patched `pillow` release compatible with `streamlit` and upgrade once published.

## Data Privacy Notice
- All included frames and telemetry are simulated.
- Users are warned in the UI not to enter personal information because **Google's Gemini API free tier may use submitted prompts and outputs to improve its products**.

## Account Hygiene Reminders
- Enable **two-factor authentication (2FA)** on both GitHub and Google accounts before pushing or deploying.
- Never commit `.env`, `.streamlit/secrets.toml`, `*.db`, or assignment PDFs.
