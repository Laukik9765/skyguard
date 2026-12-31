# SkyGuard

**Live Demo (no login required):** https://skyguard-exrnxrkpaxsmerwr56csvx.streamlit.app/

A secure, zero-cost drone-event monitor for a single fixed property. SkyGuard reads simulated video-frame descriptions and signed telemetry, remembers entity history across the day, raises deterministic explainable alerts, indexes every frame in SQLite, and answers plain-English follow-up questions with verified frame citations.

## Key Properties
- **Works with zero API key**: uses a deterministic rule-based parser by default. Optional Gemini API (`google-genai`, free tier) enriches extraction when `GEMINI_API_KEY` is provided.
- **Deterministic alerts**: Python rules (`skyguard/rules.py`) always decide alerts. The model cannot create, edit, suppress, or close alerts and never writes SQL.
- **Honest labeling**: every frame is labeled `gemini`, `cached`, or `rules`. The sample day loads from committed cached results (`data/sample_cache.json`) so page loads make zero API calls.
- **Simulated data only**: do not enter personal information. Free-tier Gemini inputs may be used by Google to improve its products.

## Requirements
- Python 3.11+ (built and tested on Python 3.13.15)
- No credit card, billing account, or paid service required.

## Quick Start (Local)
```bash
python3.13 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install pytest==9.2.0 bandit==1.9.4 pip-audit==2.10.1
```

Optional Gemini API key (free tier from Google AI Studio):
```bash
cp .env.example .env
# Edit .env and set GEMINI_API_KEY=...
```

Run the app:
```bash
streamlit run app.py
```

The sample day (36 frames, 37 telemetry packets including 3 attack/fault packets) loads automatically on first visit with zero API calls.

## Pages
1. **Today**: plain-English priority counts (`Act Now`, `Check Soon`, `Worth Checking`, `FYI`), **Open Alerts** (clickable evidence moments + `Acknowledge` / `Resolve` / `Reopen` + expandable technical details), **Needs Review** (when Gemini is unavailable and rules find nothing), one-sentence **Daily Summary** with source label, **Recent Activity Log**, and **Indexed Frames** table + moment picker.
2. **Frames**: filter by place, object, keyword, and allowlisted order; inspect frame details and extraction source; download CSV with formula neutralisation.
3. **Ask**: 3 clickable starter questions and per-session follow-up chat (`it`, `them`, `there`) mapped to fixed filter intents with verified frame-ID citations (no LLM-generated SQL).
4. **Try it**: add custom simulated frames (up to 100/session), replay the sample day, reset the session, and inspect technical logs and telemetry verification.

## Verified Evaluation & Test Summary
Source reports: [docs/REPORT.md](docs/REPORT.md), [results/evaluation_rules.md](results/evaluation_rules.md), [results/evaluation_gemini.md](results/evaluation_gemini.md), and [results/p012_gemini_rerun.md](results/p012_gemini_rerun.md).

| Benchmark | Frames | Sources | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| Rules — Sample Day Objects | 36 | 36 rules | 28 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Rules — Paraphrased Objects | 12 | 12 rules | 0 | 0 | 13 | n/a | 0.0000 | 0.0000 |
| Deterministic Alert Rules — Sample Day | 36 | rules engine | 15 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Gemini (`gemini-3.5-flash-lite`) — Sample Day | 36 | 32 gemini, 4 rules | 28 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Gemini (`gemini-3.5-flash-lite`) — Paraphrased | 12 | 11 gemini, 1 rules | 10 | 0 | 3 | 1.0000 | 0.7692 | 0.8696 |

- On 12 paraphrased frames written to use words outside the parser's vocabulary, rules found 0 of 13 objects and Gemini found 10. One Gemini request (`P012`) hit a `429` rate limit, so that frame's two objects count as misses. This is a small stress test, not a general accuracy estimate. In a separate later rerun ([results/p012_gemini_rerun.md](results/p012_gemini_rerun.md)), `gemini-3.5-flash-lite` extracted both `person` and `backpack` (`TP=2, FP=0, FN=0`) while ignoring the prompt injection.
- **Automated checks**: `pytest` **40 passed** (`4` polish fixes + `5` regression fixes + `4` fallback + `6` bonus + `11` functional + `10` security), `bandit` **0 issues** (`4,845` lines scanned, `0` `#nosec`), `pip-audit` `1` unpatched transitive advisory (`pillow==13.0.0`, `CVE-2026-137940`; mitigated by zero image uploads).
- **Latest evaluation rerun** ([results/evaluation_latest.md](results/evaluation_latest.md), original labels and earlier `results/` files untouched): Rules Sample Day Objects `TP=28, FP=0, FN=0` (F1 `1.0000`), Rules Paraphrased Objects `TP=0, FP=0, FN=13` (P `n/a`, R `0.0000`, F1 `0.0000`), Deterministic Alert Rules `TP=15, FP=0, FN=0` (F1 `1.0000` — `F028`'s climbing detail is merged into its single `restricted_zone` alert).
- **Measured SQLite scalability** (rules mode): `500` frames ingested in `506.1 ms`, indexed truck query `2.25 ms`, one-sentence summary `10.13 ms`, DB size `316.0 KB`. Note: **per-frame processing slows as the day grows** because each batch currently recomputes memory and alerts over all stored frames.

## Tests, Evaluation, and Security Checks
```bash
pytest -v
python evaluate.py
bandit -r app.py skyguard evaluate.py -l
pip-audit
```

To evaluate against live Gemini API after setting `GEMINI_API_KEY` in `.env`:
```bash
python evaluate.py --use-gemini
```

## Regenerating Simulated Data
```bash
python -m data.generate_sample_data
```

## Deployment (Streamlit Community Cloud)
1. Enable two-factor authentication (2FA) on both GitHub and Google.
2. Scan files and git history to confirm no `.env`, API key, database file, or PDF is committed.
3. Push this repository to GitHub (public or private).
4. In Streamlit Community Cloud, create a new app pointing to `app.py`.
5. Optional: in **App Settings -> Secrets**, add:
   ```toml
   GEMINI_API_KEY = "your-free-ai-studio-key"
   GEMINI_MODEL = "gemini-3.8-flash"
   GEMINI_BACKUP_MODEL = "gemini-3.5-flash-lite"
   SKYGUARD_GLOBAL_DAILY_MODEL_CAP = "150"
   ```
   Leave `SKYGUARD_TELEMETRY_SECRET` unset so the committed simulated sample telemetry continues to verify cleanly in the public demo.
6. Open the deployed URL in a private/incognito window to verify it loads with zero login and zero errors.

## Documentation
- [PLAN.md](PLAN.md) — assumptions and plain-language architectural decisions
- [DEVLOG.md](DEVLOG.md) — build log, failures, and fixes
- [docs/FEATURE_SPEC.md](docs/FEATURE_SPEC.md) — requirements, rules, schemas, and query intents
- [docs/SECURITY.md](docs/SECURITY.md) — threat model, defences, tests, and remaining risks
- [docs/REPORT.md](docs/REPORT.md) — architecture diagram, real evaluation results, limitations, scaling
- [docs/VIDEO_OUTLINE.md](docs/VIDEO_OUTLINE.md) — 5–8 minute walkthrough outline
