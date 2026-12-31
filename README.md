# SkyGuard

A secure, zero-cost drone-event monitor for a single fixed property. SkyGuard reads simulated video-frame descriptions and signed telemetry, remembers entity history across the day, raises deterministic explainable alerts, indexes every frame in SQLite, and answers plain-English questions with verified frame citations.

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
1. **Today**: one-sentence summary, open alerts sorted by severity (with `Acknowledge`, `Resolve`, and `Reopen` buttons), tracked provisional entities, and chronological timeline.
2. **Frames**: filter by zone, object, keyword, and allowlisted sort; inspect individual frame details and extraction source; export CSV with formula neutralisation.
3. **Ask**: clickable example questions and free-text Q&A mapped to fixed filter intents with verified frame-ID citations.
4. **Try it**: add custom simulated frames (up to 100/session), replay the sample day, reset the session, and inspect session quota, telemetry verification, and audit logs.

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
