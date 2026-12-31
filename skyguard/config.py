"""Application settings, constants, and alert thresholds."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Final

BASE_DIR: Final[Path] = Path(__file__).resolve().parent.parent
DATA_DIR: Final[Path] = BASE_DIR / "data"
RUNTIME_DIR: Final[Path] = BASE_DIR / "runtime"
SESSIONS_DIR: Final[Path] = RUNTIME_DIR / "sessions"
LOG_FILE: Final[Path] = RUNTIME_DIR / "skyguard.log"
SAMPLE_FRAMES_PATH: Final[Path] = DATA_DIR / "frames.json"
SAMPLE_TELEMETRY_PATH: Final[Path] = DATA_DIR / "telemetry.json"
SAMPLE_LABELS_PATH: Final[Path] = DATA_DIR / "labels.json"
SAMPLE_CACHE_PATH: Final[Path] = DATA_DIR / "sample_cache.json"
PARAPHRASED_FRAMES_PATH: Final[Path] = DATA_DIR / "paraphrased_frames.json"
PARAPHRASED_LABELS_PATH: Final[Path] = DATA_DIR / "paraphrased_labels.json"

CANONICAL_ZONES: Final[tuple[str, ...]] = (
    "main gate",
    "garage",
    "parking",
    "warehouse",
    "perimeter",
    "restricted zone",
)

# Input limits
MAX_DESCRIPTION_CHARS: Final[int] = 500
MAX_QUESTION_CHARS: Final[int] = 300
MAX_CUSTOM_FRAMES_PER_SESSION: Final[int] = 100
MAX_FRAME_ID_CHARS: Final[int] = 32
MAX_RECORD_ID_CHARS: Final[int] = 40
MAX_DRONE_ID_CHARS: Final[int] = 32

# Telemetry & alert rule thresholds
TELEMETRY_MAX_DELTA_SECONDS: Final[int] = 30
ALTITUDE_MIN_M: Final[float] = 10.0
ALTITUDE_MAX_M: Final[float] = 50.0
MAX_DRONE_SPEED_MPS: Final[float] = 35.0
MIN_JUMP_CHECK_DISTANCE_M: Final[float] = 150.0
TELEMETRY_LAT_MIN: Final[float] = -90.0
TELEMETRY_LAT_MAX: Final[float] = 90.0
TELEMETRY_LON_MIN: Final[float] = -180.0
TELEMETRY_LON_MAX: Final[float] = 180.0
TELEMETRY_ALT_INGEST_MIN_M: Final[float] = -50.0
TELEMETRY_ALT_INGEST_MAX_M: Final[float] = 1000.0

LOITERING_MIN_MINUTES: Final[int] = 5
LOITERING_MIN_FRAMES: Final[int] = 2
LOITERING_MAX_GAP_MINUTES: Final[int] = 5

NIGHT_START_HOUR: Final[int] = 0
NIGHT_END_HOUR: Final[int] = 5  # 00:00 <= time < 05:00

REPEAT_ENTRY_THRESHOLD: Final[int] = 2
RESTRICTED_CRITICAL_PEOPLE_COUNT: Final[int] = 2

# Configurable deterministic suspicious-activity alert keywords & bounded patterns
SUSPICIOUS_ACTIVITY_KEYWORDS: Final[tuple[str, ...]] = (
    "weapon",
    "gun",
    "knife",
    "knives",
    "breaking in",
    "breaking into",
    "break-in",
    "break in",
    "climbing",
    "climb",
    "fighting",
    "smoke",
)
SUSPICIOUS_CRITICAL_KEYWORDS: Final[tuple[str, ...]] = (
    "weapon",
    "gun",
    "knife",
    "knives",
    "breaking in",
    "breaking into",
    "break-in",
    "break in",
    "breaking entry",
)
# Bounded, non-backtracking phrase patterns: (regex, label, severity)
SUSPICIOUS_ACTIVITY_PATTERNS: Final[tuple[tuple[str, str, str], ...]] = (
    (
        r"\bbreaking\s+(?:a|an|the)\s+(?:[a-z]+\s+){0,2}(?:window|door|lock|glass|fence|gate)\b",
        "breaking entry",
        "Critical",
    ),
)

# Model & quota limits
DEFAULT_GEMINI_MODEL: Final[str] = "gemini-3.8-flash"
DEFAULT_BACKUP_GEMINI_MODEL: Final[str] = "gemini-3.5-flash-lite"
ALLOWED_GEMINI_MODELS: Final[tuple[str, ...]] = (
    "gemini-3.8-flash",
    "gemini-3.5-flash-lite",
)
SESSION_MODEL_CALLS_PER_MINUTE: Final[int] = 5
SESSION_MODEL_CALLS_PER_DAY: Final[int] = 30
DEFAULT_GLOBAL_DAILY_MODEL_CAP: Final[int] = 150
MODEL_TIMEOUT_SECONDS: Final[float] = 15.0
MODEL_MAX_RETRIES: Final[int] = 2
MODEL_RETRY_BACKOFF_SECONDS: Final[float] = 1.0

# Storage & logging limits
SQLITE_BUSY_TIMEOUT_MS: Final[int] = 5000
SESSION_DB_TTL_HOURS: Final[int] = 24
MAX_LOG_BYTES: Final[int] = 1_000_000
MAX_LOG_BACKUPS: Final[int] = 2

# Demo HMAC key used ONLY to authenticate the committed simulated telemetry file
# when SKYGUARD_TELEMETRY_SECRET is not set. Real deployments must inject a secret.
SIMULATED_DEMO_LINK_TAG: Final[str] = "skyguard-simulated-demo-hmac-v1"

# Property center coordinates used for simulated telemetry (fictional test site)
DEMO_PROPERTY_LAT: Final[float] = 37.4220
DEMO_PROPERTY_LON: Final[float] = -122.0840

_ENV_KEY_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")


def load_dotenv_file(env_path: Path | None = None) -> None:
    """Load simple KEY=VALUE lines from .env without overriding real env vars."""
    path = env_path or (BASE_DIR / ".env")
    if not path.is_file():
        return
    try:
        content = path.read_text(encoding="utf-8")
    except OSError:
        return
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not _ENV_KEY_RE.match(key):
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key not in os.environ:
            os.environ[key] = value


def _read_streamlit_secret(name: str) -> str:
    """Safely check Streamlit secrets if running inside Streamlit."""
    try:
        import streamlit as st  # local import keeps core CLI/tests fast

        val = st.secrets.get(name, "")
        return str(val).strip() if val is not None else ""
    except Exception:
        return ""


@dataclass(frozen=True)
class Settings:
    """Resolved runtime configuration."""

    gemini_api_key: str
    gemini_model: str
    gemini_backup_model: str
    telemetry_hmac_key: str
    global_daily_model_cap: int
    telemetry_key_is_demo: bool

    @property
    def has_api_key(self) -> bool:
        return bool(self.gemini_api_key)

    def redact(self, text: str) -> str:
        """Replace configured secrets inside any log or error text."""
        result = text
        if self.gemini_api_key:
            result = result.replace(self.gemini_api_key, "[REDACTED_KEY]")
        if self.telemetry_hmac_key and not self.telemetry_key_is_demo:
            result = result.replace(self.telemetry_hmac_key, "[REDACTED_HMAC_KEY]")
        return result


def get_settings() -> Settings:
    """Read settings from environment (with .env fallback) and Streamlit secrets."""
    load_dotenv_file()

    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        api_key = _read_streamlit_secret("GEMINI_API_KEY")

    model = os.environ.get("GEMINI_MODEL", "").strip()
    if not model:
        model = _read_streamlit_secret("GEMINI_MODEL") or DEFAULT_GEMINI_MODEL

    backup_model = os.environ.get("GEMINI_BACKUP_MODEL", "").strip()
    if not backup_model:
        backup_model = (
            _read_streamlit_secret("GEMINI_BACKUP_MODEL") or DEFAULT_BACKUP_GEMINI_MODEL
        )

    raw_hmac = os.environ.get("SKYGUARD_TELEMETRY_SECRET", "").strip()
    if not raw_hmac:
        raw_hmac = _read_streamlit_secret("SKYGUARD_TELEMETRY_SECRET")
    is_demo = not bool(raw_hmac)
    hmac_key = raw_hmac or SIMULATED_DEMO_LINK_TAG

    raw_cap = os.environ.get("SKYGUARD_GLOBAL_DAILY_MODEL_CAP", "").strip()
    if not raw_cap:
        raw_cap = _read_streamlit_secret("SKYGUARD_GLOBAL_DAILY_MODEL_CAP")
    try:
        cap = int(raw_cap) if raw_cap else DEFAULT_GLOBAL_DAILY_MODEL_CAP
    except ValueError:
        cap = DEFAULT_GLOBAL_DAILY_MODEL_CAP
    cap = max(1, min(cap, 1000))

    return Settings(
        gemini_api_key=api_key,
        gemini_model=model,
        gemini_backup_model=backup_model,
        telemetry_hmac_key=hmac_key,
        global_daily_model_cap=cap,
        telemetry_key_is_demo=is_demo,
    )
