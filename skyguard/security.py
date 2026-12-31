"""Security helpers: sanitisation, HMAC telemetry checks, rate limits, CSV safety, logs."""

from __future__ import annotations

import hashlib
import hmac
import logging
import math
import re
import threading
import time
from collections import deque
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from skyguard.config import (
    CANONICAL_ZONES,
    LOG_FILE,
    MAX_DESCRIPTION_CHARS,
    MAX_LOG_BACKUPS,
    MAX_LOG_BYTES,
    MAX_QUESTION_CHARS,
    MAX_DRONE_SPEED_MPS,
    MIN_JUMP_CHECK_DISTANCE_M,
    SESSION_MODEL_CALLS_PER_DAY,
    SESSION_MODEL_CALLS_PER_MINUTE,
)
from skyguard.models import TelemetryCheckResult, TelemetryRecord

# Simple, non-backtracking regexes for control characters and whitespace.
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_COLLAPSE_WS_RE = re.compile(r"[ \t\r\n]+")
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_SAFE_SESSION_ID_RE = re.compile(r"^[a-f0-9]{16,64}$")
_SAFE_FRAME_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_SAFE_RECORD_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
_API_KEY_PATTERN = re.compile(r"AIza[0-9A-Za-z_\-]{20,}")

_LOGGER_LOCK = threading.Lock()
_CONFIGURED_LOGGER: logging.Logger | None = None
_EXTRA_SECRETS: list[str] = []


def register_secret_for_redaction(secret: str) -> None:
    """Register a secret string so log messages always redact it."""
    if not secret or len(secret) < 8:
        return
    with _LOGGER_LOCK:
        if secret not in _EXTRA_SECRETS:
            _EXTRA_SECRETS.append(secret)


def redact_secrets(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    """Remove known secrets and Google API key shapes from arbitrary text."""
    if not text:
        return ""
    cleaned = _API_KEY_PATTERN.sub("[REDACTED_KEY]", str(text))
    with _LOGGER_LOCK:
        secrets_to_hide = list(_EXTRA_SECRETS)
    for secret in (*secrets_to_hide, *extra_secrets):
        if secret and len(secret) >= 8:
            cleaned = cleaned.replace(secret, "[REDACTED]")
    return cleaned


def get_logger(log_path: Path | None = None) -> logging.Logger:
    """Return a bounded rotating logger for security/operational events."""
    global _CONFIGURED_LOGGER
    with _LOGGER_LOCK:
        if _CONFIGURED_LOGGER is not None and log_path is None:
            return _CONFIGURED_LOGGER
        target = log_path or LOG_FILE
        target.parent.mkdir(parents=True, exist_ok=True)
        logger_name = "skyguard" if log_path is None else f"skyguard.{hashlib.sha256(str(target).encode()).hexdigest()[:8]}"
        logger = logging.getLogger(logger_name)
        logger.setLevel(logging.INFO)
        logger.propagate = False
        if not logger.handlers:
            handler = RotatingFileHandler(
                target,
                maxBytes=MAX_LOG_BYTES,
                backupCount=MAX_LOG_BACKUPS,
                encoding="utf-8",
            )
            handler.setFormatter(
                logging.Formatter("%(asctime)s %(levelname)s %(message)s")
            )
            logger.addHandler(handler)
        if log_path is None:
            _CONFIGURED_LOGGER = logger
        return logger


def log_security_event(
    event: str,
    detail: str = "",
    *,
    logger: logging.Logger | None = None,
) -> None:
    """Write a short, redacted security event without full user content or secrets."""
    target_logger = logger or get_logger()
    safe_event = _CONTROL_CHARS_RE.sub("", event)[:64]
    safe_detail = redact_secrets(_CONTROL_CHARS_RE.sub(" ", detail))[:180]
    target_logger.info("event=%s detail=%s", safe_event, safe_detail)


def sanitise_text(
    raw: Any,
    *,
    max_length: int,
    field_name: str = "input",
    allow_empty: bool = False,
) -> str:
    """Strip control chars, collapse whitespace, enforce type/length limits."""
    if not isinstance(raw, str):
        raise ValueError(f"{field_name} must be plain text.")
    cleaned = _CONTROL_CHARS_RE.sub("", raw)
    cleaned = _COLLAPSE_WS_RE.sub(" ", cleaned).strip()
    if not cleaned:
        if allow_empty:
            return ""
        raise ValueError(f"{field_name} cannot be empty.")
    if len(cleaned) > max_length:
        raise ValueError(f"{field_name} exceeds maximum length of {max_length} characters.")
    return cleaned


def sanitise_description(raw: Any) -> str:
    return sanitise_text(
        raw,
        max_length=MAX_DESCRIPTION_CHARS,
        field_name="Frame description",
    )


def sanitise_question(raw: Any) -> str:
    return sanitise_text(
        raw,
        max_length=MAX_QUESTION_CHARS,
        field_name="Question",
    )


def sanitise_zone(raw: Any) -> str:
    cleaned = sanitise_text(raw, max_length=40, field_name="Zone").lower()
    if cleaned not in CANONICAL_ZONES:
        raise ValueError(f"Zone must be one of: {', '.join(CANONICAL_ZONES)}.")
    return cleaned


def validate_identifier(raw: Any, kind: str = "frame") -> str:
    cleaned = sanitise_text(raw, max_length=40, field_name=f"{kind} ID")
    pattern = _SAFE_FRAME_ID_RE if kind == "frame" else _SAFE_RECORD_ID_RE
    if not pattern.match(cleaned):
        raise ValueError(f"Invalid {kind} ID format.")
    return cleaned


def validate_session_id(session_id: str) -> str:
    if not isinstance(session_id, str) or not _SAFE_SESSION_ID_RE.match(session_id):
        raise ValueError("Invalid session identifier.")
    return session_id


def parse_timestamp(raw: Any) -> datetime:
    """Parse ISO-8601 timestamp into a naive local-property datetime (no TZ confusion)."""
    if isinstance(raw, datetime):
        return raw.replace(tzinfo=None)
    if not isinstance(raw, str):
        raise ValueError("Timestamp must be an ISO-8601 string.")
    cleaned = sanitise_text(raw, max_length=40, field_name="Timestamp")
    try:
        parsed = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("Invalid timestamp format.") from exc
    return parsed.replace(tzinfo=None)


def sanitize_csv_cell(value: Any) -> str:
    """Neutralise spreadsheet formula injection in CSV exports."""
    text = "" if value is None else str(value)
    text = _CONTROL_CHARS_RE.sub("", text)
    if text and text[0] in _CSV_FORMULA_PREFIXES:
        return "'" + text
    return text


def format_plain_text_for_ui(value: Any, max_length: int = 500) -> str:
    """Ensure untrusted strings stay inert plain text in UI displays."""
    if value is None:
        return ""
    text = _CONTROL_CHARS_RE.sub("", str(value))
    return text[:max_length]


def hash_input(text: str) -> str:
    """Stable SHA-256 hash used as cache key."""
    return hashlib.sha256(text.strip().lower().encode("utf-8")).hexdigest()


def canonical_telemetry_payload(
    *,
    record_id: str,
    drone_id: str,
    timestamp: datetime,
    latitude: float,
    longitude: float,
    altitude: float,
    zone: str,
) -> str:
    """Canonical string representation signed by HMAC-SHA256."""
    ts_str = timestamp.replace(tzinfo=None).isoformat(timespec="seconds")
    return (
        f"{record_id}|{drone_id}|{ts_str}|"
        f"{latitude:.6f}|{longitude:.6f}|{altitude:.2f}|{zone.strip().lower()}"
    )


def sign_telemetry(payload: str, hmac_key: str) -> str:
    """Compute hex HMAC-SHA256 signature for simulated telemetry packets."""
    return hmac.new(
        hmac_key.encode("utf-8"),
        payload.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_telemetry_signature(record: TelemetryRecord, hmac_key: str) -> bool:
    """Constant-time HMAC verification using hmac.compare_digest."""
    payload = canonical_telemetry_payload(
        record_id=record.record_id,
        drone_id=record.drone_id,
        timestamp=record.timestamp,
        latitude=record.latitude,
        longitude=record.longitude,
        altitude=record.altitude,
        zone=record.zone,
    )
    expected = sign_telemetry(payload, hmac_key)
    return hmac.compare_digest(expected, record.signature.strip().lower())


def haversine_meters(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance between two GPS coordinates in meters."""
    radius = 6_371_000.0
    p1 = math.radians(lat1)
    p2 = math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = (
        math.sin(dp / 2.0) ** 2
        + math.cos(p1) * math.cos(p2) * math.sin(dl / 2.0) ** 2
    )
    c = 2.0 * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a)))
    return radius * c


class TelemetryVerifier:
    """Stateful verifier checking HMAC signature, replay IDs, order, and kinematics."""

    def __init__(self, hmac_key: str) -> None:
        self._hmac_key = hmac_key
        self._seen_ids: set[str] = set()
        self._last_accepted: dict[str, TelemetryRecord] = {}

    def verify(self, raw: dict[str, Any]) -> TelemetryCheckResult:
        raw_id = str(raw.get("record_id", "unknown"))[:40]
        try:
            record = TelemetryRecord.model_validate(raw)
        except Exception as exc:
            log_security_event("telemetry_schema_rejected", f"id={raw_id}")
            return TelemetryCheckResult(
                record_id=raw_id,
                accepted=False,
                reason=f"Invalid telemetry fields or out-of-range numeric value ({type(exc).__name__}).",
            )

        if not verify_telemetry_signature(record, self._hmac_key):
            log_security_event("telemetry_bad_signature", f"id={record.record_id}")
            return TelemetryCheckResult(
                record_id=record.record_id,
                accepted=False,
                reason="Bad HMAC-SHA256 signature.",
                record=record,
            )

        if record.record_id in self._seen_ids:
            log_security_event("telemetry_replay", f"id={record.record_id}")
            return TelemetryCheckResult(
                record_id=record.record_id,
                accepted=False,
                reason="Replayed record_id detected.",
                record=record,
            )

        prev = self._last_accepted.get(record.drone_id)
        if prev is not None:
            dt = (record.timestamp - prev.timestamp).total_seconds()
            if dt < 0:
                log_security_event("telemetry_out_of_order", f"id={record.record_id}")
                return TelemetryCheckResult(
                    record_id=record.record_id,
                    accepted=False,
                    reason="Out-of-order telemetry timestamp.",
                    record=record,
                )
            dist = haversine_meters(
                prev.latitude, prev.longitude, record.latitude, record.longitude
            )
            if dt == 0 and dist > 20.0:
                log_security_event("telemetry_impossible_jump", f"id={record.record_id}")
                return TelemetryCheckResult(
                    record_id=record.record_id,
                    accepted=False,
                    reason=f"Impossible position jump of {dist:.0f} m at zero elapsed time.",
                    record=record,
                )
            if dt > 0:
                speed = dist / dt
                if speed > MAX_DRONE_SPEED_MPS and dist > MIN_JUMP_CHECK_DISTANCE_M:
                    log_security_event(
                        "telemetry_impossible_speed",
                        f"id={record.record_id} speed={speed:.1f}mps",
                    )
                    return TelemetryCheckResult(
                        record_id=record.record_id,
                        accepted=False,
                        reason=(
                            f"Impossible movement: {dist:.0f} m in {dt:.0f} s "
                            f"({speed:.1f} m/s exceeds {MAX_DRONE_SPEED_MPS:.0f} m/s)."
                        ),
                        record=record,
                    )

        self._seen_ids.add(record.record_id)
        self._last_accepted[record.drone_id] = record
        return TelemetryCheckResult(
            record_id=record.record_id,
            accepted=True,
            reason="ok",
            record=record,
        )


class GlobalDailyRateLimiter:
    """Thread-safe app-wide daily cap shared across all sessions."""

    def __init__(self, daily_cap: int) -> None:
        self._lock = threading.Lock()
        self._daily_cap = max(1, daily_cap)
        self._day = _utc_day()
        self._count = 0

    def _roll_if_needed(self) -> None:
        today = _utc_day()
        if today != self._day:
            self._day = today
            self._count = 0

    def allow_and_record(self) -> bool:
        with self._lock:
            self._roll_if_needed()
            if self._count >= self._daily_cap:
                return False
            self._count += 1
            return True

    def remaining(self) -> int:
        with self._lock:
            self._roll_if_needed()
            return max(0, self._daily_cap - self._count)


class SessionRateLimiter:
    """Per-session rate limiter enforcing per-minute and per-day caps."""

    def __init__(
        self,
        per_minute: int = SESSION_MODEL_CALLS_PER_MINUTE,
        per_day: int = SESSION_MODEL_CALLS_PER_DAY,
    ) -> None:
        self._lock = threading.Lock()
        self._per_minute = max(1, per_minute)
        self._per_day = max(1, per_day)
        self._recent: deque[float] = deque()
        self._day = _utc_day()
        self._day_count = 0

    def _roll_if_needed(self, now: float) -> None:
        today = _utc_day()
        if today != self._day:
            self._day = today
            self._day_count = 0
        cutoff = now - 60.0
        while self._recent and self._recent[0] <= cutoff:
            self._recent.popleft()

    def allow_and_record(self, now: float | None = None) -> tuple[bool, str]:
        current = time.monotonic() if now is None else now
        with self._lock:
            self._roll_if_needed(current)
            if len(self._recent) >= self._per_minute:
                return False, "session_per_minute_limit"
            if self._day_count >= self._per_day:
                return False, "session_per_day_limit"
            self._recent.append(current)
            self._day_count += 1
            return True, "ok"

    def stats(self) -> dict[str, int]:
        now = time.monotonic()
        with self._lock:
            self._roll_if_needed(now)
            return {
                "used_minute": len(self._recent),
                "limit_minute": self._per_minute,
                "used_day": self._day_count,
                "limit_day": self._per_day,
            }


def _utc_day() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def cleanup_old_session_dbs(sessions_dir: Path, ttl_hours: int = 24) -> int:
    """Delete session SQLite files older than ttl_hours."""
    if not sessions_dir.is_dir():
        return 0
    cutoff = time.time() - (ttl_hours * 3600)
    removed = 0
    for path in sessions_dir.iterdir():
        if not path.is_file():
            continue
        if path.suffix not in (".db", ".db-wal", ".db-shm"):
            continue
        try:
            if path.stat().st_mtime < cutoff:
                path.unlink(missing_ok=True)
                removed += 1
        except OSError:
            continue
    return removed
