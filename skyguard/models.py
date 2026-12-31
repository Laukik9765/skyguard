"""Pydantic v2 schemas for frames, telemetry, detections, alerts, and answers."""

from __future__ import annotations

import math
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from skyguard.config import (
    CANONICAL_ZONES,
    MAX_DESCRIPTION_CHARS,
    MAX_DRONE_ID_CHARS,
    MAX_FRAME_ID_CHARS,
    MAX_RECORD_ID_CHARS,
    TELEMETRY_ALT_INGEST_MAX_M,
    TELEMETRY_ALT_INGEST_MIN_M,
    TELEMETRY_LAT_MAX,
    TELEMETRY_LAT_MIN,
    TELEMETRY_LON_MAX,
    TELEMETRY_LON_MIN,
)

Zone = Literal[
    "main gate",
    "garage",
    "parking",
    "warehouse",
    "perimeter",
    "restricted zone",
]
ObjectCategory = Literal["person", "vehicle", "animal", "package", "equipment", "other"]
Activity = Literal[
    "entering",
    "exiting",
    "parked",
    "standing",
    "walking",
    "pacing",
    "waiting",
    "climbing",
    "carrying",
    "moving",
    "inspecting",
    "riding",
    "passing",
    "unknown",
]
Severity = Literal["Low", "Medium", "High", "Critical"]
AlertStatus = Literal["open", "acknowledged", "resolved"]
ExtractionSource = Literal["gemini", "cached", "rules"]
TelemetryStatus = Literal["matched", "missing", "rejected"]
RuleName = Literal[
    "loitering",
    "night_presence",
    "restricted_zone",
    "night_vehicle",
    "repeat_entry",
    "altitude",
    "telemetry_lost",
    "telemetry_rejected",
    "suspicious_activity",
]


def _ensure_finite(value: float, label: str) -> float:
    if not math.isfinite(value):
        raise ValueError(f"{label} must be a finite number.")
    return value


class ModelDetectionItem(BaseModel):
    """Strict schema expected from the Gemini model (no alert or trust fields)."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    object_type: str = Field(min_length=1, max_length=40)
    category: ObjectCategory
    color: str = Field(default="", max_length=30)
    make: str = Field(default="", max_length=30)
    model: str = Field(default="", max_length=30)
    count: int = Field(default=1, ge=1, le=100)
    activity: Activity = "unknown"
    zone: Zone | None = None


class ModelExtractionPayload(BaseModel):
    """Strict JSON schema Gemini must return for a single frame."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    detections: list[ModelDetectionItem] = Field(default_factory=list, max_length=20)
    zone: Zone | None = None
    summary: str = Field(default="", max_length=200)


class ModelExplanationPayload(BaseModel):
    """Strict JSON schema Gemini may return when wording an alert explanation."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    explanation: str = Field(min_length=1, max_length=300)
    recommended_action: str = Field(min_length=1, max_length=240)


class DetectionItem(BaseModel):
    """Validated detection stored in SQLite and fed into memory/rules."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    object_type: str = Field(min_length=1, max_length=40)
    category: ObjectCategory
    color: str = Field(default="", max_length=30)
    make: str = Field(default="", max_length=30)
    model: str = Field(default="", max_length=30)
    count: int = Field(default=1, ge=1, le=100)
    activity: Activity = "unknown"
    zone: Zone | None = None
    entity_key: str = Field(default="", max_length=80)
    provisional: bool = True
    origin: Literal["rules", "gemini", "both", "cached"] = "rules"


class ExtractionResult(BaseModel):
    """Combined extraction output for one frame."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    detections: list[DetectionItem] = Field(default_factory=list, max_length=40)
    zone: Zone | None = None
    summary: str = Field(default="", max_length=240)
    source: ExtractionSource = "rules"
    model_name: str = Field(default="", max_length=80)
    disagreement: bool = False
    disagreement_note: str = Field(default="", max_length=240)
    supported_by_text: bool = True
    needs_review: bool = False
    review_priority: Literal["", "normal", "high"] = ""
    review_reason: str = Field(default="", max_length=240)


class FrameInput(BaseModel):
    """Validated video-frame text input."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    frame_id: str = Field(min_length=1, max_length=MAX_FRAME_ID_CHARS)
    timestamp: datetime
    zone: Zone
    description: str = Field(min_length=1, max_length=MAX_DESCRIPTION_CHARS)
    is_custom: bool = False

    @field_validator("zone", mode="before")
    @classmethod
    def normalize_zone(cls, value: Any) -> str:
        if not isinstance(value, str):
            raise ValueError("Zone must be text.")
        norm = " ".join(value.strip().lower().split())
        if norm not in CANONICAL_ZONES:
            raise ValueError(f"Zone must be one of: {', '.join(CANONICAL_ZONES)}.")
        return norm


class TelemetryRecord(BaseModel):
    """Validated raw telemetry packet prior to HMAC/replay/kinematics checks."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    record_id: str = Field(min_length=1, max_length=MAX_RECORD_ID_CHARS)
    drone_id: str = Field(min_length=1, max_length=MAX_DRONE_ID_CHARS)
    timestamp: datetime
    latitude: float = Field(ge=TELEMETRY_LAT_MIN, le=TELEMETRY_LAT_MAX)
    longitude: float = Field(ge=TELEMETRY_LON_MIN, le=TELEMETRY_LON_MAX)
    altitude: float = Field(ge=TELEMETRY_ALT_INGEST_MIN_M, le=TELEMETRY_ALT_INGEST_MAX_M)
    zone: Zone
    signature: str = Field(min_length=1, max_length=128)

    @field_validator("latitude", "longitude", "altitude")
    @classmethod
    def check_finite(cls, value: float, info: Any) -> float:
        return _ensure_finite(value, info.field_name)

    @field_validator("zone", mode="before")
    @classmethod
    def normalize_zone(cls, value: Any) -> str:
        if not isinstance(value, str):
            raise ValueError("Zone must be text.")
        norm = " ".join(value.strip().lower().split())
        if norm not in CANONICAL_ZONES:
            raise ValueError(f"Zone must be one of: {', '.join(CANONICAL_ZONES)}.")
        return norm


class TelemetryCheckResult(BaseModel):
    """Outcome of verifying one telemetry reading."""

    model_config = ConfigDict(extra="forbid")

    record_id: str
    accepted: bool
    reason: str = ""
    record: TelemetryRecord | None = None


class AlertRecord(BaseModel):
    """Deterministic alert record with evidence and lifecycle state."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    alert_id: str = Field(min_length=1, max_length=64)
    incident_key: str = Field(min_length=1, max_length=128)
    rule: RuleName
    severity: Severity
    status: AlertStatus = "open"
    timestamp: datetime
    last_timestamp: datetime
    zone: Zone
    entity_key: str = Field(default="", max_length=80)
    title: str = Field(min_length=1, max_length=160)
    explanation: str = Field(min_length=1, max_length=400)
    recommended_action: str = Field(min_length=1, max_length=260)
    evidence_frame_ids: list[str] = Field(default_factory=list)
    evidence_telemetry_ids: list[str] = Field(default_factory=list)
    explanation_source: ExtractionSource = "rules"


class QuestionAnswer(BaseModel):
    """Structured answer grounded in stored records with verified citations."""

    model_config = ConfigDict(extra="forbid")

    question: str
    intent: str
    answer: str
    cited_frame_ids: list[str] = Field(default_factory=list)
    matched_frames: list[dict[str, Any]] = Field(default_factory=list)
    source: ExtractionSource = "rules"
    no_match: bool = False
