"""SQLite storage layer: all SQL lives here, parameterised only, with allowlisted filters."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from skyguard.config import (
    CANONICAL_ZONES,
    SESSIONS_DIR,
    SQLITE_BUSY_TIMEOUT_MS,
)
from skyguard.models import (
    AlertRecord,
    AlertStatus,
    DetectionItem,
    ExtractionResult,
    FrameInput,
    TelemetryRecord,
)
from skyguard.security import validate_session_id

# Allowlisted statuses (sorting uses static SQL branches).
_VALID_STATUSES: frozenset[str] = frozenset({"open", "acknowledged", "resolved"})


def build_session_db_path(session_id: str, sessions_dir: Path | None = None) -> Path:
    """Server-generated SQLite path scoped to a validated random session ID."""
    safe_id = validate_session_id(session_id)
    base = sessions_dir or SESSIONS_DIR
    base.mkdir(parents=True, exist_ok=True)
    resolved = (base / f"{safe_id}.db").resolve()
    if resolved.parent != base.resolve():
        raise ValueError("Resolved database path escaped sessions directory.")
    return resolved


class SkyGuardStore:
    """Thread-safe-per-connection SQLite repository for SkyGuard."""

    def __init__(self, db_path: Path | str, *, in_memory: bool = False) -> None:
        self.is_memory_fallback = in_memory
        self._mem_conn: sqlite3.Connection | None = None
        if in_memory:
            self.db_path = Path(":memory:")
            conn = sqlite3.connect(
                ":memory:",
                timeout=SQLITE_BUSY_TIMEOUT_MS / 1000.0,
                isolation_level=None,
                check_same_thread=False,
            )
            conn.row_factory = sqlite3.Row
            conn.execute(f"PRAGMA busy_timeout = {int(SQLITE_BUSY_TIMEOUT_MS)}")
            conn.execute("PRAGMA foreign_keys = ON")
            self._mem_conn = conn
        else:
            self.db_path = Path(db_path)
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @classmethod
    def create_with_fallback(cls, db_path: Path) -> "SkyGuardStore":
        """Open a disk SQLite DB, falling back to in-memory SQLite if disk storage fails."""
        try:
            return cls(db_path, in_memory=False)
        except (OSError, sqlite3.Error):
            return cls(":memory:", in_memory=True)

    def _connect(self) -> sqlite3.Connection:
        if self._mem_conn is not None:
            return self._mem_conn
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=SQLITE_BUSY_TIMEOUT_MS / 1000.0,
            isolation_level=None,  # explicit transactions
        )
        conn.row_factory = sqlite3.Row
        conn.execute(f"PRAGMA busy_timeout = {int(SQLITE_BUSY_TIMEOUT_MS)}")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute("BEGIN")
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS telemetry (
                        record_id TEXT PRIMARY KEY,
                        drone_id TEXT NOT NULL,
                        timestamp TEXT NOT NULL,
                        latitude REAL NOT NULL CHECK (latitude BETWEEN -90 AND 90),
                        longitude REAL NOT NULL CHECK (longitude BETWEEN -180 AND 180),
                        altitude REAL NOT NULL CHECK (altitude BETWEEN -50 AND 1000),
                        zone TEXT NOT NULL,
                        signature TEXT NOT NULL,
                        accepted INTEGER NOT NULL CHECK (accepted IN (0, 1)),
                        rejection_reason TEXT NOT NULL DEFAULT ''
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS frames (
                        frame_id TEXT PRIMARY KEY,
                        timestamp TEXT NOT NULL,
                        zone TEXT NOT NULL,
                        description TEXT NOT NULL,
                        is_custom INTEGER NOT NULL DEFAULT 0 CHECK (is_custom IN (0, 1)),
                        telemetry_record_id TEXT REFERENCES telemetry(record_id),
                        telemetry_status TEXT NOT NULL CHECK (telemetry_status IN ('matched', 'missing', 'rejected')),
                        telemetry_delta_seconds REAL,
                        altitude REAL,
                        extraction_source TEXT NOT NULL CHECK (extraction_source IN ('gemini', 'cached', 'rules')),
                        model_name TEXT NOT NULL DEFAULT '',
                        summary TEXT NOT NULL DEFAULT '',
                        disagreement INTEGER NOT NULL DEFAULT 0 CHECK (disagreement IN (0, 1)),
                        disagreement_note TEXT NOT NULL DEFAULT '',
                        supported_by_text INTEGER NOT NULL DEFAULT 1 CHECK (supported_by_text IN (0, 1)),
                        needs_review INTEGER NOT NULL DEFAULT 0 CHECK (needs_review IN (0, 1)),
                        review_priority TEXT NOT NULL DEFAULT '' CHECK (review_priority IN ('', 'normal', 'high')),
                        review_reason TEXT NOT NULL DEFAULT ''
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS detections (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        frame_id TEXT NOT NULL REFERENCES frames(frame_id) ON DELETE CASCADE,
                        object_type TEXT NOT NULL,
                        category TEXT NOT NULL CHECK (category IN ('person', 'vehicle', 'animal', 'package', 'equipment', 'other')),
                        color TEXT NOT NULL DEFAULT '',
                        make TEXT NOT NULL DEFAULT '',
                        model TEXT NOT NULL DEFAULT '',
                        count INTEGER NOT NULL DEFAULT 1 CHECK (count >= 1 AND count <= 100),
                        activity TEXT NOT NULL DEFAULT 'unknown',
                        zone TEXT NOT NULL,
                        entity_key TEXT NOT NULL DEFAULT '',
                        provisional INTEGER NOT NULL DEFAULT 1 CHECK (provisional IN (0, 1)),
                        origin TEXT NOT NULL DEFAULT 'rules'
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS alerts (
                        alert_id TEXT PRIMARY KEY,
                        incident_key TEXT NOT NULL UNIQUE,
                        rule TEXT NOT NULL,
                        severity TEXT NOT NULL CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
                        status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved')),
                        timestamp TEXT NOT NULL,
                        last_timestamp TEXT NOT NULL,
                        zone TEXT NOT NULL,
                        entity_key TEXT NOT NULL DEFAULT '',
                        title TEXT NOT NULL,
                        explanation TEXT NOT NULL,
                        recommended_action TEXT NOT NULL,
                        evidence_frame_ids TEXT NOT NULL,
                        evidence_telemetry_ids TEXT NOT NULL DEFAULT '[]',
                        explanation_source TEXT NOT NULL DEFAULT 'rules'
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS audit_log (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        target_id TEXT NOT NULL DEFAULT '',
                        detail TEXT NOT NULL DEFAULT ''
                    )
                    """
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_frames_time ON frames(timestamp)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_frames_zone ON frames(zone)")
                # Backfill new review columns safely for pre-existing session SQLite files.
                existing_cols = {
                    row["name"] for row in conn.execute("PRAGMA table_info(frames)").fetchall()
                }
                if "needs_review" not in existing_cols:
                    conn.execute("ALTER TABLE frames ADD COLUMN needs_review INTEGER NOT NULL DEFAULT 0")
                if "review_priority" not in existing_cols:
                    conn.execute("ALTER TABLE frames ADD COLUMN review_priority TEXT NOT NULL DEFAULT ''")
                if "review_reason" not in existing_cols:
                    conn.execute("ALTER TABLE frames ADD COLUMN review_reason TEXT NOT NULL DEFAULT ''")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_telemetry_time ON telemetry(timestamp)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_detections_frame ON detections(frame_id)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_detections_object ON detections(object_type)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_detections_category ON detections(category)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_detections_zone ON detections(zone)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_detections_entity ON detections(entity_key)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts(timestamp)")
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def reset_all(self) -> None:
        """Clear all session tables cleanly."""
        with self._connect() as conn:
            conn.execute("BEGIN")
            try:
                conn.execute("DELETE FROM detections")
                conn.execute("DELETE FROM alerts")
                conn.execute("DELETE FROM frames")
                conn.execute("DELETE FROM telemetry")
                conn.execute("DELETE FROM audit_log")
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def log_audit(self, event_type: str, target_id: str = "", detail: str = "") -> None:
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO audit_log (timestamp, event_type, target_id, detail) VALUES (?, ?, ?, ?)",
                (now, event_type[:64], target_id[:64], detail[:240]),
            )

    def save_telemetry(
        self,
        record: TelemetryRecord,
        *,
        accepted: bool,
        rejection_reason: str = "",
    ) -> None:
        """Idempotently store a telemetry reading (or rejected attempt metadata)."""
        with self._connect() as conn:
            conn.execute("BEGIN")
            try:
                conn.execute(
                    """
                    INSERT INTO telemetry (
                        record_id, drone_id, timestamp, latitude, longitude,
                        altitude, zone, signature, accepted, rejection_reason
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(record_id) DO UPDATE SET
                        accepted = CASE WHEN telemetry.accepted = 1 THEN 1 ELSE excluded.accepted END,
                        rejection_reason = CASE
                            WHEN telemetry.accepted = 1 THEN telemetry.rejection_reason
                            ELSE excluded.rejection_reason
                        END
                    """,
                    (
                        record.record_id,
                        record.drone_id,
                        record.timestamp.isoformat(timespec="seconds"),
                        record.latitude,
                        record.longitude,
                        record.altitude,
                        record.zone,
                        record.signature,
                        1 if accepted else 0,
                        rejection_reason[:200],
                    ),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def save_frame_bundle(
        self,
        frame: FrameInput,
        extraction: ExtractionResult,
        detections: list[DetectionItem],
        *,
        telemetry_record_id: str | None,
        telemetry_status: str,
        telemetry_delta_seconds: float | None,
        altitude: float | None,
    ) -> None:
        """Idempotently upsert one frame and replace its detections in one transaction."""
        with self._connect() as conn:
            conn.execute("BEGIN")
            try:
                conn.execute(
                    """
                    INSERT INTO frames (
                        frame_id, timestamp, zone, description, is_custom,
                        telemetry_record_id, telemetry_status, telemetry_delta_seconds,
                        altitude, extraction_source, model_name, summary,
                        disagreement, disagreement_note, supported_by_text,
                        needs_review, review_priority, review_reason
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(frame_id) DO UPDATE SET
                        timestamp = excluded.timestamp,
                        zone = excluded.zone,
                        description = excluded.description,
                        is_custom = excluded.is_custom,
                        telemetry_record_id = excluded.telemetry_record_id,
                        telemetry_status = excluded.telemetry_status,
                        telemetry_delta_seconds = excluded.telemetry_delta_seconds,
                        altitude = excluded.altitude,
                        extraction_source = excluded.extraction_source,
                        model_name = excluded.model_name,
                        summary = excluded.summary,
                        disagreement = excluded.disagreement,
                        disagreement_note = excluded.disagreement_note,
                        supported_by_text = excluded.supported_by_text,
                        needs_review = excluded.needs_review,
                        review_priority = excluded.review_priority,
                        review_reason = excluded.review_reason
                    """,
                    (
                        frame.frame_id,
                        frame.timestamp.isoformat(timespec="seconds"),
                        frame.zone,
                        frame.description,
                        1 if frame.is_custom else 0,
                        telemetry_record_id,
                        telemetry_status,
                        telemetry_delta_seconds,
                        altitude,
                        extraction.source,
                        extraction.model_name,
                        extraction.summary,
                        1 if extraction.disagreement else 0,
                        extraction.disagreement_note,
                        1 if extraction.supported_by_text else 0,
                        1 if extraction.needs_review else 0,
                        extraction.review_priority,
                        extraction.review_reason,
                    ),
                )
                conn.execute("DELETE FROM detections WHERE frame_id = ?", (frame.frame_id,))
                for det in detections:
                    conn.execute(
                        """
                        INSERT INTO detections (
                            frame_id, object_type, category, color, make, model,
                            count, activity, zone, entity_key, provisional, origin
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            frame.frame_id,
                            det.object_type.lower(),
                            det.category,
                            det.color.lower(),
                            det.make,
                            det.model,
                            det.count,
                            det.activity,
                            det.zone or frame.zone,
                            det.entity_key,
                            1 if det.provisional else 0,
                            det.origin,
                        ),
                    )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def upsert_alerts(self, alerts: list[AlertRecord]) -> None:
        """Idempotently store alerts while preserving user-updated status values."""
        with self._connect() as conn:
            conn.execute("BEGIN")
            try:
                for alert in alerts:
                    conn.execute(
                        """
                        INSERT INTO alerts (
                            alert_id, incident_key, rule, severity, status,
                            timestamp, last_timestamp, zone, entity_key,
                            title, explanation, recommended_action,
                            evidence_frame_ids, evidence_telemetry_ids,
                            explanation_source
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(incident_key) DO UPDATE SET
                            severity = excluded.severity,
                            last_timestamp = excluded.last_timestamp,
                            title = excluded.title,
                            explanation = excluded.explanation,
                            recommended_action = excluded.recommended_action,
                            evidence_frame_ids = excluded.evidence_frame_ids,
                            evidence_telemetry_ids = excluded.evidence_telemetry_ids,
                            explanation_source = excluded.explanation_source
                        """,
                        (
                            alert.alert_id,
                            alert.incident_key,
                            alert.rule,
                            alert.severity,
                            alert.status,
                            alert.timestamp.isoformat(timespec="seconds"),
                            alert.last_timestamp.isoformat(timespec="seconds"),
                            alert.zone,
                            alert.entity_key,
                            alert.title,
                            alert.explanation,
                            alert.recommended_action,
                            json.dumps(alert.evidence_frame_ids),
                            json.dumps(alert.evidence_telemetry_ids),
                            alert.explanation_source,
                        ),
                    )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def update_alert_status(self, alert_id: str, new_status: AlertStatus) -> bool:
        """Transition alert status and append a timestamped audit_log entry."""
        if new_status not in _VALID_STATUSES:
            raise ValueError("Invalid alert status.")
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self._connect() as conn:
            conn.execute("BEGIN")
            try:
                row = conn.execute(
                    "SELECT status FROM alerts WHERE alert_id = ?", (alert_id,)
                ).fetchone()
                if row is None:
                    conn.execute("ROLLBACK")
                    return False
                old_status = row["status"]
                if old_status == new_status:
                    conn.execute("COMMIT")
                    return True
                conn.execute(
                    "UPDATE alerts SET status = ? WHERE alert_id = ?",
                    (new_status, alert_id),
                )
                conn.execute(
                    "INSERT INTO audit_log (timestamp, event_type, target_id, detail) VALUES (?, ?, ?, ?)",
                    (now, "alert_status_change", alert_id, f"{old_status} -> {new_status}"),
                )
                conn.execute("COMMIT")
                return True
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def count_custom_frames(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS c FROM frames WHERE is_custom = 1").fetchone()
            return int(row["c"]) if row else 0

    def count_frames(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS c FROM frames").fetchone()
            return int(row["c"]) if row else 0

    def get_all_telemetry(self, *, accepted_only: bool = False) -> list[dict[str, Any]]:
        sql = "SELECT * FROM telemetry"
        params: tuple[Any, ...] = ()
        if accepted_only:
            sql += " WHERE accepted = 1"
        sql += " ORDER BY timestamp ASC, record_id ASC"
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]

    def get_frame(self, frame_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM frames WHERE frame_id = ?", (frame_id,)).fetchone()
            if row is None:
                return None
            item = dict(row)
            dets = conn.execute(
                "SELECT * FROM detections WHERE frame_id = ? ORDER BY id ASC", (frame_id,)
            ).fetchall()
            item["detections"] = [dict(d) for d in dets]
            return item

    def list_frames(
        self,
        *,
        zone: str | None = None,
        object_type: str | None = None,
        category: str | None = None,
        color: str | None = None,
        make: str | None = None,
        model: str | None = None,
        activity: str | None = None,
        text_search: str | None = None,
        start_time: str | None = None,
        end_time: str | None = None,
        sort: str = "timestamp_asc",
    ) -> list[dict[str, Any]]:
        """Query frames with strictly static parameterised SQL and allowlisted sorting."""
        zone_val = zone if (zone and zone in CANONICAL_ZONES) else None
        like_val: str | None = None
        if text_search:
            escaped = (
                text_search.strip()
                .lower()
                .replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_")
            )
            like_val = f"%{escaped}%"

        obj_val = object_type.strip().lower() if object_type else None
        cat_val = category.strip().lower() if category else None
        col_val = color.strip().lower() if color else None
        make_val = make.strip().lower() if make else None
        mod_val = model.strip().lower() if model else None
        act_val = activity.strip().lower() if activity else None
        has_det_filter = any(
            v is not None for v in (obj_val, cat_val, col_val, make_val, mod_val, act_val)
        )

        # Static allowlisted ORDER BY branches keep the SQL completely free of string interpolation.
        if sort == "timestamp_desc":
            base_sql = """
                SELECT f.* FROM frames f
                WHERE (? IS NULL OR f.zone = ?)
                  AND (? IS NULL OR f.timestamp >= ?)
                  AND (? IS NULL OR f.timestamp <= ?)
                  AND (? IS NULL OR LOWER(f.description) LIKE ? ESCAPE '\\')
                  AND (
                      ? = 0 OR EXISTS (
                          SELECT 1 FROM detections d
                          WHERE d.frame_id = f.frame_id
                            AND (? IS NULL OR LOWER(d.object_type) = ?)
                            AND (? IS NULL OR LOWER(d.category) = ?)
                            AND (? IS NULL OR LOWER(d.color) = ?)
                            AND (? IS NULL OR LOWER(d.make) = ?)
                            AND (? IS NULL OR LOWER(d.model) = ?)
                            AND (? IS NULL OR LOWER(d.activity) = ?)
                      )
                  )
                ORDER BY f.timestamp DESC, f.frame_id DESC
            """
        elif sort == "frame_id_asc":
            base_sql = """
                SELECT f.* FROM frames f
                WHERE (? IS NULL OR f.zone = ?)
                  AND (? IS NULL OR f.timestamp >= ?)
                  AND (? IS NULL OR f.timestamp <= ?)
                  AND (? IS NULL OR LOWER(f.description) LIKE ? ESCAPE '\\')
                  AND (
                      ? = 0 OR EXISTS (
                          SELECT 1 FROM detections d
                          WHERE d.frame_id = f.frame_id
                            AND (? IS NULL OR LOWER(d.object_type) = ?)
                            AND (? IS NULL OR LOWER(d.category) = ?)
                            AND (? IS NULL OR LOWER(d.color) = ?)
                            AND (? IS NULL OR LOWER(d.make) = ?)
                            AND (? IS NULL OR LOWER(d.model) = ?)
                            AND (? IS NULL OR LOWER(d.activity) = ?)
                      )
                  )
                ORDER BY f.frame_id ASC
            """
        elif sort == "zone_asc":
            base_sql = """
                SELECT f.* FROM frames f
                WHERE (? IS NULL OR f.zone = ?)
                  AND (? IS NULL OR f.timestamp >= ?)
                  AND (? IS NULL OR f.timestamp <= ?)
                  AND (? IS NULL OR LOWER(f.description) LIKE ? ESCAPE '\\')
                  AND (
                      ? = 0 OR EXISTS (
                          SELECT 1 FROM detections d
                          WHERE d.frame_id = f.frame_id
                            AND (? IS NULL OR LOWER(d.object_type) = ?)
                            AND (? IS NULL OR LOWER(d.category) = ?)
                            AND (? IS NULL OR LOWER(d.color) = ?)
                            AND (? IS NULL OR LOWER(d.make) = ?)
                            AND (? IS NULL OR LOWER(d.model) = ?)
                            AND (? IS NULL OR LOWER(d.activity) = ?)
                      )
                  )
                ORDER BY f.zone ASC, f.timestamp ASC
            """
        else:
            base_sql = """
                SELECT f.* FROM frames f
                WHERE (? IS NULL OR f.zone = ?)
                  AND (? IS NULL OR f.timestamp >= ?)
                  AND (? IS NULL OR f.timestamp <= ?)
                  AND (? IS NULL OR LOWER(f.description) LIKE ? ESCAPE '\\')
                  AND (
                      ? = 0 OR EXISTS (
                          SELECT 1 FROM detections d
                          WHERE d.frame_id = f.frame_id
                            AND (? IS NULL OR LOWER(d.object_type) = ?)
                            AND (? IS NULL OR LOWER(d.category) = ?)
                            AND (? IS NULL OR LOWER(d.color) = ?)
                            AND (? IS NULL OR LOWER(d.make) = ?)
                            AND (? IS NULL OR LOWER(d.model) = ?)
                            AND (? IS NULL OR LOWER(d.activity) = ?)
                      )
                  )
                ORDER BY f.timestamp ASC, f.frame_id ASC
            """

        params = (
            zone_val, zone_val,
            start_time, start_time,
            end_time, end_time,
            like_val, like_val,
            1 if has_det_filter else 0,
            obj_val, obj_val,
            cat_val, cat_val,
            col_val, col_val,
            make_val, make_val,
            mod_val, mod_val,
            act_val, act_val,
        )

        with self._connect() as conn:
            frame_rows = conn.execute(base_sql, params).fetchall()
            if not frame_rows:
                return []
            ids = {r["frame_id"] for r in frame_rows}
            det_rows = conn.execute(
                "SELECT * FROM detections ORDER BY id ASC"
            ).fetchall()
            dets_by_frame: dict[str, list[dict[str, Any]]] = {fid: [] for fid in ids}
            for dr in det_rows:
                fid = dr["frame_id"]
                if fid in dets_by_frame:
                    dets_by_frame[fid].append(dict(dr))
            result: list[dict[str, Any]] = []
            for fr in frame_rows:
                item = dict(fr)
                item["detections"] = dets_by_frame.get(fr["frame_id"], [])
                result.append(item)
            return result

    def list_alerts(
        self,
        *,
        status: str | None = None,
        sort: str = "severity_time",
    ) -> list[dict[str, Any]]:
        status_val = status if (status and status in _VALID_STATUSES) else None
        if sort == "timestamp_desc":
            sql = "SELECT a.* FROM alerts a WHERE (? IS NULL OR a.status = ?) ORDER BY a.timestamp DESC"
        elif sort == "timestamp_asc":
            sql = "SELECT a.* FROM alerts a WHERE (? IS NULL OR a.status = ?) ORDER BY a.timestamp ASC"
        else:
            sql = (
                "SELECT a.* FROM alerts a WHERE (? IS NULL OR a.status = ?) "
                "ORDER BY CASE a.severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 "
                "WHEN 'Medium' THEN 2 ELSE 3 END ASC, a.timestamp ASC"
            )
        with self._connect() as conn:
            rows = conn.execute(sql, (status_val, status_val)).fetchall()
            items: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                d["evidence_frame_ids"] = json.loads(d["evidence_frame_ids"])
                d["evidence_telemetry_ids"] = json.loads(d["evidence_telemetry_ids"])
                items.append(d)
            return items

    def list_audit_log(self, limit: int = 100) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 500))
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (safe_limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def object_inventory(self) -> list[dict[str, Any]]:
        """Summarise distinct detected objects across all stored frames."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT object_type, category, COUNT(DISTINCT frame_id) AS frame_count,
                       SUM(count) AS total_sightings
                FROM detections
                GROUP BY object_type, category
                ORDER BY frame_count DESC, object_type ASC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def all_detections(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT d.*, f.timestamp AS frame_timestamp, f.description AS frame_description
                FROM detections d
                JOIN frames f ON f.frame_id = d.frame_id
                ORDER BY f.timestamp ASC, d.id ASC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def list_review_frames(self) -> list[dict[str, Any]]:
        """Return frames flagged 'Needs review', with high priority first."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM frames
                WHERE needs_review = 1
                ORDER BY CASE review_priority WHEN 'high' THEN 0 ELSE 1 END ASC,
                         timestamp ASC, frame_id ASC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def list_known_frame_ids(self) -> set[str]:
        with self._connect() as conn:
            rows = conn.execute("SELECT frame_id FROM frames").fetchall()
            return {str(r["frame_id"]) for r in rows}
