"""End-to-end SkyGuard ingestion pipeline:
input -> sanitise -> verify telemetry -> extract -> validate -> update memory -> apply rules -> store -> explain.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from skyguard.config import (
    SAMPLE_FRAMES_PATH,
    SAMPLE_TELEMETRY_PATH,
    TELEMETRY_MAX_DELTA_SECONDS,
    Settings,
)
from skyguard.extract import FrameExtractor
from skyguard.memory import build_memory_from_rows
from skyguard.models import DetectionItem, ExtractionResult, FrameInput
from skyguard.rules import evaluate_all_alerts
from skyguard.security import (
    TelemetryVerifier,
    log_security_event,
    parse_timestamp,
    sanitise_description,
    sanitise_zone,
    validate_identifier,
)
from skyguard.store import SkyGuardStore


def match_nearest_telemetry(
    frame_ts: datetime,
    accepted_telemetry: list[dict[str, Any]],
    max_delta_seconds: int = TELEMETRY_MAX_DELTA_SECONDS,
) -> tuple[dict[str, Any] | None, float | None]:
    """Find the closest valid telemetry record within max_delta_seconds. Never guesses."""
    best: dict[str, Any] | None = None
    best_delta: float | None = None
    for row in accepted_telemetry:
        tel_ts = datetime.fromisoformat(row["timestamp"])
        delta = abs((frame_ts - tel_ts).total_seconds())
        if delta <= max_delta_seconds and (best_delta is None or delta < best_delta):
            best = row
            best_delta = delta
    return best, best_delta


def _validate_frame_dict(raw: dict[str, Any], *, is_custom: bool = False) -> FrameInput:
    frame_id = validate_identifier(raw.get("frame_id", ""), kind="frame")
    timestamp = parse_timestamp(raw.get("timestamp", ""))
    zone = sanitise_zone(raw.get("zone", ""))
    description = sanitise_description(raw.get("description", ""))
    return FrameInput(
        frame_id=frame_id,
        timestamp=timestamp,
        zone=zone,  # type: ignore[arg-type]
        description=description,
        is_custom=is_custom,
    )


def ingest_telemetry_stream(
    raw_records: list[dict[str, Any]],
    store: SkyGuardStore,
    settings: Settings,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Verify every telemetry packet; one bad record never halts replay."""
    verifier = TelemetryVerifier(settings.telemetry_hmac_key)
    rejected_for_alerts: list[dict[str, Any]] = []
    accepted_count = 0

    for raw in raw_records:
        try:
            check = verifier.verify(raw)
        except Exception as exc:
            log_security_event("telemetry_unexpected_error", type(exc).__name__)
            continue

        if check.accepted and check.record is not None:
            store.save_telemetry(check.record, accepted=True)
            accepted_count += 1
        else:
            if check.record is not None:
                store.save_telemetry(
                    check.record, accepted=False, rejection_reason=check.reason
                )
                rejected_for_alerts.append(
                    {
                        "record_id": check.record.record_id,
                        "timestamp": check.record.timestamp.isoformat(timespec="seconds"),
                        "zone": check.record.zone,
                        "rejection_reason": check.reason,
                    }
                )
            else:
                rejected_for_alerts.append(
                    {
                        "record_id": check.record_id,
                        "timestamp": str(raw.get("timestamp", datetime.now(timezone.utc).isoformat(timespec="seconds")))[:19],
                        "zone": str(raw.get("zone", "perimeter"))
                        if str(raw.get("zone", "")).lower() in {
                            "main gate", "garage", "parking", "warehouse", "perimeter", "restricted zone"
                        }
                        else "perimeter",
                        "rejection_reason": check.reason,
                    }
                )
            store.log_audit("telemetry_rejected", check.record_id, check.reason)

    store.log_audit(
        "telemetry_ingested",
        "stream",
        f"accepted={accepted_count} rejected={len(rejected_for_alerts)}",
    )
    return store.get_all_telemetry(accepted_only=True), rejected_for_alerts


def ingest_frames_and_run_rules(
    raw_frames: list[dict[str, Any]],
    store: SkyGuardStore,
    extractor: FrameExtractor,
    *,
    rejected_telemetry: list[dict[str, Any]] | None = None,
    use_model: bool = False,
    allow_sample_cache: bool = True,
    is_custom: bool = False,
) -> dict[str, int]:
    """Process frames through sanitise -> extract -> memory -> rules -> SQLite."""
    accepted_telemetry = store.get_all_telemetry(accepted_only=True)
    skipped = 0
    processed = 0

    for raw in raw_frames:
        try:
            frame = _validate_frame_dict(raw, is_custom=is_custom)
        except ValueError as exc:
            skipped += 1
            log_security_event("frame_rejected", f"err={str(exc)[:100]}")
            store.log_audit("frame_rejected", str(raw.get("frame_id", "?"))[:32], str(exc))
            continue

        extraction = extractor.extract(
            frame,
            use_model=use_model,
            allow_sample_cache=allow_sample_cache,
        )
        matched_tel, delta_sec = match_nearest_telemetry(frame.timestamp, accepted_telemetry)
        tel_status = "matched" if matched_tel is not None else "missing"
        tel_id = matched_tel["record_id"] if matched_tel is not None else None
        altitude = float(matched_tel["altitude"]) if matched_tel is not None else None

        store.save_frame_bundle(
            frame,
            extraction,
            extraction.detections,
            telemetry_record_id=tel_id,
            telemetry_status=tel_status,
            telemetry_delta_seconds=delta_sec,
            altitude=altitude,
        )
        processed += 1

    # Recompute memory & alerts deterministically across all stored frames
    return recompute_memory_and_alerts(store, rejected_telemetry or []) | {
        "processed": processed,
        "skipped": skipped,
    }


def recompute_memory_and_alerts(
    store: SkyGuardStore,
    rejected_telemetry: list[dict[str, Any]] | None = None,
) -> dict[str, int]:
    """Recompute entity keys and alert records cleanly across the full stored day."""
    all_frames = store.list_frames(sort="timestamp_asc")
    pairs: list[tuple[FrameInput, list[DetectionItem]]] = []
    for f in all_frames:
        fi = FrameInput(
            frame_id=f["frame_id"],
            timestamp=datetime.fromisoformat(f["timestamp"]),
            zone=f["zone"],
            description=f["description"],
            is_custom=bool(f["is_custom"]),
        )
        dets = [
            DetectionItem(
                object_type=d["object_type"],
                category=d["category"],
                color=d["color"],
                make=d["make"],
                model=d["model"],
                count=int(d["count"]),
                activity=d["activity"],
                zone=d["zone"],
                entity_key=d["entity_key"],
                provisional=bool(d["provisional"]),
                origin=d["origin"],
            )
            for d in f.get("detections", [])
        ]
        pairs.append((fi, dets))

    tracker = build_memory_from_rows(pairs)

    from skyguard.memory import make_entity_key

    # Persist updated provisional entity keys back to detections
    for fi, dets in pairs:
        if not dets:
            continue
        existing = store.get_frame(fi.frame_id)
        if existing is None:
            continue
        updated_dets = [
            d.model_copy(update={"entity_key": make_entity_key(d, d.zone or fi.zone)})
            for d in dets
        ]
        ext = ExtractionResult(
            detections=updated_dets,
            zone=fi.zone,
            summary=existing["summary"],
            source=existing["extraction_source"],
            model_name=existing["model_name"],
            disagreement=bool(existing["disagreement"]),
            disagreement_note=existing["disagreement_note"],
            supported_by_text=bool(existing["supported_by_text"]),
            needs_review=bool(existing.get("needs_review", 0)),
            review_priority=str(existing.get("review_priority", "")),  # type: ignore[arg-type]
            review_reason=str(existing.get("review_reason", "")),
        )
        store.save_frame_bundle(
            fi,
            ext,
            updated_dets,
            telemetry_record_id=existing["telemetry_record_id"],
            telemetry_status=existing["telemetry_status"],
            telemetry_delta_seconds=existing["telemetry_delta_seconds"],
            altitude=existing["altitude"],
        )

    # Reload frames with refreshed entity_keys
    refreshed_frames = store.list_frames(sort="timestamp_asc")
    if rejected_telemetry is None:
        all_tel = store.get_all_telemetry(accepted_only=False)
        rejected_list = [t for t in all_tel if not t["accepted"]]
    else:
        rejected_list = rejected_telemetry

    alerts = evaluate_all_alerts(refreshed_frames, tracker.entities, rejected_list)
    store.upsert_alerts(alerts)
    return {
        "frames_total": len(refreshed_frames),
        "alerts_total": len(store.list_alerts()),
        "entities_total": len(tracker.entities),
    }


def load_sample_day(
    store: SkyGuardStore,
    settings: Settings,
    extractor: FrameExtractor,
    *,
    frames_path: Path = SAMPLE_FRAMES_PATH,
    telemetry_path: Path = SAMPLE_TELEMETRY_PATH,
    reset_first: bool = True,
) -> dict[str, Any]:
    """Load the committed simulated sample day into the session database."""
    if reset_first:
        store.reset_all()
    raw_frames = json.loads(frames_path.read_text(encoding="utf-8"))
    try:
        raw_telemetry = json.loads(telemetry_path.read_text(encoding="utf-8"))
        if not isinstance(raw_telemetry, list):
            raise ValueError("Telemetry file must contain a JSON list.")
        _, rejected = ingest_telemetry_stream(raw_telemetry, store, settings)
        telemetry_degraded = False
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        # Fallback: never crash or guess telemetry — load frames with telemetry marked 'missing'.
        log_security_event("sample_telemetry_unavailable", type(exc).__name__)
        store.log_audit("telemetry_stream_unavailable", "sample", "Loaded frames with missing telemetry fallback.")
        rejected = []
        telemetry_degraded = True

    stats = ingest_frames_and_run_rules(
        raw_frames,
        store,
        extractor,
        rejected_telemetry=rejected,
        use_model=False,  # sample day uses committed cached results -> zero API calls
        allow_sample_cache=True,
        is_custom=False,
    )
    stats["rejected_telemetry"] = len(rejected)
    stats["telemetry_degraded"] = int(telemetry_degraded)
    store.log_audit("sample_day_loaded", "sample", f"frames={stats['frames_total']} alerts={stats['alerts_total']}")
    return stats


def get_entity_history_rows(store: SkyGuardStore) -> list[dict[str, Any]]:
    """Compute provisional entity timeline rows directly from stored frames."""
    all_frames = store.list_frames(sort="timestamp_asc")
    pairs: list[tuple[FrameInput, list[DetectionItem]]] = []
    for f in all_frames:
        fi = FrameInput(
            frame_id=f["frame_id"],
            timestamp=datetime.fromisoformat(f["timestamp"]),
            zone=f["zone"],
            description=f["description"],
            is_custom=bool(f["is_custom"]),
        )
        dets = [
            DetectionItem(
                object_type=d["object_type"],
                category=d["category"],
                color=d["color"],
                make=d["make"],
                model=d["model"],
                count=int(d["count"]),
                activity=d["activity"],
                zone=d["zone"],
                entity_key=d["entity_key"],
                provisional=bool(d["provisional"]),
                origin=d["origin"],
            )
            for d in f.get("detections", [])
        ]
        pairs.append((fi, dets))
    return build_memory_from_rows(pairs).summary_rows()
