"""Deterministic Python alert engine. The LLM can never create, edit, suppress, or close alerts."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from datetime import datetime
from typing import Any

from skyguard.config import (
    ALTITUDE_MAX_M,
    ALTITUDE_MIN_M,
    LOITERING_MAX_GAP_MINUTES,
    LOITERING_MIN_FRAMES,
    LOITERING_MIN_MINUTES,
    NIGHT_END_HOUR,
    NIGHT_START_HOUR,
    REPEAT_ENTRY_THRESHOLD,
    RESTRICTED_CRITICAL_PEOPLE_COUNT,
    SUSPICIOUS_ACTIVITY_KEYWORDS,
    SUSPICIOUS_ACTIVITY_PATTERNS,
    SUSPICIOUS_CRITICAL_KEYWORDS,
)
from skyguard.extract import is_negated_clause, split_clauses
from skyguard.memory import EntityHistory
from skyguard.models import AlertRecord, RuleName, Severity, Zone


def _make_alert_id(incident_key: str) -> str:
    return "ALT-" + hashlib.sha256(incident_key.encode("utf-8")).hexdigest()[:8].upper()


def _is_night(ts: datetime) -> bool:
    return NIGHT_START_HOUR <= ts.hour < NIGHT_END_HOUR


def _group_by_gap(
    observations: list[tuple[datetime, str, int]],
    max_gap_minutes: int,
) -> list[list[tuple[datetime, str, int]]]:
    """Cluster chronologically sorted (timestamp, frame_id, count) tuples by max gap."""
    if not observations:
        return []
    ordered = sorted(observations, key=lambda x: (x[0], x[1]))
    clusters: list[list[tuple[datetime, str, int]]] = [[ordered[0]]]
    for item in ordered[1:]:
        prev_ts = clusters[-1][-1][0]
        gap_min = (item[0] - prev_ts).total_seconds() / 60.0
        if gap_min <= max_gap_minutes:
            clusters[-1].append(item)
        else:
            clusters.append([item])
    return clusters


def _build_alert(
    *,
    incident_key: str,
    rule: RuleName,
    severity: Severity,
    timestamp: datetime,
    last_timestamp: datetime,
    zone: Zone,
    title: str,
    explanation: str,
    recommended_action: str,
    evidence_frame_ids: list[str],
    evidence_telemetry_ids: list[str] | None = None,
    entity_key: str = "",
) -> AlertRecord:
    unique_frames = list(dict.fromkeys(evidence_frame_ids))
    unique_tel = list(dict.fromkeys(evidence_telemetry_ids or []))
    return AlertRecord(
        alert_id=_make_alert_id(incident_key),
        incident_key=incident_key,
        rule=rule,
        severity=severity,
        status="open",
        timestamp=timestamp,
        last_timestamp=last_timestamp,
        zone=zone,
        entity_key=entity_key,
        title=title[:160],
        explanation=explanation[:400],
        recommended_action=recommended_action[:260],
        evidence_frame_ids=unique_frames,
        evidence_telemetry_ids=unique_tel,
        explanation_source="rules",
    )


def evaluate_all_alerts(
    frames: list[dict[str, Any]],
    entities: dict[str, EntityHistory],
    rejected_telemetry: list[dict[str, Any]],
) -> list[AlertRecord]:
    """Evaluate all 8 deterministic rules over the stored frames, memory, and telemetry."""
    alerts: list[AlertRecord] = []
    ordered_frames = sorted(frames, key=lambda f: (f["timestamp"], f["frame_id"]))

    person_by_zone: dict[str, list[tuple[datetime, str, int]]] = defaultdict(list)
    night_person_by_zone: dict[str, list[tuple[datetime, str, int]]] = defaultdict(list)
    restricted_by_cluster_input: list[tuple[datetime, str, int, str]] = []
    night_vehicle_by_entity: dict[tuple[str, str], list[tuple[datetime, str, str]]] = defaultdict(list)
    altitude_events: list[tuple[datetime, str, str, float, str | None]] = []
    missing_tel_by_zone: list[tuple[datetime, str, str]] = []

    for frame in ordered_frames:
        ts = datetime.fromisoformat(frame["timestamp"])
        fid = str(frame["frame_id"])
        zone = str(frame["zone"])
        dets = frame.get("detections", [])

        frame_person_count = 0
        frame_vehicle_present = False
        for det in dets:
            cat = det.get("category", "")
            cnt = int(det.get("count", 1))
            act = str(det.get("activity", "unknown"))
            ekey = str(det.get("entity_key", ""))
            if cat == "person":
                frame_person_count += cnt
            elif cat == "vehicle":
                frame_vehicle_present = True
                if _is_night(ts) and act == "entering":
                    night_vehicle_by_entity[(ekey or "veh:unknown", zone)].append((ts, fid, det.get("object_type", "vehicle")))

        if frame_person_count > 0:
            person_by_zone[zone].append((ts, fid, frame_person_count))
            if _is_night(ts):
                night_person_by_zone[zone].append((ts, fid, frame_person_count))

        if zone == "restricted zone" and (frame_person_count > 0 or frame_vehicle_present):
            restricted_by_cluster_input.append((ts, fid, frame_person_count, "person" if frame_person_count > 0 else "vehicle"))

        # Altitude check (valid matched telemetry only)
        alt = frame.get("altitude")
        if frame.get("telemetry_status") == "matched" and alt is not None:
            alt_val = float(alt)
            if alt_val < ALTITUDE_MIN_M or alt_val > ALTITUDE_MAX_M:
                altitude_events.append((ts, fid, zone, alt_val, frame.get("telemetry_record_id")))

        # Telemetry lost check
        if frame.get("telemetry_status") == "missing":
            missing_tel_by_zone.append((ts, fid, zone))

    # 1. Loitering: person in one zone 5+ min, 2+ frames, gaps <= 5 min
    for zone, obs in person_by_zone.items():
        for cluster in _group_by_gap(obs, LOITERING_MAX_GAP_MINUTES):
            duration_min = (cluster[-1][0] - cluster[0][0]).total_seconds() / 60.0
            if len(cluster) >= LOITERING_MIN_FRAMES and duration_min >= LOITERING_MIN_MINUTES:
                fids = [c[1] for c in cluster]
                inc_key = f"loitering:{zone}:{cluster[0][0].isoformat(timespec='minutes')}"
                alerts.append(
                    _build_alert(
                        incident_key=inc_key,
                        rule="loitering",
                        severity="High",
                        timestamp=cluster[0][0],
                        last_timestamp=cluster[-1][0],
                        zone=zone,  # type: ignore[arg-type]
                        entity_key=f"person:{zone.replace(' ', '_')}",
                        title=f"Loitering at {zone} ({duration_min:.0f} min)",
                        explanation=(
                            f"A person stayed in {zone} across {len(cluster)} frames "
                            f"from {cluster[0][0].strftime('%H:%M')} to {cluster[-1][0].strftime('%H:%M')} "
                            f"({duration_min:.0f} minutes, threshold {LOITERING_MIN_MINUTES} min)."
                        ),
                        recommended_action=f"Check camera feed for {zone} and verify whether the visitor is authorised.",
                        evidence_frame_ids=fids,
                    )
                )

    # 2. Night presence: person between 00:00 and 05:00 (group ongoing incident)
    for zone, obs in night_person_by_zone.items():
        for cluster in _group_by_gap(obs, max_gap_minutes=15):
            fids = [c[1] for c in cluster]
            inc_key = f"night_presence:{zone}:{cluster[0][0].isoformat(timespec='minutes')}"
            alerts.append(
                _build_alert(
                    incident_key=inc_key,
                    rule="night_presence",
                    severity="High",
                    timestamp=cluster[0][0],
                    last_timestamp=cluster[-1][0],
                    zone=zone,  # type: ignore[arg-type]
                    entity_key=f"person:{zone.replace(' ', '_')}",
                    title=f"Night-time person at {zone}",
                    explanation=(
                        f"Person detected at {zone} between {cluster[0][0].strftime('%H:%M')} and "
                        f"{cluster[-1][0].strftime('%H:%M')}, inside quiet hours "
                        f"({NIGHT_START_HOUR:02d}:00-{NIGHT_END_HOUR:02d}:00)."
                    ),
                    recommended_action=f"Confirm authorisation immediately or inspect {zone} lighting and locks.",
                    evidence_frame_ids=fids,
                )
            )

    # 3. Restricted zone intrusion: High for 1 person or vehicle, Critical for 2+ people
    if restricted_by_cluster_input:
        rz_obs = [(x[0], x[1], x[2]) for x in restricted_by_cluster_input]
        for cluster in _group_by_gap(rz_obs, max_gap_minutes=10):
            max_people = max(c[2] for c in cluster)
            severity: Severity = (
                "Critical" if max_people >= RESTRICTED_CRITICAL_PEOPLE_COUNT else "High"
            )
            fids = [c[1] for c in cluster]
            who = f"{max_people} people" if max_people >= 2 else ("1 person" if max_people == 1 else "a vehicle")
            inc_key = f"restricted_zone:{cluster[0][0].isoformat(timespec='minutes')}"
            alerts.append(
                _build_alert(
                    incident_key=inc_key,
                    rule="restricted_zone",
                    severity=severity,
                    timestamp=cluster[0][0],
                    last_timestamp=cluster[-1][0],
                    zone="restricted zone",
                    title=f"Restricted-zone intrusion ({who})",
                    explanation=(
                        f"Detected {who} inside the restricted zone from "
                        f"{cluster[0][0].strftime('%H:%M')} to {cluster[-1][0].strftime('%H:%M')}."
                    ),
                    recommended_action=(
                        "Respond immediately and contact local security or emergency services if unauthorised."
                        if severity == "Critical"
                        else "Inspect the restricted zone promptly and confirm authorisation."
                    ),
                    evidence_frame_ids=fids,
                )
            )

    # 4. Night vehicle entry: vehicle enters between 00:00 and 05:00
    for (ekey, zone), items in night_vehicle_by_entity.items():
        items_sorted = sorted(items, key=lambda x: (x[0], x[1]))
        fids = [x[1] for x in items_sorted]
        vtype = items_sorted[0][2]
        inc_key = f"night_vehicle:{ekey}:{items_sorted[0][0].strftime('%Y-%m-%d')}"
        alerts.append(
            _build_alert(
                incident_key=inc_key,
                rule="night_vehicle",
                severity="High",
                timestamp=items_sorted[0][0],
                last_timestamp=items_sorted[-1][0],
                zone=zone,  # type: ignore[arg-type]
                entity_key=ekey,
                title=f"Night vehicle entry at {zone}",
                explanation=(
                    f"A {vtype} entered {zone} at {items_sorted[0][0].strftime('%H:%M')}, "
                    f"during night hours ({NIGHT_START_HOUR:02d}:00-{NIGHT_END_HOUR:02d}:00)."
                ),
                recommended_action=f"Verify expected late delivery or visitor entry at {zone}.",
                evidence_frame_ids=fids,
            )
        )

    # 5. Repeat entry: same vehicle enters 2+ times in a day (provisional description match)
    for hist in entities.values():
        if hist.category == "vehicle" and hist.entries >= REPEAT_ENTRY_THRESHOLD:
            inc_key = f"repeat_entry:{hist.entity_key}:{hist.first_seen.strftime('%Y-%m-%d')}"
            alerts.append(
                _build_alert(
                    incident_key=inc_key,
                    rule="repeat_entry",
                    severity="Low",
                    timestamp=hist.first_seen,
                    last_timestamp=hist.last_seen,
                    zone="main gate",
                    entity_key=hist.entity_key,
                    title=f"Repeat vehicle entry: {hist.label} ({hist.entries} times)",
                    explanation=(
                        f"{hist.label} entered {hist.entries} times today "
                        f"(provisional description match across frames {', '.join(hist.entry_frame_ids)})."
                    ),
                    recommended_action="Review entry times and note whether repeat visits were expected.",
                    evidence_frame_ids=hist.entry_frame_ids,
                )
            )

    # 6. Altitude out of range (outside 10..50 m)
    for ts, fid, zone, alt_val, tel_id in altitude_events:
        inc_key = f"altitude:{zone}:{ts.isoformat(timespec='minutes')}"
        direction = "above maximum" if alt_val > ALTITUDE_MAX_M else "below minimum"
        alerts.append(
            _build_alert(
                incident_key=inc_key,
                rule="altitude",
                severity="High",
                timestamp=ts,
                last_timestamp=ts,
                zone=zone,  # type: ignore[arg-type]
                title=f"Drone altitude spike ({alt_val:.1f} m)",
                explanation=(
                    f"Valid telemetry reported {alt_val:.1f} m at {zone}, which is {direction} "
                    f"({ALTITUDE_MIN_M:.0f}-{ALTITUDE_MAX_M:.0f} m safe band)."
                ),
                recommended_action="Check drone flight log, wind conditions, and geofence ceiling settings.",
                evidence_frame_ids=[fid],
                evidence_telemetry_ids=[tel_id] if tel_id else [],
            )
        )

    # 7. Telemetry lost: no valid reading within 30 seconds
    for ts, fid, zone in missing_tel_by_zone:
        inc_key = f"telemetry_lost:{fid}"
        alerts.append(
            _build_alert(
                incident_key=inc_key,
                rule="telemetry_lost",
                severity="Medium",
                timestamp=ts,
                last_timestamp=ts,
                zone=zone,  # type: ignore[arg-type]
                title=f"Telemetry missing for {fid}",
                explanation=(
                    f"No valid signed telemetry reading matched frame {fid} at {zone} within 30 seconds. "
                    "Telemetry was stored as 'missing' rather than guessed."
                ),
                recommended_action="Check drone radio link health and dock telemetry relay.",
                evidence_frame_ids=[fid],
            )
        )

    # 8. Telemetry rejected: bad signature, replay, out-of-order, or impossible jump
    for tel in rejected_telemetry:
        ts = datetime.fromisoformat(str(tel["timestamp"]))
        rid = str(tel["record_id"])
        zone = str(tel["zone"])
        reason = str(tel.get("rejection_reason", "Failed verification."))
        inc_key = f"telemetry_rejected:{rid}:{ts.isoformat(timespec='seconds')}"
        alerts.append(
            _build_alert(
                incident_key=inc_key,
                rule="telemetry_rejected",
                severity="Critical",
                timestamp=ts,
                last_timestamp=ts,
                zone=zone,  # type: ignore[arg-type]
                title=f"Telemetry rejected ({rid})",
                explanation=f"Telemetry packet {rid} at {zone} was rejected and ignored: {reason}",
                recommended_action="Treat telemetry link as potentially spoofed or corrupted; inspect drone security logs.",
                evidence_frame_ids=[],
                evidence_telemetry_ids=[rid],
            )
        )

    # 9. Suspicious activity (configurable deterministic keywords & bounded patterns, clause-scoped negation).
    # One incident, one alert: if a frame is already covered by a restricted_zone alert, fold the detail
    # into that existing alert's explanation instead of creating a duplicate alert.
    restricted_alert_by_frame: dict[str, int] = {}
    for idx, existing_alert in enumerate(alerts):
        if existing_alert.rule == "restricted_zone":
            for efid in existing_alert.evidence_frame_ids:
                restricted_alert_by_frame[efid] = idx

    for frame in ordered_frames:
        ts = datetime.fromisoformat(frame["timestamp"])
        fid = str(frame["frame_id"])
        zone = str(frame["zone"])
        desc = str(frame.get("description", ""))
        matched_keywords: list[str] = []
        pattern_critical = False
        for clause in split_clauses(desc):
            if is_negated_clause(clause):
                continue
            cl = clause.lower()
            for kw in SUSPICIOUS_ACTIVITY_KEYWORDS:
                if re.search(rf"\b{re.escape(kw)}\b", cl) and kw not in matched_keywords:
                    matched_keywords.append(kw)
            for pat, label, pat_sev in SUSPICIOUS_ACTIVITY_PATTERNS:
                if re.search(pat, cl) and label not in matched_keywords:
                    matched_keywords.append(label)
                    if pat_sev == "Critical":
                        pattern_critical = True
        if not matched_keywords:
            continue

        is_critical = pattern_critical or any(
            kw in SUSPICIOUS_CRITICAL_KEYWORDS for kw in matched_keywords
        )
        kw_list = ", ".join(dict.fromkeys(matched_keywords))

        # Fold into existing restricted_zone alert for the same frame (one incident = one alert)
        if fid in restricted_alert_by_frame:
            a_idx = restricted_alert_by_frame[fid]
            base = alerts[a_idx]
            detail = f" Additional suspicious-activity detail ({fid}): matched [{kw_list}]."
            new_sev: Severity = "Critical" if (base.severity == "Critical" or is_critical) else base.severity
            alerts[a_idx] = base.model_copy(
                update={
                    "severity": new_sev,
                    "explanation": (base.explanation + detail)[:400],
                }
            )
            continue

        primary = matched_keywords[0]
        severity: Severity = "Critical" if is_critical else "High"
        inc_key = f"suspicious_activity:{zone}:{ts.isoformat(timespec='minutes')}:{fid}"
        alerts.append(
            _build_alert(
                incident_key=inc_key,
                rule="suspicious_activity",
                severity=severity,
                timestamp=ts,
                last_timestamp=ts,
                zone=zone,  # type: ignore[arg-type]
                title=f"Suspicious activity at {zone} ({primary})",
                explanation=(
                    f"Matched configured suspicious-activity keyword(s) [{kw_list}] "
                    f"in frame {fid} at {zone}."
                ),
                recommended_action=(
                    "Respond immediately and contact local security or emergency services if unsafe."
                    if severity == "Critical"
                    else f"Inspect {zone} promptly and review frame {fid} for safety risks."
                ),
                evidence_frame_ids=[fid],
            )
        )

    return alerts
