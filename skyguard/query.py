"""Fixed-intent question answering and one-sentence daily summary.
The model never writes SQL. Every answer cites verified frame IDs from stored records.
"""

from __future__ import annotations

import re
from typing import Any

from skyguard.config import CANONICAL_ZONES
from skyguard.models import QuestionAnswer
from skyguard.pipeline import get_entity_history_rows
from skyguard.security import sanitise_question
from skyguard.store import SkyGuardStore

_OBJECT_KEYWORDS: dict[str, str] = {
    "truck": "truck",
    "trucks": "truck",
    "pickup": "truck",
    "van": "van",
    "vans": "van",
    "sedan": "sedan",
    "sedans": "sedan",
    "car": "car",
    "cars": "car",
    "suv": "suv",
    "forklift": "forklift",
    "bicycle": "bicycle",
    "bike": "bicycle",
    "cyclist": "bicycle",
    "person": "person",
    "people": "person",
    "worker": "person",
    "workers": "person",
    "dog": "dog",
    "cat": "cat",
    "package": "package",
    "box": "package",
    "crate": "crate",
    "pallet": "pallet",
    "backpack": "backpack",
}

_COLOR_WORDS = ("blue", "white", "silver", "red", "black", "gray", "grey", "green", "yellow", "dark")
_MODEL_WORDS: dict[str, str] = {
    "f150": "F150",
    "f-150": "F150",
    "silverado": "Silverado",
    "tacoma": "Tacoma",
    "civic": "Civic",
    "camry": "Camry",
}
_MAKE_WORDS: dict[str, str] = {
    "ford": "Ford",
    "toyota": "Toyota",
    "honda": "Honda",
    "chevrolet": "Chevrolet",
    "chevy": "Chevrolet",
    "ram": "Ram",
}

_TIME_RANGE_RE = re.compile(r"\b(\d{1,2}:\d{2})\s*(?:to|-|and|until)\s*(\d{1,2}:\d{2})\b")


def verify_citations(cited_ids: list[str], allowed_ids: set[str]) -> list[str]:
    """Keep only frame IDs that actually exist in the retrieved/stored records."""
    verified: list[str] = []
    seen: set[str] = set()
    for fid in cited_ids:
        if fid in allowed_ids and fid not in seen:
            verified.append(fid)
            seen.add(fid)
    return verified


def _extract_zone(ql: str) -> str | None:
    for z in CANONICAL_ZONES:
        if z in ql:
            return z
    if "gate" in ql:
        return "main gate"
    return None


def _extract_object(ql: str) -> str | None:
    for word, canonical in _OBJECT_KEYWORDS.items():
        if re.search(rf"\b{re.escape(word)}\b", ql):
            return canonical
    return None


def _extract_color_make_model(ql: str) -> tuple[str | None, str | None, str | None]:
    color = None
    for c in _COLOR_WORDS:
        if re.search(rf"\b{re.escape(c)}\b", ql):
            color = "gray" if c == "grey" else c
            break
    model = None
    for m, canon in _MODEL_WORDS.items():
        if re.search(rf"\b{re.escape(m)}\b", ql):
            model = canon
            break
    make = None
    for mk, canon in _MAKE_WORDS.items():
        if re.search(rf"\b{re.escape(mk)}\b", ql):
            make = canon
            break
    return color, make, model


def _day_prefix(store: SkyGuardStore) -> str:
    frames = store.list_frames(sort="timestamp_asc")
    if frames:
        return str(frames[0]["timestamp"])[:10]
    return "2026-12-30"


def _format_frame_line(f: dict[str, Any]) -> str:
    ts = str(f["timestamp"])[11:16]
    return f"{f['frame_id']} ({ts}, {f['zone']}): {f['description']}"


def answer_question(raw_question: str, store: SkyGuardStore) -> QuestionAnswer:
    """Map a user question to a fixed allowlisted filter intent and cite real frame IDs."""
    question = sanitise_question(raw_question)
    ql = question.lower()
    known_ids = store.list_known_frame_ids()
    day = _day_prefix(store)

    # Intent 1: Object inventory ("What objects were in the video?")
    if (
        ("what objects" in ql or "which objects" in ql or "list objects" in ql or "inventory" in ql)
        and "truck" not in ql
    ):
        inv = store.object_inventory()
        if not inv:
            return QuestionAnswer(
                question=question,
                intent="object_inventory",
                answer="No objects were detected in the stored frames.",
                no_match=True,
            )
        all_dets = store.all_detections()
        sample_by_obj: dict[str, list[str]] = {}
        for d in all_dets:
            key = str(d["object_type"])
            lst = sample_by_obj.setdefault(key, [])
            if d["frame_id"] not in lst:
                lst.append(str(d["frame_id"]))

        parts: list[str] = []
        cited: list[str] = []
        for row in inv:
            otype = str(row["object_type"])
            cnt = int(row["frame_count"])
            ev = verify_citations(sample_by_obj.get(otype, [])[:2], known_ids)
            cited.extend(ev)
            ev_txt = f" (e.g. {', '.join(ev)})" if ev else ""
            parts.append(f"{otype} ({row['category']}, {cnt} frames){ev_txt}")
        retrieved_ids = set(verify_citations(cited, known_ids))
        matched_frames = [f for f in store.list_frames() if f["frame_id"] in retrieved_ids]
        return QuestionAnswer(
            question=question,
            intent="object_inventory",
            answer=f"Objects recorded across stored frames: {'; '.join(parts)}.",
            cited_frame_ids=verify_citations(cited, known_ids),
            matched_frames=matched_frames,
            no_match=False,
        )

    # Intent 2: Vehicle entry count ("How many times did the blue F150 enter?")
    color, make, model = _extract_color_make_model(ql)
    if ("how many" in ql or "count" in ql) and ("enter" in ql or "entered" in ql or "visit" in ql):
        target_obj = _extract_object(ql)
        frames = store.list_frames(
            object_type=target_obj,
            color=color,
            make=make,
            model=model,
            sort="timestamp_asc",
        )
        if not frames:
            return QuestionAnswer(
                question=question,
                intent="vehicle_entry_count",
                answer="No matching entry records were found in stored frames.",
                no_match=True,
            )
        # Count distinct entry events via memory tracker (no double counting internal moves!)
        from skyguard.models import DetectionItem, FrameInput
        from skyguard.memory import build_memory_from_rows
        from datetime import datetime

        pairs: list[tuple[FrameInput, list[DetectionItem]]] = []
        for f in frames:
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
                for d in f["detections"]
                if (not color or d["color"] == color)
                and (not model or d["model"].lower() == model.lower())
                and (not make or d["make"].lower() == make.lower())
                and (not target_obj or d["object_type"] == target_obj)
            ]
            pairs.append((fi, dets))
        tracker = build_memory_from_rows(pairs)
        entry_fids: list[str] = []
        total_entries = 0
        labels: list[str] = []
        for hist in tracker.entities.values():
            if hist.entries > 0:
                total_entries += hist.entries
                entry_fids.extend(hist.entry_frame_ids)
                labels.append(hist.label)
        allowed = {f["frame_id"] for f in frames} & known_ids
        cited = verify_citations(entry_fids, allowed)
        if total_entries == 0:
            all_c = verify_citations([f["frame_id"] for f in frames], allowed)
            return QuestionAnswer(
                question=question,
                intent="vehicle_entry_count",
                answer=(
                    f"Matching vehicle was seen in {len(frames)} frame(s) ({', '.join(all_c)}) "
                    "but 0 entry events were recorded (it may only have been parked)."
                ),
                cited_frame_ids=all_c,
                matched_frames=frames,
                no_match=False,
            )
        times = [
            f"{f['frame_id']} at {str(f['timestamp'])[11:16]}"
            for f in frames
            if f["frame_id"] in cited
        ]
        label_str = ", ".join(labels) if labels else "matching vehicle"
        return QuestionAnswer(
            question=question,
            intent="vehicle_entry_count",
            answer=(
                f"{label_str} entered {total_entries} time(s) "
                f"(provisional description match): {', '.join(times)}. "
                f"Total sightings across the day: {len(frames)} frames."
            ),
            cited_frame_ids=cited,
            matched_frames=frames,
            no_match=False,
        )

    # Intent 3: After-midnight / night presence ("Who was at the main gate after midnight?")
    zone = _extract_zone(ql)
    if "midnight" in ql or "night" in ql or "overnight" in ql:
        category = "person" if ("who" in ql or "person" in ql or "people" in ql) else None
        frames = store.list_frames(
            zone=zone,
            category=category,
            start_time=f"{day}T00:00:00",
            end_time=f"{day}T05:00:00",
            sort="timestamp_asc",
        )
        if not frames:
            return QuestionAnswer(
                question=question,
                intent="zone_time_presence",
                answer="No matching records were found between 00:00 and 05:00.",
                no_match=True,
            )
        allowed = {f["frame_id"] for f in frames} & known_ids
        cited = verify_citations([f["frame_id"] for f in frames], allowed)
        zone_txt = f" at {zone}" if zone else ""
        details = "; ".join(
            f"{f['frame_id']} at {str(f['timestamp'])[11:16]} ({f['description']})"
            for f in frames
        )
        return QuestionAnswer(
            question=question,
            intent="zone_time_presence",
            answer=(
                f"Found {len(frames)} matching frame(s){zone_txt} between 00:00 and 05:00 "
                f"(identity unknown from simulated text frames): {details}"
            ),
            cited_frame_ids=cited,
            matched_frames=frames,
            no_match=False,
        )

    # Intent 4: Alerts summary ("What alerts are open?", "Show critical alerts")
    if re.search(r"\balerts?\b", ql) and not _extract_object(ql):
        status_filter = "open" if "open" in ql else ("resolved" if "resolved" in ql else None)
        alerts = store.list_alerts(status=status_filter)
        if "critical" in ql:
            alerts = [a for a in alerts if a["severity"] == "Critical"]
        elif "high" in ql:
            alerts = [a for a in alerts if a["severity"] == "High"]
        if not alerts:
            return QuestionAnswer(
                question=question,
                intent="alerts_query",
                answer="No matching alerts found.",
                no_match=True,
            )
        cited: list[str] = []
        parts = []
        for a in alerts:
            ev = verify_citations(a["evidence_frame_ids"], known_ids)
            cited.extend(ev)
            ev_label = f"frames {', '.join(ev)}" if ev else f"telemetry {', '.join(a['evidence_telemetry_ids'])}"
            parts.append(f"[{a['severity']}] {a['title']} ({a['status']}, {ev_label})")
        matched_frames = [f for f in store.list_frames() if f["frame_id"] in set(cited)]
        return QuestionAnswer(
            question=question,
            intent="alerts_query",
            answer=f"Found {len(alerts)} alert(s): " + "; ".join(parts) + ".",
            cited_frame_ids=verify_citations(cited, known_ids),
            matched_frames=matched_frames,
            no_match=False,
        )

    # Intent 5: Telemetry issues
    if "telemetry" in ql or "altitude" in ql or "dropout" in ql or "spoof" in ql:
        alerts = [
            a
            for a in store.list_alerts()
            if a["rule"] in ("telemetry_lost", "telemetry_rejected", "altitude")
        ]
        if not alerts:
            return QuestionAnswer(
                question=question,
                intent="telemetry_issues",
                answer="No telemetry alerts were recorded.",
                no_match=True,
            )
        cited = []
        parts = []
        for a in alerts:
            ev = verify_citations(a["evidence_frame_ids"], known_ids)
            cited.extend(ev)
            parts.append(f"[{a['severity']}] {a['title']}: {a['explanation']}")
        matched_frames = [f for f in store.list_frames() if f["frame_id"] in set(cited)]
        return QuestionAnswer(
            question=question,
            intent="telemetry_issues",
            answer=f"Found {len(alerts)} telemetry-related alert(s): " + " | ".join(parts),
            cited_frame_ids=verify_citations(cited, known_ids),
            matched_frames=matched_frames,
            no_match=False,
        )

    # Intent 6: Time window query
    time_match = _TIME_RANGE_RE.search(ql)
    if time_match:
        t1, t2 = time_match.group(1), time_match.group(2)
        obj = _extract_object(ql)
        frames = store.list_frames(
            zone=zone,
            object_type=obj,
            start_time=f"{day}T{t1.zfill(5)}:00",
            end_time=f"{day}T{t2.zfill(5)}:59",
            sort="timestamp_asc",
        )
        if not frames:
            return QuestionAnswer(
                question=question,
                intent="filter_time",
                answer=f"No matching frames found between {t1} and {t2}.",
                no_match=True,
            )
        allowed = {f["frame_id"] for f in frames} & known_ids
        cited = verify_citations([f["frame_id"] for f in frames], allowed)
        return QuestionAnswer(
            question=question,
            intent="filter_time",
            answer=f"Found {len(frames)} frame(s) between {t1} and {t2}: "
            + "; ".join(_format_frame_line(f) for f in frames[:12]),
            cited_frame_ids=cited,
            matched_frames=frames,
            no_match=False,
        )

    # Intent 7: Object / color / make / model / zone filter ("Show all truck events")
    target_obj = _extract_object(ql)
    if target_obj or color or make or model or zone:
        frames = store.list_frames(
            zone=zone,
            object_type=target_obj,
            color=color,
            make=make,
            model=model,
            sort="timestamp_asc",
        )
        if not frames:
            return QuestionAnswer(
                question=question,
                intent="filter_object",
                answer="No matching records were found in stored frames.",
                no_match=True,
            )
        allowed = {f["frame_id"] for f in frames} & known_ids
        cited = verify_citations([f["frame_id"] for f in frames], allowed)
        label_bits = [x for x in (color, make, model, target_obj) if x]
        label = " ".join(label_bits) if label_bits else (zone or "matching")
        lines = "; ".join(_format_frame_line(f) for f in frames[:12])
        return QuestionAnswer(
            question=question,
            intent="filter_object",
            answer=f"Found {len(frames)} {label} event(s): {lines}",
            cited_frame_ids=cited,
            matched_frames=frames,
            no_match=False,
        )

    # Intent 8: Explicit no-match when nothing matches a supported filter
    return QuestionAnswer(
        question=question,
        intent="no_match",
        answer=(
            "No matching records found. Try asking about objects (truck, van, dog, person), "
            "a zone (main gate, garage, restricted zone), vehicle entry counts, night activity, or alerts."
        ),
        cited_frame_ids=[],
        matched_frames=[],
        no_match=True,
    )


def build_day_summary(store: SkyGuardStore) -> str:
    """Return one plain-English sentence summarising the stored day."""
    frame_count = store.count_frames()
    if frame_count == 0:
        return "No frames are loaded yet; replay the sample day or add a custom frame to begin."

    open_alerts = store.list_alerts(status="open")
    critical_count = sum(1 for a in open_alerts if a["severity"] == "Critical")
    high_count = sum(1 for a in open_alerts if a["severity"] == "High")
    if not open_alerts:
        return f"Reviewed {frame_count} frames with no open alerts."

    top = open_alerts[0]
    parts = [f"Reviewed {frame_count} frames with {len(open_alerts)} open alert(s)"]
    if critical_count or high_count:
        parts.append(f"({critical_count} critical, {high_count} high)")
    return (
        " ".join(parts)
        + f"; highest priority is {top['title']} at {top['zone']}."
    )


def build_entity_overview(store: SkyGuardStore) -> list[dict[str, Any]]:
    """Expose provisional entity histories for UI tables."""
    return get_entity_history_rows(store)
