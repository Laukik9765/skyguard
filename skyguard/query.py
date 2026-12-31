"""Fixed-intent question answering and one-sentence daily summary.
The model never writes SQL. Every answer cites verified frame IDs from stored records.
"""

from __future__ import annotations

from datetime import datetime
import re
from typing import Any, Callable

from skyguard.config import CANONICAL_ZONES
from skyguard.memory import build_memory_from_rows
from skyguard.models import DetectionItem, FrameInput, QuestionAnswer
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


def _build_memory_for_frames(frames: list[dict[str, Any]]) -> Any:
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
            for d in f.get("detections", [])
        ]
        pairs.append((fi, dets))
    return build_memory_from_rows(pairs)


def _has_pronoun(ql: str, word: str) -> bool:
    return bool(re.search(rf"\b{re.escape(word)}\b", ql))


def _has_deictic_there(ql: str) -> bool:
    """True only when 'there' refers to a place, NOT existential 'was there / were there / is there / are there'."""
    if not _has_pronoun(ql, "there"):
        return False
    # Check existential phrasing (unless explicitly preceded by 'who', e.g. 'Who was there after midnight?')
    if re.search(r"\b(?:was|were|is|are)\s+there\b", ql) and not re.search(
        r"\bwho\s+(?:was|were|is|are)\s+there\b", ql
    ):
        return False
    return True


_OBJECT_QUERY_RE = re.compile(
    r"\b(?:was\s+there\s+(?:a|an|any)|were\s+there\s+(?:any|some)|show\s+all|any)\s+([a-z][a-z0-9-]{1,30})\b"
)
_NON_OBJECT_QUERY_WORDS: frozenset[str] = frozenset(
    {
        "alert", "alerts", "warning", "warnings", "event", "events",
        "activity", "activities", "frame", "frames", "object", "objects",
        "thing", "things", "motion", "movement", "movements", "issue", "issues",
        "problem", "problems", "fault", "faults", "error", "errors", "trouble",
        "vehicle", "vehicles", "one", "body", "someone", "anybody", "anything",
        "sign", "signs", "drone", "telemetry", "altitude", "dropout",
    }
)


def _asks_unknown_object(ql: str) -> bool:
    """Return True when the user explicitly queries an object noun not in our vocabulary."""
    if _extract_object(ql) is not None:
        return False
    for match in _OBJECT_QUERY_RE.finditer(ql):
        noun = match.group(1).lower()
        if noun == "drone" and not any(
            w in ql for w in ("telemetry", "altitude", "signal", "problem", "issue", "fault", "error", "trouble", "dropout")
        ):
            return True
        if noun in ("drones",):
            return True
        if noun in _NON_OBJECT_QUERY_WORDS:
            continue
        if noun in ("a", "an", "the", "at", "in", "on", "near", "by", "from", "with", "during", "after", "before"):
            continue
        return True
    return False


def _resolve_entity_from_context(
    context: dict[str, Any] | None,
) -> tuple[dict[str, str | None] | None, str | None]:
    if not context or not context.get("entity"):
        return None, (
            "Which vehicle or object do you mean by 'it'? "
            "Try asking a specific question first, such as 'How many times did the F150 enter?'."
        )
    return dict(context["entity"]), None


def answer_followup(
    raw_question: str,
    store: SkyGuardStore,
    context: dict[str, Any] | None = None,
) -> tuple[QuestionAnswer, dict[str, Any]]:
    """Answer a question using fixed filter intents plus short per-session context.

    Resolves 'it', 'them', and 'there' from the previous answer. Asks a clarifying
    question when a pronoun has no clear antecedent. The model never writes SQL.
    """
    question = sanitise_question(raw_question)
    ql = question.lower()
    ctx: dict[str, Any] = {
        "entity": dict(context["entity"]) if (context and context.get("entity")) else None,
        "alert_ids": list(context.get("alert_ids", [])) if context else [],
        "zone": context.get("zone") if context else None,
        "last_intent": context.get("last_intent", "") if context else "",
    }
    known_ids = store.list_known_frame_ids()

    # Follow-up: "What should I do about them?" (resolve 'them' to prior alerts)
    if (
        ("what should i do" in ql or "recommended action" in ql or "action" in ql or "how should i respond" in ql)
        and (_has_pronoun(ql, "them") or _has_pronoun(ql, "those") or _has_pronoun(ql, "these") or _has_pronoun(ql, "it"))
    ):
        alert_ids = ctx.get("alert_ids", [])
        if not alert_ids:
            return (
                QuestionAnswer(
                    question=question,
                    intent="clarify",
                    answer=(
                        "Which alerts do you mean? Try asking "
                        "'Any alerts at the main gate?' or 'Show critical alerts' first."
                    ),
                    no_match=True,
                ),
                ctx,
            )
        all_alerts = {a["alert_id"]: a for a in store.list_alerts()}
        selected = [all_alerts[aid] for aid in alert_ids if aid in all_alerts]
        if not selected:
            return (
                QuestionAnswer(
                    question=question,
                    intent="no_match",
                    answer="The previously referenced alerts are no longer stored.",
                    no_match=True,
                ),
                ctx,
            )
        cited: list[str] = []
        parts: list[str] = []
        for a in selected:
            ev = verify_citations(a["evidence_frame_ids"], known_ids)
            cited.extend(ev)
            ev_txt = f"frames {', '.join(ev)}" if ev else f"telemetry {', '.join(a['evidence_telemetry_ids'])}"
            parts.append(f"[{a['severity']}] {a['title']} ({ev_txt}): {a['recommended_action']}")
        cited_v = verify_citations(cited, known_ids)
        matched_frames = [f for f in store.list_frames() if f["frame_id"] in set(cited_v)]
        ctx["last_intent"] = "alert_actions"
        return (
            QuestionAnswer(
                question=question,
                intent="alert_actions",
                answer="Recommended actions for those alerts: " + " | ".join(parts),
                cited_frame_ids=cited_v,
                matched_frames=matched_frames,
                no_match=False,
            ),
            ctx,
        )

    # Follow-up or direct: "When did it last leave?" / "When did the F150 exit?"
    if ("leave" in ql or "left" in ql or "exit" in ql or "exited" in ql or "depart" in ql) and (
        "when" in ql or "last" in ql or "time" in ql
    ):
        color, make, model = _extract_color_make_model(ql)
        target_obj = _extract_object(ql)
        if not any((color, make, model, target_obj)):
            if _has_pronoun(ql, "it") or _has_pronoun(ql, "that"):
                entity, clarify = _resolve_entity_from_context(ctx)
                if clarify:
                    return (
                        QuestionAnswer(
                            question=question,
                            intent="clarify",
                            answer=clarify,
                            no_match=True,
                        ),
                        ctx,
                    )
                if entity is not None:
                    color = entity.get("color") or None
                    make = entity.get("make") or None
                    model = entity.get("model") or None
                    target_obj = entity.get("object_type") or None
            else:
                return (
                    QuestionAnswer(
                        question=question,
                        intent="clarify",
                        answer="Which vehicle do you want to check? Try asking about the F150, truck, van, or sedan.",
                        no_match=True,
                    ),
                    ctx,
                )
        frames = store.list_frames(
            object_type=target_obj,
            color=color,
            make=make,
            model=model,
            sort="timestamp_asc",
        )
        if not frames:
            return (
                QuestionAnswer(
                    question=question,
                    intent="vehicle_last_exit",
                    answer="No matching exit records were found in stored frames.",
                    no_match=True,
                ),
                ctx,
            )
        tracker = _build_memory_for_frames(frames)
        exit_fids: list[str] = []
        labels: list[str] = []
        for hist in tracker.entities.values():
            if hist.exit_frame_ids:
                exit_fids.extend(hist.exit_frame_ids)
                labels.append(hist.label)
        allowed = {f["frame_id"] for f in frames} & known_ids
        if not exit_fids:
            all_c = verify_citations([f["frame_id"] for f in frames], allowed)
            return (
                QuestionAnswer(
                    question=question,
                    intent="vehicle_last_exit",
                    answer=f"No exit event was recorded for that entity; it was seen in {', '.join(all_c)}.",
                    cited_frame_ids=all_c,
                    matched_frames=frames,
                    no_match=False,
                ),
                ctx,
            )
        exit_frames = [f for f in frames if f["frame_id"] in set(exit_fids)]
        last_exit = sorted(exit_frames, key=lambda f: (f["timestamp"], f["frame_id"]))[-1]
        cited_v = verify_citations([last_exit["frame_id"]], allowed)
        label_str = labels[-1] if labels else (target_obj or "matching vehicle")
        ctx["entity"] = {
            "object_type": target_obj or "",
            "color": color or "",
            "make": make or "",
            "model": model or "",
            "label": label_str,
        }
        ctx["zone"] = last_exit["zone"]
        ctx["last_intent"] = "vehicle_last_exit"
        return (
            QuestionAnswer(
                question=question,
                intent="vehicle_last_exit",
                answer=(
                    f"{label_str} last left at {str(last_exit['timestamp'])[11:16]} "
                    f"via {last_exit['zone']} (frame {last_exit['frame_id']}, provisional description match)."
                ),
                cited_frame_ids=cited_v,
                matched_frames=[last_exit],
                no_match=False,
            ),
            ctx,
        )

    # Resolve deictic 'there' for zone-less questions (NEVER treat existential 'was there / were there' as a zone!)
    effective_question = question
    if _has_deictic_there(ql) and _extract_zone(ql) is None:
        prior_zone = ctx.get("zone")
        if not prior_zone:
            return (
                QuestionAnswer(
                    question=question,
                    intent="clarify",
                    answer=(
                        "Which zone do you mean by 'there'? Name one of: "
                        + ", ".join(CANONICAL_ZONES)
                        + "."
                    ),
                    no_match=True,
                ),
                ctx,
            )
        effective_question = re.sub(r"\bthere\b", f"at {prior_zone}", question, flags=re.IGNORECASE)

    # Delegate standard intents to existing single-turn handler
    ans = _answer_single_turn(effective_question, question, store)

    # Update session context cleanly based on intent & matched records
    eq = effective_question.lower()
    if ans.intent == "vehicle_entry_count" and not ans.no_match:
        c, mk, md = _extract_color_make_model(eq)
        obj = _extract_object(eq)
        if not obj and md:
            obj = "truck" if md.lower() == "f150" else ""
        ctx["entity"] = {
            "object_type": obj or "",
            "color": c or "",
            "make": mk or "",
            "model": md or "",
            "label": "",
        }
        ctx["alert_ids"] = []
        if ans.matched_frames:
            ctx["zone"] = ans.matched_frames[-1]["zone"]
    elif ans.intent == "alerts_query" and not ans.no_match:
        z = _extract_zone(eq)
        alerts = store.list_alerts(
            status="open" if "open" in eq else ("resolved" if "resolved" in eq else None)
        )
        if z:
            alerts = [a for a in alerts if a["zone"] == z]
            ctx["zone"] = z
        if "critical" in eq:
            alerts = [a for a in alerts if a["severity"] == "Critical"]
        elif "high" in eq:
            alerts = [a for a in alerts if a["severity"] == "High"]
        ctx["alert_ids"] = [a["alert_id"] for a in alerts]
    elif ans.intent in ("zone_time_presence", "filter_object", "filter_time"):
        z = _extract_zone(eq)
        if z:
            ctx["zone"] = z
        elif ans.matched_frames:
            ctx["zone"] = ans.matched_frames[-1]["zone"]
        c, mk, md = _extract_color_make_model(eq)
        obj = _extract_object(eq)
        if any((c, mk, md, obj)):
            ctx["entity"] = {
                "object_type": obj or "",
                "color": c or "",
                "make": mk or "",
                "model": md or "",
                "label": "",
            }
    elif ans.intent == "object_inventory":
        ctx["alert_ids"] = []
    ctx["last_intent"] = ans.intent
    return ans, ctx


def answer_question(raw_question: str, store: SkyGuardStore) -> QuestionAnswer:
    """Single-turn wrapper kept for backwards compatibility."""
    ans, _ = answer_followup(raw_question, store, context=None)
    return ans


def _answer_single_turn(
    effective_question: str,
    display_question: str,
    store: SkyGuardStore,
) -> QuestionAnswer:
    """Map a question to a fixed allowlisted filter intent and cite real frame IDs."""
    question = display_question
    ql = effective_question.lower()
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

    # Intent 4: Alerts summary ("What alerts are open?", "Show critical alerts", "Any alerts at the main gate?")
    if re.search(r"\balerts?\b", ql) and not _extract_object(ql):
        status_filter = "open" if "open" in ql else ("resolved" if "resolved" in ql else None)
        alerts = store.list_alerts(status=status_filter)
        if zone:
            alerts = [a for a in alerts if a["zone"] == zone]
        if "critical" in ql:
            alerts = [a for a in alerts if a["severity"] == "Critical"]
        elif "high" in ql:
            alerts = [a for a in alerts if a["severity"] == "High"]
        if not alerts:
            where_txt = f" at {zone}" if zone else ""
            return QuestionAnswer(
                question=question,
                intent="alerts_query",
                answer=f"No matching alerts found{where_txt}.",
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
        where_txt = f" at {zone}" if zone else ""
        return QuestionAnswer(
            question=question,
            intent="alerts_query",
            answer=f"Found {len(alerts)} alert(s){where_txt}: " + "; ".join(parts) + ".",
            cited_frame_ids=verify_citations(cited, known_ids),
            matched_frames=matched_frames,
            no_match=False,
        )

    # Intent 5: Telemetry / drone problems ("Were there any drone problems?")
    if (
        "telemetry" in ql
        or "altitude" in ql
        or "dropout" in ql
        or "spoof" in ql
        or (
            "drone" in ql
            and any(w in ql for w in ("problem", "issue", "fault", "error", "trouble", "signal", "alert"))
        )
    ):
        alerts = [
            a
            for a in store.list_alerts()
            if a["rule"] in ("telemetry_lost", "telemetry_rejected", "altitude")
        ]
        if not alerts:
            return QuestionAnswer(
                question=question,
                intent="telemetry_issues",
                answer="No telemetry or drone problem alerts were recorded.",
                no_match=True,
            )
        cited = []
        parts = []
        for a in alerts:
            ev_frames = verify_citations(a["evidence_frame_ids"], known_ids)
            ev_tel = list(a.get("evidence_telemetry_ids") or [])
            cited.extend(ev_frames)
            ev_bits = []
            if ev_frames:
                ev_bits.append(f"frames {', '.join(ev_frames)}")
            if ev_tel:
                ev_bits.append(f"telemetry {', '.join(ev_tel)}")
            ev_txt = f" ({', '.join(ev_bits)})" if ev_bits else ""
            parts.append(f"[{a['severity']}] {a['title']}{ev_txt}: {a['explanation']}")
        matched_frames = [f for f in store.list_frames() if f["frame_id"] in set(cited)]
        return QuestionAnswer(
            question=question,
            intent="telemetry_issues",
            answer=f"Found {len(alerts)} telemetry/drone problem alert(s): " + " | ".join(parts),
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
    if _asks_unknown_object(ql) and not any((color, make, model)):
        return QuestionAnswer(
            question=question,
            intent="no_match",
            answer="No matching records were found for that object in stored frames.",
            cited_frame_ids=[],
            matched_frames=[],
            no_match=True,
        )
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


_SENTENCE_SPLIT_RE = re.compile(r"[.!?]+\s+")
_NUMBER_RE = re.compile(r"\b\d+(?:\.\d+)?\b")
_ID_TOKEN_RE = re.compile(r"\b[FCTP]\d{3}(?:_[A-Z]+)?\b")


def _normalize_one_sentence(text: str) -> str:
    cleaned = " ".join(text.replace("\n", " ").replace("\r", " ").split()).strip()
    if not cleaned:
        return ""
    if not cleaned.endswith((".", "!", "?")):
        cleaned += "."
    return cleaned


def is_single_sentence(text: str) -> bool:
    """Return True if text contains exactly one sentence."""
    cleaned = text.strip()
    if not cleaned:
        return False
    # Remove trailing sentence punctuation, then ensure no sentence break remains inside.
    body = cleaned.rstrip(".!?").strip()
    if not body:
        return False
    return _SENTENCE_SPLIT_RE.search(body) is None


def verify_summary_grounded(candidate: str, facts_text: str) -> bool:
    """Reject a model-worded summary if it isn't one sentence or introduces new facts/numbers."""
    norm = _normalize_one_sentence(candidate)
    if not norm or not is_single_sentence(norm):
        return False
    fact_numbers = set(_NUMBER_RE.findall(facts_text))
    cand_numbers = set(_NUMBER_RE.findall(norm))
    if not cand_numbers.issubset(fact_numbers):
        return False
    fact_ids = set(_ID_TOKEN_RE.findall(facts_text))
    cand_ids = set(_ID_TOKEN_RE.findall(norm))
    if not cand_ids.issubset(fact_ids):
        return False
    facts_lower = facts_text.lower()
    cand_lower = norm.lower()
    for zone in CANONICAL_ZONES:
        if zone in cand_lower and zone not in facts_lower:
            return False
    for sev in ("critical", "high", "medium", "low"):
        if re.search(rf"\b{sev}\b", cand_lower) and not re.search(rf"\b{sev}\b", facts_lower):
            return False
    if "no open alerts" in cand_lower and "no open alerts" not in facts_lower:
        return False
    if "no alerts" in cand_lower and "no open alerts" not in facts_lower and "no alerts" not in facts_lower:
        return False
    return True


_ALERT_SUMMARY_TIER: dict[str, int] = {
    "restricted_zone": 0,
    "suspicious_activity": 0,
    "night_presence": 0,
    "loitering": 0,
    "night_vehicle": 0,
    "repeat_entry": 1,
    "altitude": 2,
    "telemetry_rejected": 2,
    "telemetry_lost": 2,
}
_SEVERITY_RANK: dict[str, int] = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def _summary_alert_sort_key(alert: dict[str, Any]) -> tuple[int, int, str]:
    """Order intrusions/security events before repeat entries and telemetry faults."""
    return (
        _ALERT_SUMMARY_TIER.get(str(alert.get("rule", "")), 2),
        _SEVERITY_RANK.get(str(alert.get("severity", "Low")), 3),
        str(alert.get("timestamp", "")),
    )


def build_day_summary(store: SkyGuardStore) -> str:
    """Return exactly one plain-English sentence covering vehicles, people, and top alerts."""
    frames = store.list_frames(sort="timestamp_asc")
    if not frames:
        return "No frames are stored yet, so there are no vehicle movements, people sightings, or alerts to summarize."

    # Vehicles and people from stored detections/memory
    tracker = _build_memory_for_frames(frames)
    veh_parts: list[str] = []
    for hist in sorted(tracker.entities.values(), key=lambda h: (-h.entries, -len(h.frame_ids), h.label)):
        if hist.category != "vehicle":
            continue
        if hist.entries > 0 or hist.exits > 0:
            mov = []
            if hist.entries:
                mov.append(f"entered {hist.entries} time{'s' if hist.entries != 1 else ''}")
            if hist.exits:
                mov.append(f"exited {hist.exits} time{'s' if hist.exits != 1 else ''}")
            veh_parts.append(f"{hist.label} ({', '.join(mov)})")
        else:
            veh_parts.append(f"{hist.label} (parked/passing)")
    veh_summary = (
        "vehicles included " + ", ".join(veh_parts[:3])
        if veh_parts
        else "no vehicles were recorded"
    )

    person_frames = sum(
        1 for f in frames if any(d.get("category") == "person" for d in f.get("detections", []))
    )
    people_summary = (
        f"people appeared in {person_frames} frame{'s' if person_frames != 1 else ''}"
        if person_frames
        else "no people were detected"
    )

    open_alerts = sorted(
        store.list_alerts(status="open", sort="severity_time"),
        key=_summary_alert_sort_key,
    )
    critical_count = sum(1 for a in open_alerts if a["severity"] == "Critical")
    high_count = sum(1 for a in open_alerts if a["severity"] == "High")
    if open_alerts:
        top = open_alerts[0]
        top_title = str(top["title"]).replace(".", ",")
        alert_summary = (
            f"{len(open_alerts)} open alerts ({critical_count} critical, {high_count} high) "
            f"led by {top_title} at {top['zone']}"
        )
    else:
        alert_summary = "no open alerts"

    review_count = len(store.list_review_frames())
    review_clause = (
        f", plus {review_count} frame{'s' if review_count != 1 else ''} marked Needs review"
        if review_count
        else ""
    )

    sentence = (
        f"Across {len(frames)} frames, {veh_summary}; {people_summary}; "
        f"and there are {alert_summary}{review_clause}."
    )
    return _normalize_one_sentence(sentence)


def build_day_summary_with_source(
    store: SkyGuardStore,
    *,
    model_reword: Callable[[str], str] | None = None,
) -> tuple[str, str]:
    """Build the one-sentence summary and optionally let Gemini reword it safely.

    If Gemini adds any unsupported fact, number, ID, zone, or extra sentence, the
    model output is rejected and the deterministic summary is returned labeled 'rules'.
    """
    base = build_day_summary(store)
    if model_reword is None or store.count_frames() == 0:
        return base, "rules"
    try:
        candidate = model_reword(base)
    except Exception:
        return base, "rules"
    if isinstance(candidate, str) and verify_summary_grounded(candidate, base):
        return _normalize_one_sentence(candidate), "gemini"
    return base, "rules"


def build_entity_overview(store: SkyGuardStore) -> list[dict[str, Any]]:
    """Expose provisional entity histories for UI tables."""
    return get_entity_history_rows(store)
