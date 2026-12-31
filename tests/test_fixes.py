"""Regression tests written first (TDD) for the 5 requested fixes."""

from __future__ import annotations

from pathlib import Path

from skyguard.config import SIMULATED_DEMO_LINK_TAG, Settings
from skyguard.extract import FrameExtractor, parse_with_rules
from skyguard.models import FrameInput
from skyguard.pipeline import ingest_frames_and_run_rules, load_sample_day
from skyguard.query import answer_followup, build_day_summary
from skyguard.store import SkyGuardStore


def _demo_settings() -> Settings:
    return Settings(
        gemini_api_key="",
        gemini_model="gemini-3.5-flash-lite",
        gemini_backup_model="gemini-3.5-flash-lite",
        telemetry_hmac_key=SIMULATED_DEMO_LINK_TAG,
        global_daily_model_cap=50,
        telemetry_key_is_demo=True,
    )


def _loaded_store(tmp_path: Path, name: str = "fix.db") -> tuple[SkyGuardStore, Settings, FrameExtractor]:
    settings = _demo_settings()
    store = SkyGuardStore(tmp_path / name)
    extractor = FrameExtractor(settings)
    load_sample_day(store, settings, extractor)
    return store, settings, extractor


def test_1_was_were_there_not_treated_as_zone_reference(tmp_path: Path) -> None:
    store, _, _ = _loaded_store(tmp_path)
    # Seed previous context with zone='main gate'
    _, ctx = answer_followup("Any alerts at the main gate?", store, context={})
    assert ctx["zone"] == "main gate"

    # Existential "were there" must NOT filter to the previous zone ('main gate')
    ans_were, _ = answer_followup("Were there any alerts?", store, context=ctx)
    assert ans_were.intent == "alerts_query"
    assert not ans_were.answer.lower().startswith("found 5 alert(s) at main gate:")
    assert ans_were.answer.startswith("Found 13 alert(s):")
    assert "F028" in ans_were.cited_frame_ids  # restricted zone alert must be included!

    # Existential "was there" with NO prior context must NOT ask "which zone do you mean by 'there'?"
    ans_was, _ = answer_followup("Was there a dog?", store, context={})
    assert ans_was.intent != "clarify"
    assert "F020" in ans_was.cited_frame_ids


def test_2_unknown_objects_return_no_match_not_previous_zone(tmp_path: Path) -> None:
    store, _, _ = _loaded_store(tmp_path)
    _, ctx = answer_followup("Any alerts at the main gate?", store, context={})
    assert ctx["zone"] == "main gate"

    for q in (
        "Was there a helicopter?",
        "Were there any drones at the main gate?",
        "Show all tractors",
        "Any elephants at the main gate?",
    ):
        ans, _ = answer_followup(q, store, context=ctx)
        assert ans.no_match is True, f"Expected no_match for {q!r}, got {ans}"
        assert ans.cited_frame_ids == [], f"Unexpected citations for {q!r}: {ans.cited_frame_ids}"


def test_3_negation_applies_only_to_its_own_clause() -> None:
    from datetime import datetime

    fi = FrameInput(
        frame_id="NEG1",
        timestamp=datetime(2026, 12, 30, 9, 0),
        zone="main gate",
        description="No one near the gate, but a blue truck entered the garage.",
    )
    res = parse_with_rules(fi)
    obj_types = {d.object_type for d in res.detections}
    assert "person" not in obj_types
    assert "truck" in obj_types


def test_4_configurable_suspicious_activity_alert_deterministic(tmp_path: Path) -> None:
    settings = _demo_settings()
    store = SkyGuardStore(tmp_path / "susp.db")
    extractor = FrameExtractor(settings)
    ingest_frames_and_run_rules(
        [
            {
                "frame_id": "S1",
                "timestamp": "2026-12-30T14:00:00",
                "zone": "warehouse",
                "description": "Thick smoke drifting near the warehouse door.",
            },
            {
                "frame_id": "S2",
                "timestamp": "2026-12-30T14:05:00",
                "zone": "parking",
                "description": "Two individuals fighting in the parking lot.",
            },
            {
                "frame_id": "S3",
                "timestamp": "2026-12-30T14:10:00",
                "zone": "main gate",
                "description": "No weapon or smoke visible near the main gate.",
            },
        ],
        store,
        extractor,
        use_model=False,
        allow_sample_cache=False,
    )
    alerts = store.list_alerts()
    susp = [a for a in alerts if a["rule"] == "suspicious_activity"]
    ev_ids = {fid for a in susp for fid in a["evidence_frame_ids"]}
    assert "S1" in ev_ids
    assert "S2" in ev_ids
    assert "S3" not in ev_ids  # negated clause must NOT trigger!


def test_5_summary_orders_intrusions_before_telemetry_faults(tmp_path: Path) -> None:
    store, _, _ = _loaded_store(tmp_path)
    summary = build_day_summary(store)
    assert "Restricted-zone intrusion" in summary
    assert "led by Restricted-zone intrusion" in summary
