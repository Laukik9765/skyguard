"""Functional tests for SkyGuard covering every requirement in section 10."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest

from skyguard.config import Settings, SIMULATED_DEMO_LINK_TAG
from skyguard.extract import FrameExtractor, parse_with_rules
from skyguard.models import FrameInput
from skyguard.pipeline import ingest_frames_and_run_rules, load_sample_day
from skyguard.query import answer_question, build_day_summary, verify_citations
from skyguard.store import SkyGuardStore


def _demo_settings(api_key: str = "") -> Settings:
    return Settings(
        gemini_api_key=api_key,
        gemini_model="gemini-3.8-flash",
        gemini_backup_model="gemini-3.5-flash-lite",
        telemetry_hmac_key=SIMULATED_DEMO_LINK_TAG,
        global_daily_model_cap=50,
        telemetry_key_is_demo=True,
    )


def _loaded_store(tmp_path: Path, api_key: str = "") -> tuple[SkyGuardStore, Settings, FrameExtractor]:
    db_path = tmp_path / "func.db"
    settings = _demo_settings(api_key=api_key)
    store = SkyGuardStore(db_path)
    extractor = FrameExtractor(settings)
    load_sample_day(store, settings, extractor)
    return store, settings, extractor


def test_truck_logged_and_searchable(tmp_path: Path) -> None:
    store, _, _ = _loaded_store(tmp_path)
    ans = answer_question("Show all truck events", store)
    assert not ans.no_match
    assert len(ans.cited_frame_ids) == 7
    assert ans.cited_frame_ids == ["F012", "F013", "F014", "F016", "F025", "F026", "F031"]


def test_midnight_alert_and_loitering_duration(tmp_path: Path) -> None:
    store, _, _ = _loaded_store(tmp_path)
    alerts = store.list_alerts()
    night_alerts = [a for a in alerts if a["rule"] == "night_presence" and a["zone"] == "main gate"]
    loiter_alerts = [a for a in alerts if a["rule"] == "loitering" and a["zone"] == "main gate"]
    assert len(night_alerts) == 1
    assert night_alerts[0]["severity"] == "High"
    assert night_alerts[0]["evidence_frame_ids"] == ["F001", "F002", "F003"]
    assert len(loiter_alerts) == 1
    assert loiter_alerts[0]["severity"] == "High"
    assert loiter_alerts[0]["evidence_frame_ids"] == ["F001", "F002", "F003"]
    assert "6 min" in loiter_alerts[0]["title"]


def test_loitering_not_triggered_when_gap_exceeds_five_minutes(tmp_path: Path) -> None:
    settings = _demo_settings()
    store = SkyGuardStore(tmp_path / "gap.db")
    extractor = FrameExtractor(settings)
    ingest_frames_and_run_rules(
        [
            {"frame_id": "G1", "timestamp": "2026-12-30T10:00:00", "zone": "parking", "description": "One person standing in parking."},
            {"frame_id": "G2", "timestamp": "2026-12-30T10:08:00", "zone": "parking", "description": "One person walking in parking."},
        ],
        store,
        extractor,
        use_model=False,
        allow_sample_cache=False,
    )
    loiter = [a for a in store.list_alerts() if a["rule"] == "loitering"]
    assert loiter == []


def test_two_entries_and_no_double_counting(tmp_path: Path) -> None:
    store, _, _ = _loaded_store(tmp_path)
    ans = answer_question("How many times did the blue F150 enter?", store)
    assert "entered 2 time(s)" in ans.answer
    assert ans.cited_frame_ids == ["F012", "F025"]

    repeat_alerts = [a for a in store.list_alerts() if a["rule"] == "repeat_entry"]
    assert len(repeat_alerts) == 1
    assert repeat_alerts[0]["severity"] == "Low"
    assert repeat_alerts[0]["evidence_frame_ids"] == ["F012", "F025"]

    # Silver sedan stayed parked in 3 frames -> 0 entries, no repeat entry alert
    sedan_ans = answer_question("How many times did the silver sedan enter?", store)
    assert "0 entry events" in sedan_ans.answer


def test_duplicate_alert_suppressed_and_status_preserved(tmp_path: Path) -> None:
    store, settings, extractor = _loaded_store(tmp_path)
    initial_alerts = store.list_alerts()
    target_id = initial_alerts[0]["alert_id"]
    assert store.update_alert_status(target_id, "acknowledged") is True

    # Replay frames without clearing alerts -> idempotent, status preserved
    load_sample_day(store, settings, extractor, reset_first=False)
    after_alerts = store.list_alerts()
    assert len(after_alerts) == len(initial_alerts)
    updated = next(a for a in after_alerts if a["alert_id"] == target_id)
    assert updated["status"] == "acknowledged"

    # Audit log recorded the status transition
    logs = store.list_audit_log()
    assert any(l["event_type"] == "alert_status_change" and l["target_id"] == target_id for l in logs)


def test_negation_produces_no_detections(tmp_path: Path) -> None:
    fi = FrameInput(
        frame_id="N1",
        timestamp=datetime(2026, 12, 30, 0, 25),
        zone="main gate",
        description="No one near the gate. No person or truck present.",
    )
    res = parse_with_rules(fi)
    assert res.detections == []

    store, _, _ = _loaded_store(tmp_path)
    for fid in ("F004", "F017", "F034"):
        frame = store.get_frame(fid)
        assert frame is not None
        assert frame["detections"] == []


def test_search_by_object_and_time_and_required_questions(tmp_path: Path) -> None:
    store, _, _ = _loaded_store(tmp_path)
    # Time window filter
    morning_trucks = store.list_frames(
        object_type="truck",
        start_time="2026-12-30T08:00:00",
        end_time="2026-12-30T12:00:00",
    )
    assert [f["frame_id"] for f in morning_trucks] == ["F012", "F013", "F014", "F016"]

    # After midnight
    q_mid = answer_question("Who was at the main gate after midnight?", store)
    assert q_mid.cited_frame_ids == ["F001", "F002", "F003"]

    # Object inventory
    q_obj = answer_question("What objects were in the video?", store)
    for expected in ("person", "truck", "sedan", "van", "dog", "bicycle", "forklift", "package"):
        assert expected in q_obj.answer

    # No match
    q_none = answer_question("Show all helicopter events", store)
    assert q_none.no_match is True
    assert q_none.cited_frame_ids == []

    # Citation verification strips invented frame IDs
    assert verify_citations(["F001", "F999", "FAKE"], store.list_known_frame_ids()) == ["F001"]


def test_missing_telemetry_and_altitude_alert(tmp_path: Path) -> None:
    store, _, _ = _loaded_store(tmp_path)
    f027 = store.get_frame("F027")
    assert f027 is not None
    assert f027["telemetry_status"] == "missing"
    assert f027["altitude"] is None

    f023 = store.get_frame("F023")
    assert f023 is not None
    assert f023["altitude"] == pytest.approx(68.4, rel=1e-3)

    alerts = store.list_alerts()
    assert any(a["rule"] == "telemetry_lost" and "F027" in a["evidence_frame_ids"] for a in alerts)
    alt_alerts = [a for a in alerts if a["rule"] == "altitude"]
    assert len(alt_alerts) == 1
    assert alt_alerts[0]["severity"] == "High"


def test_empty_frame_stored_and_persistence_after_reconnect(tmp_path: Path) -> None:
    store, _, _ = _loaded_store(tmp_path)
    db_path = store.db_path
    empty = store.get_frame("F009")
    assert empty is not None
    assert empty["detections"] == []

    # Change an alert status, then open a brand new SkyGuardStore pointing at the same file
    target = store.list_alerts()[0]["alert_id"]
    store.update_alert_status(target, "resolved")

    reconnected = SkyGuardStore(db_path)
    assert reconnected.count_frames() == 36
    assert reconnected.get_frame("F009") is not None
    res_alert = next(a for a in reconnected.list_alerts() if a["alert_id"] == target)
    assert res_alert["status"] == "resolved"
    assert "36 frames" in build_day_summary(reconnected)


def test_no_key_and_api_failure_fallback(tmp_path: Path) -> None:
    # No key -> rules mode
    no_key_settings = _demo_settings(api_key="")
    ext_no_key = FrameExtractor(no_key_settings)
    fi = FrameInput(
        frame_id="T1",
        timestamp=datetime(2026, 12, 30, 9, 0),
        zone="garage",
        description="A red truck enters the garage.",
    )
    res = ext_no_key.extract(fi, use_model=True, allow_sample_cache=False)
    assert res.source == "rules"
    assert any(d.object_type == "truck" for d in res.detections)

    # API failure -> retries then falls back to rules cleanly
    calls = {"count": 0}

    def failing_caller(model_name: str, desc: str) -> str:
        calls["count"] += 1
        raise RuntimeError("Simulated 503 service unavailable")

    key_settings = _demo_settings(api_key="unit-test-placeholder-key-0001")
    ext_fail = FrameExtractor(key_settings, gemini_caller=failing_caller)
    res_fail = ext_fail.extract(fi, use_model=True, allow_sample_cache=False)
    assert res_fail.source == "rules"
    assert calls["count"] >= 2  # retried before falling back
    assert any(d.object_type == "truck" for d in res_fail.detections)
