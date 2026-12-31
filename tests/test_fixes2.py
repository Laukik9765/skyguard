"""Tests for drone problems query, 'not a single person' negation, suspicious activity patterns, and F028 alert deduplication."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from skyguard.config import SIMULATED_DEMO_LINK_TAG, Settings
from skyguard.extract import FrameExtractor, parse_with_rules
from skyguard.models import FrameInput
from skyguard.pipeline import ingest_frames_and_run_rules, load_sample_day
from skyguard.query import answer_followup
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


def _loaded_store(tmp_path: Path, name: str = "fixes2.db") -> tuple[SkyGuardStore, Settings, FrameExtractor]:
    settings = _demo_settings()
    store = SkyGuardStore(tmp_path / name)
    extractor = FrameExtractor(settings)
    load_sample_day(store, settings, extractor)
    return store, settings, extractor


def test_were_there_any_drone_problems_returns_all_three_types_with_evidence(tmp_path: Path) -> None:
    store, _, _ = _loaded_store(tmp_path)
    ans, _ = answer_followup("Were there any drone problems?", store, context={})
    assert ans.intent == "telemetry_issues"
    assert not ans.no_match
    lower = ans.answer.lower()
    # Must include all 3 alert types and their evidence IDs
    assert "telemetry rejected" in lower
    assert "telemetry missing" in lower
    assert "altitude" in lower
    for tel_id in ("T021", "T030_BAD", "T033_JUMP", "T023"):
        assert tel_id in ans.answer
    for fid in ("F023", "F027", "F030"):
        assert fid in ans.cited_frame_ids


def test_not_a_single_person_negation_detects_no_person() -> None:
    fi = FrameInput(
        frame_id="NEG2",
        timestamp=datetime(2026, 12, 30, 0, 30),
        zone="main gate",
        description="There is not a single person at the gate.",
    )
    res = parse_with_rules(fi)
    assert res.detections == []

    # Clause-scoped still works with this negation wording
    fi2 = FrameInput(
        frame_id="NEG3",
        timestamp=datetime(2026, 12, 30, 9, 0),
        zone="main gate",
        description="There is not a single person at the gate, but a white van enters.",
    )
    res2 = parse_with_rules(fi2)
    assert {d.object_type for d in res2.detections} == {"van"}


def test_suspicious_activity_gun_knife_window_and_false_positives(tmp_path: Path) -> None:
    settings = _demo_settings()
    store = SkyGuardStore(tmp_path / "susp2.db")
    extractor = FrameExtractor(settings)
    ingest_frames_and_run_rules(
        [
            {"frame_id": "K1", "timestamp": "2026-12-30T10:00:00", "zone": "main gate", "description": "A person holding a gun near the keypad."},
            {"frame_id": "K2", "timestamp": "2026-12-30T10:05:00", "zone": "garage", "description": "One person carrying a knife beside the door."},
            {"frame_id": "K3", "timestamp": "2026-12-30T10:10:00", "zone": "parking", "description": "Someone breaking a car window in row A."},
            {"frame_id": "K4", "timestamp": "2026-12-30T12:00:00", "zone": "warehouse", "description": "Two workers breaking for lunch outside the warehouse."},
            {"frame_id": "K5", "timestamp": "2026-12-30T12:10:00", "zone": "main gate", "description": "A delivery person who is not armed stands at the gate."},
        ],
        store,
        extractor,
        use_model=False,
        allow_sample_cache=False,
    )
    susp = [a for a in store.list_alerts() if a["rule"] == "suspicious_activity"]
    ev_ids = {fid for a in susp for fid in a["evidence_frame_ids"]}
    assert {"K1", "K2", "K3"}.issubset(ev_ids)
    assert "K4" not in ev_ids  # "breaking for lunch" must NOT trigger
    assert "K5" not in ev_ids  # "not armed" must NOT trigger


def test_one_incident_one_alert_f028_climbing_detail_merged(tmp_path: Path) -> None:
    store, _, _ = _loaded_store(tmp_path)
    alerts = store.list_alerts()
    # Sample day has 12 unique incidents (NO second suspicious_activity alert for F028!)
    assert len(alerts) == 12
    f028_alerts = [a for a in alerts if "F028" in a["evidence_frame_ids"]]
    assert len(f028_alerts) == 1
    assert f028_alerts[0]["rule"] == "restricted_zone"
    assert "climb" in f028_alerts[0]["explanation"].lower()
