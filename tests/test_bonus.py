"""Tests for bonus polish items: one-sentence summary, follow-up Q&A, and session isolation."""

from __future__ import annotations

import secrets
from pathlib import Path

from skyguard.config import SIMULATED_DEMO_LINK_TAG, Settings
from skyguard.extract import FrameExtractor
from skyguard.pipeline import ingest_frames_and_run_rules, load_sample_day
from skyguard.query import (
    answer_followup,
    build_day_summary,
    build_day_summary_with_source,
    is_single_sentence,
)
from skyguard.store import SkyGuardStore, build_session_db_path


def _demo_settings() -> Settings:
    return Settings(
        gemini_api_key="",
        gemini_model="gemini-3.5-flash-lite",
        gemini_backup_model="gemini-3.5-flash-lite",
        telemetry_hmac_key=SIMULATED_DEMO_LINK_TAG,
        global_daily_model_cap=50,
        telemetry_key_is_demo=True,
    )


def _loaded_store(tmp_path: Path, name: str = "bonus.db") -> tuple[SkyGuardStore, Settings, FrameExtractor]:
    settings = _demo_settings()
    store = SkyGuardStore(tmp_path / name)
    extractor = FrameExtractor(settings)
    load_sample_day(store, settings, extractor)
    return store, settings, extractor


def test_followup_f150_entry_then_last_leave(tmp_path: Path) -> None:
    store, _, _ = _loaded_store(tmp_path)
    a1, ctx1 = answer_followup("How many times did the F150 enter?", store, context=None)
    assert a1.intent == "vehicle_entry_count"
    assert "entered 2 time(s)" in a1.answer
    assert a1.cited_frame_ids == ["F012", "F025"]

    a2, ctx2 = answer_followup("When did it last leave?", store, context=ctx1)
    assert a2.intent == "vehicle_last_exit"
    assert "19:05" in a2.answer
    assert "F031" in a2.cited_frame_ids
    assert ctx2["zone"] == "main gate"


def test_followup_main_gate_alerts_then_actions_and_there(tmp_path: Path) -> None:
    store, _, _ = _loaded_store(tmp_path)
    a1, ctx1 = answer_followup("Any alerts at the main gate?", store, context=None)
    assert a1.intent == "alerts_query"
    assert not a1.no_match
    assert "at main gate" in a1.answer
    # Only main gate alerts (must NOT leak restricted_zone F028/F029 or altitude F023!)
    assert "F028" not in a1.cited_frame_ids
    assert "F023" not in a1.cited_frame_ids
    assert all(f in a1.cited_frame_ids for f in ("F001", "F002", "F003", "F005", "F012", "F025"))

    a2, ctx2 = answer_followup("What should I do about them?", store, context=ctx1)
    assert a2.intent == "alert_actions"
    assert "Recommended actions" in a2.answer
    assert "F001" in a2.cited_frame_ids
    assert len(ctx2["alert_ids"]) == len(ctx1["alert_ids"])

    # Resolve 'there' -> main gate
    a3, _ = answer_followup("Who was there after midnight?", store, context=ctx2)
    assert a3.intent == "zone_time_presence"
    assert a3.cited_frame_ids == ["F001", "F002", "F003"]


def test_ambiguous_followups_ask_for_clarification(tmp_path: Path) -> None:
    store, _, _ = _loaded_store(tmp_path)
    for q in (
        "When did it last leave?",
        "What should I do about them?",
        "Who was there after midnight?",
    ):
        ans, _ = answer_followup(q, store, context={})
        assert ans.intent == "clarify"
        assert ans.no_match is True
        assert "?" in ans.answer


def test_objects_question_works_without_api_key(tmp_path: Path) -> None:
    store, _, _ = _loaded_store(tmp_path)
    ans, _ = answer_followup("What objects were in the video?", store, context=None)
    assert ans.intent == "object_inventory"
    assert ans.source == "rules"
    for expected in ("person", "truck", "sedan", "van", "dog", "package"):
        assert expected in ans.answer
    assert ans.cited_frame_ids


def test_one_sentence_summary_updates_and_rejects_hallucinated_model_output(tmp_path: Path) -> None:
    store, settings, extractor = _loaded_store(tmp_path)
    summary, source = build_day_summary_with_source(store)
    assert source == "rules"
    assert is_single_sentence(summary) is True
    assert "36 frames" in summary
    assert "F150" in summary
    assert "entered 2 times" in summary
    assert "people appeared in" in summary
    assert "critical" in summary.lower()
    assert "high" in summary.lower()

    # Valid model rewording -> accepted and labeled 'gemini'
    def good_reword(base: str) -> str:
        return (
            "Across 36 frames, the Blue Ford F150 truck entered 2 times and exited 2 times, "
            "people appeared in 8 frames, and 12 open alerts include 4 critical and 5 high led by Restricted-zone intrusion at restricted zone."
        )

    s_good, src_good = build_day_summary_with_source(store, model_reword=good_reword)
    assert src_good == "gemini"
    assert is_single_sentence(s_good) is True

    # Reject invented numbers
    _, src_bad_num = build_day_summary_with_source(
        store, model_reword=lambda b: "Across 99 frames, 12 open alerts occurred."
    )
    assert src_bad_num == "rules"

    # Reject multiple sentences
    _, src_multi = build_day_summary_with_source(
        store, model_reword=lambda b: "Across 36 frames, vehicles moved. There are 12 open alerts."
    )
    assert src_multi == "rules"

    # Reject invented zone
    _, src_bad_zone = build_day_summary_with_source(
        store, model_reword=lambda b: "Across 36 frames, alerts occurred in warehouse."
    )
    assert src_bad_zone == "rules"

    # Updates after new frame
    ingest_frames_and_run_rules(
        [
            {
                "frame_id": "C001",
                "timestamp": "2026-12-30T21:30:00",
                "zone": "parking",
                "description": "One person walking in parking.",
            }
        ],
        store,
        extractor,
        use_model=False,
        allow_sample_cache=False,
    )
    after_add = build_day_summary(store)
    assert is_single_sentence(after_add) is True
    assert "37 frames" in after_add

    # Updates after Reset
    store.reset_all()
    after_reset = build_day_summary(store)
    assert is_single_sentence(after_reset) is True
    assert "No frames are stored" in after_reset

    # Updates after Replay
    load_sample_day(store, settings, extractor, reset_first=True)
    after_replay = build_day_summary(store)
    assert is_single_sentence(after_replay) is True
    assert "36 frames" in after_replay


def test_session_isolation_for_db_and_chat_context(tmp_path: Path) -> None:
    s1 = SkyGuardStore(build_session_db_path(secrets.token_hex(16), tmp_path))
    s2 = SkyGuardStore(build_session_db_path(secrets.token_hex(16), tmp_path))
    settings = _demo_settings()
    load_sample_day(s1, settings, FrameExtractor(settings))
    ingest_frames_and_run_rules(
        [
            {
                "frame_id": "S2_01",
                "timestamp": "2026-12-30T09:00:00",
                "zone": "garage",
                "description": "A red Toyota Tacoma enters the garage.",
            }
        ],
        s2,
        FrameExtractor(settings),
        allow_sample_cache=False,
    )

    _, ctx1 = answer_followup("How many times did the F150 enter?", s1, context={})
    # Session 2 starts with empty context -> 'it' must NOT leak Session 1's F150!
    ans2, ctx2 = answer_followup("When did it last leave?", s2, context={})
    assert ans2.intent == "clarify"
    assert ctx1["entity"]["model"] == "F150"
    assert ctx2["entity"] is None
    assert s1.count_frames() == 36
    assert s2.count_frames() == 1
