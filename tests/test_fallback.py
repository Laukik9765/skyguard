"""Tests for just-in-case fallback mechanisms."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from skyguard.config import SAMPLE_FRAMES_PATH, SIMULATED_DEMO_LINK_TAG, Settings
from skyguard.extract import FrameExtractor, ModelCircuitBreaker, load_sample_cache
from skyguard.models import FrameInput
from skyguard.pipeline import load_sample_day
from skyguard.store import SkyGuardStore


def _key_settings() -> Settings:
    return Settings(
        gemini_api_key="unit-test-placeholder-key-0099",
        gemini_model="gemini-3.5-flash-lite",
        gemini_backup_model="gemini-3.5-flash-lite",
        telemetry_hmac_key=SIMULATED_DEMO_LINK_TAG,
        global_daily_model_cap=50,
        telemetry_key_is_demo=True,
    )


def test_circuit_breaker_opens_and_fails_fast_to_rules() -> None:
    calls = {"n": 0}

    def always_down(model_name: str, desc: str) -> str:
        calls["n"] += 1
        raise RuntimeError("503 UNAVAILABLE")

    cb = ModelCircuitBreaker(failure_threshold=2, cooldown_seconds=60.0)
    ex = FrameExtractor(_key_settings(), circuit_breaker=cb, gemini_caller=always_down)

    fi1 = FrameInput(
        frame_id="CB1",
        timestamp=datetime(2026, 12, 30, 20, 0),
        zone="restricted zone",
        description="A shadowed figure near the fence.",
    )
    # First two frames fail and trip the breaker.
    r1 = ex.extract(fi1, use_model=True, allow_sample_cache=False)
    assert r1.source == "rules"
    assert r1.needs_review is True
    assert r1.review_priority == "high"
    assert cb.is_open is False

    r2 = ex.extract(fi1.model_copy(update={"frame_id": "CB2"}), use_model=True, allow_sample_cache=False)
    assert r2.source == "rules"
    assert cb.is_open is True
    calls_at_trip = calls["n"]

    # Third frame must NOT call Gemini at all (instant fail-fast to rules + Needs review).
    r3 = ex.extract(fi1.model_copy(update={"frame_id": "CB3"}), use_model=True, allow_sample_cache=False)
    assert r3.source == "rules"
    assert r3.needs_review is True
    assert calls["n"] == calls_at_trip

    # Cooldown expiry allows a probe call again.
    assert cb.allow_call(now=10**9) is True


def test_store_in_memory_fallback_when_disk_path_unusable(tmp_path: Path) -> None:
    # Create a regular file where a parent directory would need to exist -> OSError on mkdir.
    blocker = tmp_path / "not_a_dir"
    blocker.write_text("block", encoding="utf-8")
    bad_db_path = blocker / "session.db"

    store = SkyGuardStore.create_with_fallback(bad_db_path)
    assert store.is_memory_fallback is True

    settings = _key_settings()
    stats = load_sample_day(store, settings, FrameExtractor(settings))
    assert stats["frames_total"] == 36
    assert store.count_frames() == 36
    assert len(store.list_alerts()) == 12


def test_missing_telemetry_file_falls_back_without_crashing(tmp_path: Path) -> None:
    store = SkyGuardStore(tmp_path / "no_tel.db")
    settings = _key_settings()
    missing_tel = tmp_path / "does_not_exist.json"

    stats = load_sample_day(
        store,
        settings,
        FrameExtractor(settings),
        frames_path=SAMPLE_FRAMES_PATH,
        telemetry_path=missing_tel,
    )
    assert stats["telemetry_degraded"] == 1
    assert stats["frames_total"] == 36
    # Every frame must explicitly be stored as 'missing' (never guessed).
    assert all(f["telemetry_status"] == "missing" for f in store.list_frames())
    assert any(a["rule"] == "telemetry_lost" for a in store.list_alerts())


def test_corrupt_sample_cache_falls_back_to_empty_dict(tmp_path: Path) -> None:
    bad_cache = tmp_path / "corrupt_cache.json"
    bad_cache.write_text("{not valid json", encoding="utf-8")
    assert load_sample_cache(bad_cache) == {}
