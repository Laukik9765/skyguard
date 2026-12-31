"""Evaluate rules parser (and optional Gemini model) against hand-labeled frames.

Usage:
  python evaluate.py               # rules-only (works offline with zero API key)
  python evaluate.py --use-gemini  # compares rules vs live Gemini API (needs GEMINI_API_KEY)
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from skyguard.config import (
    BASE_DIR,
    PARAPHRASED_FRAMES_PATH,
    PARAPHRASED_LABELS_PATH,
    SAMPLE_FRAMES_PATH,
    SAMPLE_LABELS_PATH,
    SAMPLE_TELEMETRY_PATH,
    get_settings,
)
from skyguard.extract import FrameExtractor, parse_with_rules
from skyguard.models import FrameInput
from skyguard.pipeline import load_sample_day
from skyguard.security import GlobalDailyRateLimiter, SessionRateLimiter
from skyguard.store import SkyGuardStore

RESULTS_DIR = BASE_DIR / "results"


def _precision_recall_f1(tp: int, fp: int, fn: int) -> dict[str, float | int | None]:
    precision: float | None = tp / (tp + fp) if (tp + fp) > 0 else None
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    if precision is None:
        f1 = 0.0 if (tp + fp + fn) > 0 else 1.0
    else:
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(precision, 4) if precision is not None else None,
        "recall": round(recall, 4),
        "f1": round(f1, 4),
    }


def evaluate_object_extraction(
    frames_raw: list[dict[str, Any]],
    labels_raw: list[dict[str, Any]],
    *,
    extractor: FrameExtractor | None = None,
    use_model: bool = False,
) -> dict[str, Any]:
    labels_by_id = {row["frame_id"]: set(row["objects"]) for row in labels_raw}
    tp = fp = fn = 0
    misses: list[dict[str, Any]] = []
    sources: dict[str, int] = {}

    for idx, raw in enumerate(frames_raw, start=1):
        fid = raw["frame_id"]
        fi = FrameInput(
            frame_id=fid,
            timestamp=datetime.fromisoformat(raw["timestamp"]),
            zone=raw["zone"],
            description=raw["description"],
        )
        if extractor is not None and use_model:
            res = extractor.extract(fi, use_model=True, allow_sample_cache=False)
            if idx % 6 == 0 or idx == len(frames_raw):
                print(f"  Evaluated {idx}/{len(frames_raw)} frames (last source: {res.source})", flush=True)
            time.sleep(0.4)
        else:
            res = parse_with_rules(fi)

        sources[res.source] = sources.get(res.source, 0) + 1
        pred = {d.object_type.lower() for d in res.detections}
        gold = {o.lower() for o in labels_by_id.get(fid, set())}

        cur_tp = pred & gold
        cur_fp = pred - gold
        cur_fn = gold - pred
        tp += len(cur_tp)
        fp += len(cur_fp)
        fn += len(cur_fn)

        if cur_fp or cur_fn:
            misses.append(
                {
                    "frame_id": fid,
                    "description": raw["description"],
                    "expected": sorted(gold),
                    "predicted": sorted(pred),
                    "missed": sorted(cur_fn),
                    "extra": sorted(cur_fp),
                    "source": res.source,
                }
            )

    return {
        "metrics": _precision_recall_f1(tp, fp, fn),
        "frames_evaluated": len(frames_raw),
        "sources_used": sources,
        "misses": misses,
    }


def evaluate_sample_alerts() -> dict[str, Any]:
    """Compare generated frame-level alert rules against hand-labeled expectations."""
    labels_raw = json.loads(SAMPLE_LABELS_PATH.read_text(encoding="utf-8"))
    gold_by_frame = {row["frame_id"]: set(row["alert_rules"]) for row in labels_raw}
    settings = get_settings()

    with tempfile.TemporaryDirectory() as tmpdir:
        store = SkyGuardStore(Path(tmpdir) / "eval.db")
        extractor = FrameExtractor(settings)
        load_sample_day(
            store,
            settings,
            extractor,
            frames_path=SAMPLE_FRAMES_PATH,
            telemetry_path=SAMPLE_TELEMETRY_PATH,
        )
        alerts = store.list_alerts()

    pred_by_frame: dict[str, set[str]] = {fid: set() for fid in gold_by_frame}
    telemetry_alerts: list[str] = []
    for a in alerts:
        rule = a["rule"]
        fids = a["evidence_frame_ids"]
        if not fids:
            telemetry_alerts.append(f"{rule}:{','.join(a['evidence_telemetry_ids'])}")
            continue
        for fid in fids:
            if fid in pred_by_frame:
                pred_by_frame[fid].add(rule)

    tp = fp = fn = 0
    misses: list[dict[str, Any]] = []
    for fid, gold in sorted(gold_by_frame.items()):
        pred = pred_by_frame.get(fid, set())
        cur_tp = pred & gold
        cur_fp = pred - gold
        cur_fn = gold - pred
        tp += len(cur_tp)
        fp += len(cur_fp)
        fn += len(cur_fn)
        if cur_fp or cur_fn:
            misses.append(
                {
                    "frame_id": fid,
                    "expected_rules": sorted(gold),
                    "predicted_rules": sorted(pred),
                    "missed": sorted(cur_fn),
                    "extra": sorted(cur_fp),
                }
            )

    return {
        "metrics": _precision_recall_f1(tp, fp, fn),
        "frames_evaluated": len(gold_by_frame),
        "total_alerts_generated": len(alerts),
        "telemetry_only_alerts": telemetry_alerts,
        "misses": misses,
    }


def _render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# SkyGuard Evaluation Results",
        "",
        f"- **Date (UTC)**: {report['evaluated_at_utc']}",
        f"- **Mode**: {report['mode']}",
        f"- **Model**: {report['model_name']}",
        "",
        "## Summary Metrics",
        "",
        "| Benchmark | Frames | TP | FP | FN | Precision | Recall | F1 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for label, block in report["benchmarks"].items():
        m = block["metrics"]
        prec_str = "n/a" if m["precision"] is None else f"{m['precision']:.4f}"
        lines.append(
            f"| {label} | {block['frames_evaluated']} | {m['tp']} | {m['fp']} | {m['fn']} | "
            f"{prec_str} | {m['recall']:.4f} | {m['f1']:.4f} |"
        )
    lines.append("")

    for label, block in report["benchmarks"].items():
        lines.append(f"## Misses: {label}")
        lines.append("")
        misses = block.get("misses", [])
        if not misses:
            lines.append("None.")
        else:
            for miss in misses:
                if "expected" in miss:
                    lines.append(
                        f"- `{miss['frame_id']}`: expected `{miss['expected']}`, "
                        f"predicted `{miss['predicted']}`, missed `{miss['missed']}`, "
                        f"extra `{miss['extra']}` — \"{miss['description']}\""
                    )
                else:
                    lines.append(
                        f"- `{miss['frame_id']}`: expected `{miss['expected_rules']}`, "
                        f"predicted `{miss['predicted_rules']}`"
                    )
        lines.append("")

    if report.get("gemini_note"):
        lines.extend(["## Gemini Status", "", report["gemini_note"], ""])

    return "\n".join(lines)


def run_evaluation(
    *,
    use_gemini: bool = False,
    model_override: str = "",
    output_prefix: str = "",
) -> dict[str, Any]:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    settings = get_settings()
    if model_override:
        settings = dataclasses.replace(settings, gemini_model=model_override)
    sample_frames = json.loads(SAMPLE_FRAMES_PATH.read_text(encoding="utf-8"))
    sample_labels = json.loads(SAMPLE_LABELS_PATH.read_text(encoding="utf-8"))
    para_frames = json.loads(PARAPHRASED_FRAMES_PATH.read_text(encoding="utf-8"))
    para_labels = json.loads(PARAPHRASED_LABELS_PATH.read_text(encoding="utf-8"))

    benchmarks: dict[str, Any] = {
        "Rules - Sample Day Objects (36)": evaluate_object_extraction(
            sample_frames, sample_labels, use_model=False
        ),
        "Rules - Paraphrased Objects (12)": evaluate_object_extraction(
            para_frames, para_labels, use_model=False
        ),
        "Deterministic Alert Rules - Sample Day (36)": evaluate_sample_alerts(),
    }

    gemini_note = ""
    mode = "rules-only"
    model_name = "deterministic-rules-v1"

    if use_gemini:
        if not settings.has_api_key:
            gemini_note = (
                "Gemini evaluation was requested but GEMINI_API_KEY is not set. "
                "No Gemini numbers were generated."
            )
        else:
            mode = "rules+gemini"
            model_name = settings.gemini_model
            # Dedicated evaluation limiter (higher than UI per-session 5/min cap so all 48 frames run).
            eval_session_limiter = SessionRateLimiter(per_minute=60, per_day=120)
            eval_global_limiter = GlobalDailyRateLimiter(daily_cap=120)
            extractor = FrameExtractor(
                settings,
                session_limiter=eval_session_limiter,
                global_limiter=eval_global_limiter,
            )
            print(f"Running live Gemini evaluation with model={settings.gemini_model} (backup={settings.gemini_backup_model})...", flush=True)
            benchmarks["Gemini - Sample Day Objects (36)"] = evaluate_object_extraction(
                sample_frames, sample_labels, extractor=extractor, use_model=True
            )
            benchmarks["Gemini - Paraphrased Objects (12)"] = evaluate_object_extraction(
                para_frames, para_labels, extractor=extractor, use_model=True
            )
            gemini_note = f"Evaluated live against {settings.gemini_model} (backup: {settings.gemini_backup_model})."
    else:
        gemini_note = (
            "Live Gemini evaluation was not run (no --use-gemini flag or API key in this environment). "
            "Run `python evaluate.py --use-gemini` after setting GEMINI_API_KEY in `.env`."
        )

    report = {
        "evaluated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "mode": mode,
        "model_name": model_name,
        "benchmarks": benchmarks,
        "gemini_note": gemini_note,
    }

    slug = output_prefix or ("evaluation_gemini" if (use_gemini and settings.has_api_key) else "evaluation_rules")
    json_path = RESULTS_DIR / f"{slug}.json"
    md_path = RESULTS_DIR / f"{slug}.md"
    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(_render_markdown(report), encoding="utf-8")
    print(f"Saved {json_path} and {md_path}")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate SkyGuard extraction and alert rules.")
    parser.add_argument(
        "--use-gemini",
        action="store_true",
        help="Also evaluate live Gemini API extraction (requires GEMINI_API_KEY).",
    )
    parser.add_argument(
        "--model",
        default="",
        help="Optional Gemini model override (e.g. gemini-3.5-flash-lite).",
    )
    parser.add_argument(
        "--output-prefix",
        default="",
        help="Optional output filename prefix under results/ (preserves previously recorded files).",
    )
    args = parser.parse_args()
    run_evaluation(
        use_gemini=args.use_gemini,
        model_override=args.model,
        output_prefix=args.output_prefix,
    )


if __name__ == "__main__":
    main()
