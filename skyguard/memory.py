"""Provisional entity history tracking across frames of a day."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from skyguard.models import DetectionItem, FrameInput


@dataclass
class EntityHistory:
    """Tracked timeline for a provisionally matched entity."""

    entity_key: str
    object_type: str
    category: str
    label: str
    first_seen: datetime
    last_seen: datetime
    last_zone: str
    entries: int = 0
    exits: int = 0
    entry_frame_ids: list[str] = field(default_factory=list)
    exit_frame_ids: list[str] = field(default_factory=list)
    frame_ids: list[str] = field(default_factory=list)
    zones_visited: list[str] = field(default_factory=list)
    provisional: bool = True
    _currently_inside: bool = False


def make_entity_key(det: DetectionItem, zone: str) -> str:
    """Build a deterministic provisional matching key from normalised attributes."""
    if det.category == "vehicle":
        parts = [det.color.strip().lower(), det.make.strip().lower(), det.model.strip().lower(), det.object_type.strip().lower()]
        slug = "_".join(p for p in parts if p)
        return f"veh:{slug or 'vehicle'}"
    if det.category == "person":
        return f"person:{zone.strip().lower().replace(' ', '_')}"
    return f"{det.category}:{det.object_type.strip().lower()}"


def _format_entity_label(det: DetectionItem, zone: str) -> str:
    if det.category == "vehicle":
        parts = [det.color.title() if det.color else "", det.make, det.model, det.object_type]
        return " ".join(p for p in parts if p).strip() or "Vehicle"
    if det.category == "person":
        return f"Person at {zone}"
    return det.object_type.title()


class MemoryTracker:
    """Maintains provisional entity history across chronologically processed frames."""

    def __init__(self) -> None:
        self.entities: dict[str, EntityHistory] = {}

    def assign_and_update(
        self,
        frame: FrameInput,
        detections: list[DetectionItem],
    ) -> list[DetectionItem]:
        """Assign provisional entity_key to each detection and update entity timelines."""
        updated: list[DetectionItem] = []
        seen_entry_keys: set[str] = set()
        seen_exit_keys: set[str] = set()

        for det in detections:
            zone = det.zone or frame.zone
            key = make_entity_key(det, zone)
            det_copy = det.model_copy(update={"entity_key": key, "zone": zone, "provisional": True})
            updated.append(det_copy)

            label = _format_entity_label(det_copy, zone)
            hist = self.entities.get(key)
            if hist is None:
                hist = EntityHistory(
                    entity_key=key,
                    object_type=det_copy.object_type,
                    category=det_copy.category,
                    label=label,
                    first_seen=frame.timestamp,
                    last_seen=frame.timestamp,
                    last_zone=zone,
                )
                self.entities[key] = hist
            else:
                if frame.timestamp < hist.first_seen:
                    hist.first_seen = frame.timestamp
                if frame.timestamp >= hist.last_seen:
                    hist.last_seen = frame.timestamp
                    hist.last_zone = zone

            if frame.frame_id not in hist.frame_ids:
                hist.frame_ids.append(frame.frame_id)
            if zone not in hist.zones_visited:
                hist.zones_visited.append(zone)

            # Count distinct entries / exits without double counting internal movements or parking.
            if det_copy.activity == "entering" and key not in seen_entry_keys:
                if not hist._currently_inside:
                    hist.entries += 1
                    hist.entry_frame_ids.append(frame.frame_id)
                    hist._currently_inside = True
                    seen_entry_keys.add(key)
            elif det_copy.activity == "exiting" and key not in seen_exit_keys:
                hist.exits += 1
                hist.exit_frame_ids.append(frame.frame_id)
                hist._currently_inside = False
                seen_exit_keys.add(key)
            elif det_copy.activity in ("parked", "moving", "passing") and det_copy.category == "vehicle":
                # Visiting garage or remaining parked keeps it inside without incrementing entries.
                if not hist._currently_inside and hist.entries == 0 and det_copy.activity == "parked":
                    # Parked-only vehicle was already on site; do not count as an entry.
                    hist._currently_inside = False

        return updated

    def summary_rows(self) -> list[dict[str, object]]:
        rows: list[dict[str, object]] = []
        for hist in sorted(self.entities.values(), key=lambda h: h.first_seen):
            rows.append(
                {
                    "entity_key": hist.entity_key,
                    "label": hist.label,
                    "category": hist.category,
                    "first_seen": hist.first_seen.isoformat(timespec="seconds"),
                    "last_seen": hist.last_seen.isoformat(timespec="seconds"),
                    "last_zone": hist.last_zone,
                    "entries": hist.entries,
                    "exits": hist.exits,
                    "frames_count": len(hist.frame_ids),
                    "provisional": True,
                }
            )
        return rows


def build_memory_from_rows(
    frames_with_detections: list[tuple[FrameInput, list[DetectionItem]]],
) -> MemoryTracker:
    """Recompute entity history deterministically in chronological order."""
    tracker = MemoryTracker()
    for frame, dets in sorted(frames_with_detections, key=lambda pair: (pair[0].timestamp, pair[0].frame_id)):
        tracker.assign_and_update(frame, dets)
    return tracker
