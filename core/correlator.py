"""Sliding-window MITRE ATT&CK correlation engine for TRACELINE."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Optional

from core.custody import append_audit_entry
from core.database import CaseDatabase, utc_now_iso
from core.models import Detection, UnifiedEvent
from core.normalizer import parse_utc_iso

DEFAULT_CORRELATION_RULES_PATH = (
    Path(__file__).resolve().parent.parent / "rules" / "correlation_rules.json"
)


@dataclass
class _CompiledStep:
    source_types: Optional[set[str]]
    actions: Optional[set[str]]
    actor_re: Optional[re.Pattern[str]]
    target_re: Optional[re.Pattern[str]]
    raw_re: Optional[re.Pattern[str]]
    capture_re: Optional[re.Pattern[str]]
    capture_field: str
    group_by_capture: Optional[str]
    match_captured: dict[str, str]
    same_actor: bool
    min_count: int

    @classmethod
    def from_dict(cls, spec: dict[str, Any]) -> _CompiledStep:
        return cls(
            source_types=set(spec["source_types"]) if spec.get("source_types") else None,
            actions=set(spec["actions"]) if spec.get("actions") else None,
            actor_re=re.compile(spec["actor_regex"]) if spec.get("actor_regex") else None,
            target_re=re.compile(spec["target_regex"]) if spec.get("target_regex") else None,
            raw_re=re.compile(spec["raw_regex"]) if spec.get("raw_regex") else None,
            capture_re=re.compile(spec["capture_regex"]) if spec.get("capture_regex") else None,
            capture_field=str(spec.get("capture_field", "target")),
            group_by_capture=spec.get("group_by_capture"),
            match_captured=dict(spec.get("match_captured", {})),
            same_actor=bool(spec.get("same_actor", False)),
            min_count=max(1, int(spec.get("min_count", 1))),
        )

    def match(self, event: UnifiedEvent) -> Optional[dict[str, str]]:
        if self.source_types and event.source_type not in self.source_types:
            return None
        if self.actions and event.action not in self.actions:
            return None
        if self.actor_re and not self.actor_re.search(event.actor):
            return None
        if self.target_re and not self.target_re.search(event.target):
            return None
        if self.raw_re and not self.raw_re.search(event.raw_json):
            return None

        captures: dict[str, str] = {}
        if self.capture_re:
            haystack = _get_event_field(event, self.capture_field)
            m = self.capture_re.search(haystack)
            if not m:
                return None
            captures.update(m.groupdict())
        return captures


def _get_event_field(event: UnifiedEvent, field_name: str) -> str:
    if field_name == "actor":
        return event.actor
    if field_name == "action":
        return event.action
    if field_name == "raw_json":
        return event.raw_json
    if field_name == "any":
        return f"{event.actor}\n{event.action}\n{event.target}\n{event.raw_json}"
    return event.target


def _format_description(template: str, captures: dict[str, str]) -> str:
    class _SafeDict(dict[str, str]):
        def __missing__(self, key: str) -> str:
            return f"{{{key}}}"

    return template.format_map(_SafeDict(captures))


class CorrelationEngine:
    """Evaluates ordered multi-step MITRE ATT&CK rules over timeline events."""

    def __init__(
        self, rules_path: str | Path = DEFAULT_CORRELATION_RULES_PATH
    ) -> None:
        self.rules_path = Path(rules_path)
        with open(self.rules_path, "rb") as fh:
            data = json.loads(fh.read().decode("utf-8"))
        self.rules: list[dict[str, Any]] = list(data.get("rules", []))

    def correlate_case(
        self,
        db: CaseDatabase,
        case_id: int,
        record_audit: bool = True,
    ) -> list[Detection]:
        """Run all correlation rules against case events, store detections, and log audit."""
        signal_events = db.get_events_for_correlation(case_id, include_noise=False)
        all_events: Optional[list[UnifiedEvent]] = None

        detections: list[Detection] = []
        for rule in self.rules:
            include_noise = bool(rule.get("include_noise", False))
            if include_noise:
                if all_events is None:
                    all_events = db.get_events_for_correlation(case_id, include_noise=True)
                events = all_events
            else:
                events = signal_events
            detections.extend(self.evaluate_rule(case_id, rule, events))

        stored = db.replace_detections(case_id, detections)

        if record_audit:
            rule_summary: dict[str, int] = defaultdict(int)
            for det in stored:
                rule_summary[det.rule_id] += 1
            append_audit_entry(
                db,
                case_id=case_id,
                action="CORRELATION_RUN",
                details={
                    "detection_count": len(stored),
                    "rules_triggered": dict(sorted(rule_summary.items())),
                },
            )
        return stored

    def evaluate_rule(
        self,
        case_id: int,
        rule: dict[str, Any],
        events: list[UnifiedEvent],
    ) -> list[Detection]:
        """Evaluate a single correlation rule across chronologically sorted events."""
        raw_steps = rule.get("steps", [])
        if not raw_steps or not events:
            return []

        steps = [_CompiledStep.from_dict(s) for s in raw_steps]
        window_seconds = int(rule.get("window_seconds", 600))
        window_delta = timedelta(seconds=window_seconds)

        # Pre-parse timestamps once in chronological order
        timestamps: dict[int, datetime] = {}
        for idx, ev in enumerate(events):
            ev_key = ev.id if ev.id is not None else idx
            timestamps[ev_key] = parse_utc_iso(ev.timestamp_utc)

        if len(steps) == 1:
            return self._evaluate_single_step(
                case_id, rule, steps[0], events, timestamps, window_delta
            )
        return self._evaluate_multi_step(
            case_id, rule, steps, events, timestamps, window_delta
        )

    def _evaluate_single_step(
        self,
        case_id: int,
        rule: dict[str, Any],
        step: _CompiledStep,
        events: list[UnifiedEvent],
        timestamps: dict[int, datetime],
        window_delta: timedelta,
    ) -> list[Detection]:
        matches: list[tuple[UnifiedEvent, datetime, dict[str, str]]] = []
        for idx, ev in enumerate(events):
            caps = step.match(ev)
            if caps is not None:
                ev_key = ev.id if ev.id is not None else idx
                matches.append((ev, timestamps[ev_key], caps))

        if not matches:
            return []

        detections: list[Detection] = []
        cluster: list[tuple[UnifiedEvent, datetime, dict[str, str]]] = [matches[0]]

        def _flush_cluster(
            items: list[tuple[UnifiedEvent, datetime, dict[str, str]]]
        ) -> None:
            if len(items) < step.min_count:
                return
            merged_caps: dict[str, str] = {}
            for _, _, c in items:
                merged_caps.update(c)
            detections.append(
                Detection(
                    case_id=case_id,
                    rule_id=str(rule["rule_id"]),
                    rule_name=str(rule["rule_name"]),
                    mitre_id=str(rule["mitre_id"]),
                    mitre_tactic=str(rule["mitre_tactic"]),
                    severity=str(rule["severity"]).upper(),
                    description=_format_description(
                        str(rule["description"]), merged_caps
                    ),
                    matched_event_ids=[
                        int(ev.id) for ev, _, _ in items if ev.id is not None
                    ],
                    window_start=items[0][0].timestamp_utc,
                    window_end=items[-1][0].timestamp_utc,
                    created_at=utc_now_iso(),
                )
            )

        for item in matches[1:]:
            if item[1] - cluster[0][1] <= window_delta:
                cluster.append(item)
            else:
                _flush_cluster(cluster)
                cluster = [item]
        _flush_cluster(cluster)
        return detections

    def _evaluate_multi_step(
        self,
        case_id: int,
        rule: dict[str, Any],
        steps: list[_CompiledStep],
        events: list[UnifiedEvent],
        timestamps: dict[int, datetime],
        window_delta: timedelta,
    ) -> list[Detection]:
        # Pre-compute matches for each step
        step_hits: list[list[tuple[int, UnifiedEvent, datetime, dict[str, str]]]] = [
            [] for _ in steps
        ]
        for pos, ev in enumerate(events):
            ev_key = ev.id if ev.id is not None else pos
            ts = timestamps[ev_key]
            for s_idx, step in enumerate(steps):
                caps = step.match(ev)
                if caps is not None:
                    step_hits[s_idx].append((pos, ev, ts, caps))

        if any(not hits for hits in step_hits):
            return []

        consumed_positions: set[int] = set()
        detections: list[Detection] = []
        last_step_idx = len(steps) - 1

        # Evaluate completion events in chronological order
        for final_pos, final_ev, final_ts, final_caps in step_hits[last_step_idx]:
            if final_pos in consumed_positions:
                continue

            window_floor = final_ts - window_delta
            chain = self._find_preceding_chain(
                steps=steps,
                step_hits=step_hits,
                step_idx=last_step_idx - 1,
                upper_pos=final_pos,
                upper_ts=final_ts,
                window_floor=window_floor,
                downstream_ev=final_ev,
                downstream_caps=final_caps,
                consumed_positions=consumed_positions,
            )
            if chain is None:
                continue

            all_matched = [*chain, (final_pos, final_ev, final_ts, final_caps)]
            all_matched.sort(key=lambda item: item[0])

            merged_caps: dict[str, str] = {}
            for _, _, _, c in all_matched:
                merged_caps.update(c)
            merged_caps.setdefault("actor", final_ev.actor)

            for pos_used, _, _, _ in all_matched:
                consumed_positions.add(pos_used)

            detections.append(
                Detection(
                    case_id=case_id,
                    rule_id=str(rule["rule_id"]),
                    rule_name=str(rule["rule_name"]),
                    mitre_id=str(rule["mitre_id"]),
                    mitre_tactic=str(rule["mitre_tactic"]),
                    severity=str(rule["severity"]).upper(),
                    description=_format_description(
                        str(rule["description"]), merged_caps
                    ),
                    matched_event_ids=[
                        int(ev.id) for _, ev, _, _ in all_matched if ev.id is not None
                    ],
                    window_start=all_matched[0][1].timestamp_utc,
                    window_end=all_matched[-1][1].timestamp_utc,
                    created_at=utc_now_iso(),
                )
            )

        return detections

    def _find_preceding_chain(
        self,
        steps: list[_CompiledStep],
        step_hits: list[list[tuple[int, UnifiedEvent, datetime, dict[str, str]]]],
        step_idx: int,
        upper_pos: int,
        upper_ts: datetime,
        window_floor: datetime,
        downstream_ev: UnifiedEvent,
        downstream_caps: dict[str, str],
        consumed_positions: set[int],
    ) -> Optional[list[tuple[int, UnifiedEvent, datetime, dict[str, str]]]]:
        step = steps[step_idx]
        next_step = steps[step_idx + 1]

        eligible: list[tuple[int, UnifiedEvent, datetime, dict[str, str]]] = []
        for pos, ev, ts, caps in step_hits[step_idx]:
            if pos >= upper_pos or pos in consumed_positions:
                continue
            if ts < window_floor or ts > upper_ts:
                continue
            if next_step.same_actor and ev.actor != downstream_ev.actor:
                continue
            if next_step.match_captured and not _satisfies_capture_match(
                caps, downstream_ev, next_step.match_captured
            ):
                continue
            eligible.append((pos, ev, ts, caps))

        if len(eligible) < step.min_count:
            return None

        # Group by capture key if required (e.g., per source IP for brute-force)
        if step.group_by_capture:
            groups: dict[str, list[tuple[int, UnifiedEvent, datetime, dict[str, str]]]] = (
                defaultdict(list)
            )
            for item in eligible:
                key = item[3].get(step.group_by_capture, "")
                if key:
                    groups[key].append(item)
            candidate_buckets = [
                bucket for bucket in groups.values() if len(bucket) >= step.min_count
            ]
        else:
            candidate_buckets = [eligible]

        for bucket in candidate_buckets:
            if step_idx == 0:
                return bucket
            # Recurse from earliest or latest candidate in bucket that bridges to step_idx - 1
            for anchor in reversed(bucket):
                sub_chain = self._find_preceding_chain(
                    steps=steps,
                    step_hits=step_hits,
                    step_idx=step_idx - 1,
                    upper_pos=anchor[0],
                    upper_ts=anchor[2],
                    window_floor=window_floor,
                    downstream_ev=anchor[1],
                    downstream_caps=anchor[3],
                    consumed_positions=consumed_positions,
                )
                if sub_chain is not None:
                    return [*sub_chain, *bucket]
        return None


def _satisfies_capture_match(
    upstream_caps: dict[str, str],
    downstream_ev: UnifiedEvent,
    match_spec: dict[str, str],
) -> bool:
    for cap_name, target_field in match_spec.items():
        captured_val = upstream_caps.get(cap_name)
        if not captured_val:
            return False
        haystack = _get_event_field(downstream_ev, target_field)
        if captured_val.lower() not in haystack.lower():
            return False
    return True
