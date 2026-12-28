"""
Mechanical cross-language parity deviation classifier for `xflock` conformance runs.

Modeled on `fdu`'s deviation-class discipline:
- Every difference between two language surfaces' normalized conformance streams must match
  an explicit, narrowly scoped `DeviationClass`.
- Any unclassified diff hunk is a hard failure.
- Every active `DeviationClass` must match at least one hunk (`count > 0`, zero-orphan rule)
  so unused classes cannot silently linger and absorb future regressions.
- Surface provenance sentinels (`meta.surface` distinct across compared legs, and
  `len(executed_scenarios) > 0`) are enforced unconditionally before diff classification.
"""

from __future__ import annotations

import copy
import sys
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, cast

__all__ = (
    "DECLINED_SCENARIOS",
    "DEVIATION_CLASSES",
    "DeviationClass",
    "ParityError",
    "ParityHunk",
    "ParityReport",
    "ParitySentinelError",
    "assert_parity",
    "classify_parity_diff",
    "declined_scenarios_of",
    "json_equal_strict",
    "reads_process_times",
    "validate_declined_scenarios",
)


class ParitySentinelError(ValueError):
    """Raised when provenance sentinels or non-empty execution invariants are violated."""


class ParityError(AssertionError):
    """Raised when cross-language parity fails due to unclassified diffs or orphan classes."""


@dataclass(frozen=True)
class ParityHunk:
    """Single normalized record difference between two conformance legs."""

    record_id: str
    kind: str
    scenario_id: str | None
    step_op: str | None
    left_surface: str
    right_surface: str
    left_payload: dict[str, Any]
    right_payload: dict[str, Any]
    changed_fields: frozenset[str]


@dataclass(frozen=True)
class DeviationClass:
    """Named mechanical matcher for an explicitly permitted cross-language difference."""

    name: str
    description: str
    matcher: Callable[[ParityHunk], bool]


@dataclass(frozen=True)
class ParityReport:
    """Complete mechanical classification of all hunks between two conformance legs."""

    left_surface: str
    right_surface: str
    executed_scenarios: tuple[str, ...]
    total_hunks: int
    classified_hunks: tuple[tuple[str, ParityHunk], ...]
    unclassified_hunks: tuple[ParityHunk, ...]
    class_counts: dict[str, int]
    orphan_classes: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.unclassified_hunks and not self.orphan_classes


_META_ALLOWED_KEYS: frozenset[str] = frozenset(
    {"surface", "version", "artifact", "pid", "capabilities"}
)


def _is_nonempty_str(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _match_meta_provenance_header(hunk: ParityHunk) -> bool:
    """
    Match ONLY the `meta` provenance record's `surface`/`version`/`artifact`/`pid`/`capabilities`
    differences between two distinct surfaces.
    """
    if hunk.kind != "meta" or hunk.record_id != "meta":
        return False
    left = hunk.left_payload
    right = hunk.right_payload
    if not (set(left.keys()) <= _META_ALLOWED_KEYS and set(right.keys()) <= _META_ALLOWED_KEYS):
        return False
    if not (_is_nonempty_str(left.get("surface")) and _is_nonempty_str(right.get("surface"))):
        return False
    if left["surface"] == right["surface"]:
        return False
    if not (_is_nonempty_str(left.get("artifact")) and _is_nonempty_str(right.get("artifact"))):
        return False
    return bool(hunk.changed_fields) and hunk.changed_fields <= _META_ALLOWED_KEYS


def json_equal_strict(left: Any, right: Any) -> bool:
    """
    Compare two JSON values strictly by runtime type and exact key presence.

    Unlike Python's `==`, `True != 1`, `False != 0`, and a missing mapping key never
    equals an explicit `None` value.
    """
    if type(left) is not type(right):
        return False
    if isinstance(left, Mapping):
        left_map = cast("Mapping[Any, Any]", left)
        right_map = cast("Mapping[Any, Any]", right)
        if len(left_map) != len(right_map):
            return False
        for key, left_val in left_map.items():
            if key not in right_map or not json_equal_strict(left_val, right_map[key]):
                return False
        return True
    if isinstance(left, list):
        left_seq = cast("list[Any]", left)
        right_seq = cast("list[Any]", right)
        if len(left_seq) != len(right_seq):
            return False
        return all(json_equal_strict(a, b) for a, b in zip(left_seq, right_seq, strict=True))
    if isinstance(left, tuple):
        left_tup = cast("tuple[Any, ...]", left)
        right_tup = cast("tuple[Any, ...]", right)
        if len(left_tup) != len(right_tup):
            return False
        return all(json_equal_strict(a, b) for a, b in zip(left_tup, right_tup, strict=True))
    return bool(left == right)


def _match_diagnostic_message_text(hunk: ParityHunk) -> bool:
    """
    Match ONLY free-text `message`/`detail` differences on a step record when every semantic
    field (`ok`, `error_kind`, `status`, `holder_state`, `holder_token`, `invalid_reason`,
    `released`, `exit_code`, `tree`, ...) is byte-for-byte identical and every changed text
    field is a non-empty string on both sides.
    """
    if hunk.kind != "step":
        return False
    if not hunk.changed_fields or not hunk.changed_fields <= {"message", "detail"}:
        return False
    return all(
        _is_nonempty_str(hunk.left_payload.get(field))
        and _is_nonempty_str(hunk.right_payload.get(field))
        for field in hunk.changed_fields
    )


# Surfaces that cannot read when a process started: they record no `start`, and the state
# of every holder is `unknown` to them. Pure Node has no process times on Windows.
_WITHOUT_PROCESS_TIMES: frozenset[str] = frozenset({"typescript@win32"})


def reads_process_times(surface: str) -> bool:
    """Whether `surface` can judge, on this platform, that a holder is running or dead."""
    return f"{surface}@{sys.platform}" not in _WITHOUT_PROCESS_TIMES


def _match_no_process_times(hunk: ParityHunk) -> bool:
    """
    Match ONLY what follows if one surface cannot read when a process started: its records have
    a null `start`, in otherwise identical trees and `inspect` owner snapshots, and it reports
    `unknown` for a holder that the other surface calls `running` or `dead`. Free-text
    `message`/`detail` wording may differ too.
    """
    fields = hunk.changed_fields - {"message", "detail"}
    if hunk.kind != "step" or not fields or not fields <= {"tree", "holder_state", "owner"}:
        return False
    for text_field in hunk.changed_fields & {"message", "detail"}:
        if not (
            _is_nonempty_str(hunk.left_payload.get(text_field))
            and _is_nonempty_str(hunk.right_payload.get(text_field))
        ):
            return False
    without, other = hunk.left_payload, hunk.right_payload
    if reads_process_times(hunk.left_surface):
        without, other = other, without
        if reads_process_times(hunk.right_surface):
            return False
    if "holder_state" in hunk.changed_fields and not (
        without.get("holder_state") == "unknown"
        and other.get("holder_state") in {"running", "dead"}
    ):
        return False
    if "owner" in hunk.changed_fields:
        without_owner = without.get("owner")
        other_owner = other.get("owner")
        if not (isinstance(without_owner, dict) and isinstance(other_owner, dict)):
            return False
        without_owner_map = cast("dict[str, Any]", without_owner)
        other_owner_map = cast("dict[str, Any]", other_owner)
        filled_owner: dict[str, Any] = copy.deepcopy(without_owner_map)
        if filled_owner.get("start", "") is None and other_owner_map.get("start") == "<START>":
            filled_owner["start"] = "<START>"
        if not json_equal_strict(filled_owner, other_owner_map):
            return False
    other_tree = other["tree"]
    filled: dict[str, dict[str, Any]] = copy.deepcopy(without["tree"])
    for path, entry in filled.items():
        other_entry = other_tree.get(path, {})
        if entry["type"] == other_entry.get("type") == "owner_file":
            content = entry["content"]
            if (
                content.get("start", "") is None
                and other_entry["content"].get("start") == "<START>"
            ):
                content["start"] = "<START>"
    return json_equal_strict(filled, other_tree)


DEVIATION_CLASSES: dict[str, DeviationClass] = {
    "meta-provenance-header": DeviationClass(
        name="meta-provenance-header",
        description="Expected provenance differences in the `meta` record between distinct surfaces.",
        matcher=_match_meta_provenance_header,
    ),
    "diagnostic-message-text": DeviationClass(
        name="diagnostic-message-text",
        description="Host-language wording differences in non-empty `message` with identical semantics and tree.",
        matcher=_match_diagnostic_message_text,
    ),
    "no-process-times": DeviationClass(
        name="no-process-times",
        description="Null `start` and holder state `unknown` of a surface that cannot read process times.",
        matcher=_match_no_process_times,
    ),
}

# Scenarios (exact IDs) that a surface cannot finish: everywhere, under `<surface>`, or on one
# platform only, under `<surface>@<sys.platform>`. The number is the index of the step that it
# cannot pass, an acquire that has to reclaim the lock of a dead holder. `run_conformance.py` runs
# the scenario up to there, and in that step the acquire has to leave the lock alone instead. A
# scenario without a number is not run.
DECLINED_SCENARIOS: dict[str, dict[str, int | None]] = {
    "python": {},
    "rust": {},
    "typescript": {},
    # Pure Node cannot judge a holder on Windows, so it never reclaims a lock there.
    "typescript@win32": {
        "live-process-reclaim-zombie-recycled-scope": 8,
        "mixed-case-volume-alias-interop": 5,
        "other-record-versions-fail-closed": 4,
        "renamed-lock-stays-valid": 7,
        "start-time-malformed-future-and-recycled": 9,
        # Expects a single winner of two concurrent releases. NTFS can let both renames succeed,
        # but need not, so neither result would say anything about the port.
        "two-operators-racing-release-at-most-one-wins": None,
    },
}


def declined_scenarios_of(
    surface: str, declined: Mapping[str, Mapping[str, int | None]] | None = None
) -> dict[str, int | None]:
    """Return the scenarios that `surface` declines on this platform, with the step of each."""
    declined_map = DECLINED_SCENARIOS if declined is None else declined
    return {**declined_map.get(surface, {}), **declined_map.get(f"{surface}@{sys.platform}", {})}


def validate_declined_scenarios(scenarios: Iterable[Mapping[str, Any]]) -> None:
    """
    Verify that every declined scenario exists, and that the step it names has to reclaim a lock.

    An edit of a scenario can move its steps, which only a run on that platform would notice.
    """
    steps_of: dict[str, list[dict[str, Any]]] = {str(s["id"]): s["steps"] for s in scenarios}
    for surface, declined in DECLINED_SCENARIOS.items():
        if unknown := sorted(declined.keys() - steps_of.keys()):
            raise ValueError(
                f"DECLINED_SCENARIOS[{surface!r}] references unknown scenario ID(s): {unknown}"
            )
        for sid, index in declined.items():
            if index is None:
                continue
            steps = steps_of[sid][index : index + 1]
            if not any(
                step["op"] == "acquire" and step.get("reclaim_dead") and step["expect"].get("ok")
                for step in steps
            ):
                raise ValueError(
                    f"DECLINED_SCENARIOS[{surface!r}]: step {index} of {sid} does not reclaim a lock"
                )


def _extract_meta(leg: Mapping[str, Any], label: str) -> dict[str, Any]:
    raw_meta = leg.get("meta")
    if not isinstance(raw_meta, Mapping):
        raise ParitySentinelError(f"{label} leg is missing required `meta` provenance mapping")
    meta = cast("Mapping[str, Any]", raw_meta)
    surface = meta.get("surface")
    artifact = meta.get("artifact")
    if not _is_nonempty_str(surface):
        raise ParitySentinelError(f"{label} leg has missing or empty `meta.surface`")
    if not _is_nonempty_str(artifact):
        raise ParitySentinelError(f"{label} leg has missing or empty `meta.artifact`")
    return dict(meta)


def _index_records(leg: Mapping[str, Any], label: str) -> dict[str, dict[str, Any]]:
    raw_records = leg.get("records")
    if not isinstance(raw_records, Sequence) or isinstance(raw_records, (str, bytes)):
        raise ParitySentinelError(f"{label} leg is missing `records` sequence")
    indexed: dict[str, dict[str, Any]] = {}
    for raw_entry in raw_records:
        if not isinstance(raw_entry, Mapping):
            raise ParitySentinelError(f"{label} leg contains non-mapping record: {raw_entry!r}")
        entry = cast("Mapping[str, Any]", raw_entry)
        rec_id = entry.get("id")
        if not _is_nonempty_str(rec_id):
            raise ParitySentinelError(f"{label} leg record missing `id`: {entry!r}")
        assert isinstance(rec_id, str)
        if rec_id in indexed:
            raise ParitySentinelError(f"{label} leg contains duplicate record id: {rec_id!r}")
        indexed[rec_id] = dict(entry)
    if "meta" not in indexed:
        raise ParitySentinelError(
            f"{label} leg `records` must include the embedded `meta` provenance sentinel record"
        )
    return indexed


def _changed_keys(left: Mapping[str, Any], right: Mapping[str, Any]) -> frozenset[str]:
    return frozenset(
        k
        for k in (set(left.keys()) | set(right.keys()))
        if k not in left or k not in right or not json_equal_strict(left[k], right[k])
    )


def classify_parity_diff(
    leg_a: Mapping[str, Any],
    leg_b: Mapping[str, Any],
    *,
    active_classes: Sequence[str] = ("meta-provenance-header", "diagnostic-message-text"),
    declined_scenarios: Mapping[str, Mapping[str, int | None]] | None = None,
) -> ParityReport:
    """
    Compare two normalized conformance legs and mechanically classify every diff hunk.

    Enforces:
    1. Distinct non-empty `meta.surface` provenance sentinels and non-empty execution.
    2. Scenario-set alignment (every scenario missing from one leg must be explicitly listed
       in `DECLINED_SCENARIOS` for that surface or capability-skipped by both).
    3. Exact deviation-class matching with zero unclassified hunks and zero orphan classes.
    """
    meta_a = _extract_meta(leg_a, "left")
    meta_b = _extract_meta(leg_b, "right")
    surface_a = str(meta_a["surface"])
    surface_b = str(meta_b["surface"])
    if surface_a == surface_b:
        raise ParitySentinelError(
            f"parity comparison requires distinct surfaces, but both legs report "
            f"meta.surface={surface_a!r}"
        )

    exec_a = tuple(str(s) for s in leg_a.get("executed_scenarios", ()))
    exec_b = tuple(str(s) for s in leg_b.get("executed_scenarios", ()))
    if not exec_a or not exec_b:
        raise ParitySentinelError(
            f"parity comparison requires executed_scenarios > 0 on both legs "
            f"({surface_a}={len(exec_a)}, {surface_b}={len(exec_b)})"
        )

    resolved_active = tuple(active_classes)
    for class_name in resolved_active:
        if class_name not in DEVIATION_CLASSES:
            raise KeyError(f"unknown deviation class: {class_name!r}")

    declined_a = declined_scenarios_of(surface_a, declined_scenarios)
    declined_b = declined_scenarios_of(surface_b, declined_scenarios)

    rec_a = _index_records(leg_a, f"left({surface_a})")
    rec_b = _index_records(leg_b, f"right({surface_b})")

    all_ids: list[str] = list(rec_a.keys())
    for rid in rec_b:
        if rid not in rec_a:
            all_ids.append(rid)

    hunks: list[ParityHunk] = []
    for rid in all_ids:
        in_a = rid in rec_a
        in_b = rid in rec_b
        if in_a and not in_b:
            scen = rec_a[rid].get("scenario_id")
            if isinstance(scen, str) and scen in declined_b:
                continue
            left_payload = dict(rec_a[rid].get("payload", {}))
            hunks.append(
                ParityHunk(
                    record_id=rid,
                    kind=str(rec_a[rid].get("kind", "missing_on_right")),
                    scenario_id=scen if isinstance(scen, str) else None,
                    step_op=str(rec_a[rid].get("step_op"))
                    if rec_a[rid].get("step_op") is not None
                    else None,
                    left_surface=surface_a,
                    right_surface=surface_b,
                    left_payload=left_payload,
                    right_payload={"__missing__": True},
                    changed_fields=_changed_keys(left_payload, {"__missing__": True}),
                )
            )
            continue
        if in_b and not in_a:
            scen = rec_b[rid].get("scenario_id")
            if isinstance(scen, str) and scen in declined_a:
                continue
            right_payload = dict(rec_b[rid].get("payload", {}))
            hunks.append(
                ParityHunk(
                    record_id=rid,
                    kind=str(rec_b[rid].get("kind", "missing_on_left")),
                    scenario_id=scen if isinstance(scen, str) else None,
                    step_op=str(rec_b[rid].get("step_op"))
                    if rec_b[rid].get("step_op") is not None
                    else None,
                    left_surface=surface_a,
                    right_surface=surface_b,
                    left_payload={"__missing__": True},
                    right_payload=right_payload,
                    changed_fields=_changed_keys({"__missing__": True}, right_payload),
                )
            )
            continue

        entry_a = rec_a[rid]
        entry_b = rec_b[rid]
        left_payload = dict(entry_a.get("payload", {}))
        right_payload = dict(entry_b.get("payload", {}))
        if json_equal_strict(left_payload, right_payload) and entry_a.get("kind") == entry_b.get(
            "kind"
        ):
            continue
        scen = entry_a.get("scenario_id") or entry_b.get("scenario_id")
        op = entry_a.get("step_op") or entry_b.get("step_op")
        hunks.append(
            ParityHunk(
                record_id=rid,
                kind=str(entry_a.get("kind", "")),
                scenario_id=scen if isinstance(scen, str) else None,
                step_op=str(op) if op is not None else None,
                left_surface=surface_a,
                right_surface=surface_b,
                left_payload=left_payload,
                right_payload=right_payload,
                changed_fields=_changed_keys(left_payload, right_payload),
            )
        )

    class_counts: dict[str, int] = {name: 0 for name in resolved_active}
    classified: list[tuple[str, ParityHunk]] = []
    unclassified: list[ParityHunk] = []

    for hunk in hunks:
        matches = [name for name in resolved_active if DEVIATION_CLASSES[name].matcher(hunk)]
        if len(matches) == 1:
            matched_name = matches[0]
            class_counts[matched_name] += 1
            classified.append((matched_name, hunk))
        else:
            # Zero matches or ambiguous overlap (>1 match) both fail closed as unclassified.
            unclassified.append(hunk)

    orphans = tuple(name for name in resolved_active if class_counts[name] == 0)
    shared_executed = tuple(s for s in exec_a if s in set(exec_b))
    return ParityReport(
        left_surface=surface_a,
        right_surface=surface_b,
        executed_scenarios=shared_executed,
        total_hunks=len(hunks),
        classified_hunks=tuple(classified),
        unclassified_hunks=tuple(unclassified),
        class_counts=class_counts,
        orphan_classes=orphans,
    )


def assert_parity(report: ParityReport) -> None:
    """Raise `ParityError` with a detailed summary if `report.ok` is `False`."""
    if report.ok:
        return
    parts: list[str] = [
        f"parity failure between {report.left_surface!r} and {report.right_surface!r} "
        f"(executed={len(report.executed_scenarios)}, total_hunks={report.total_hunks}):"
    ]
    if report.orphan_classes:
        parts.append(
            f"  orphan active deviation classes (count == 0): {list(report.orphan_classes)}"
        )
    for hunk in report.unclassified_hunks[:10]:
        parts.append(
            f"  unclassified hunk {hunk.record_id!r} (kind={hunk.kind!r}, "
            f"changed_fields={sorted(hunk.changed_fields)}): "
            f"{hunk.left_surface}={hunk.left_payload!r} vs "
            f"{hunk.right_surface}={hunk.right_payload!r}"
        )
    if len(report.unclassified_hunks) > 10:
        parts.append(f"  ... (+{len(report.unclassified_hunks) - 10} more unclassified hunks)")
    raise ParityError("\n".join(parts))
