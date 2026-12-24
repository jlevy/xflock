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
    "default_active_classes",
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


def _match_diagnostic_message_text(hunk: ParityHunk) -> bool:
    """
    Match ONLY free-text `message` differences on a step record when every semantic field
    (`ok`, `error_kind`, `holder_state`, `holder_token`, `released`, `exit_code`, `tree`, ...)
    is byte-for-byte identical and both messages are non-empty strings.
    """
    if hunk.kind != "step":
        return False
    if hunk.changed_fields != frozenset({"message"}):
        return False
    return _is_nonempty_str(hunk.left_payload.get("message")) and _is_nonempty_str(
        hunk.right_payload.get("message")
    )


_RUST_DROP_ALLOWED_DIFF_KEYS: frozenset[str] = frozenset(
    {"ok", "error_kind", "lock_lost", "exit_code", "message"}
)


def _match_rust_drop_nonthrowing_release(hunk: ParityHunk) -> bool:
    """
    Match Rust's panic-safe `Drop::drop` non-throwing release behavior on explicit RAII
    `with_lock_drop` unwind steps when the non-Rust surface raises `LockLostError`,
    provided `tree`, `holder_state`, `holder_token`, and `released` are identical.
    """
    if hunk.kind != "step" or hunk.step_op != "with_lock_drop":
        return False
    surfaces = {hunk.left_surface, hunk.right_surface}
    if "rust" not in surfaces or len(surfaces) != 2:
        return False
    if not hunk.changed_fields or not (hunk.changed_fields <= _RUST_DROP_ALLOWED_DIFF_KEYS):
        return False
    if hunk.left_payload.get("tree") != hunk.right_payload.get("tree"):
        return False
    if hunk.left_payload.get("holder_state") != hunk.right_payload.get("holder_state"):
        return False
    if hunk.left_payload.get("released") != hunk.right_payload.get("released"):
        return False

    rust_side = hunk.left_payload if hunk.left_surface == "rust" else hunk.right_payload
    other_side = hunk.right_payload if hunk.left_surface == "rust" else hunk.left_payload

    rust_clean = (
        rust_side.get("ok") is True
        and rust_side.get("error_kind") is None
        and rust_side.get("lock_lost") is False
        and rust_side.get("exit_code") == 0
    )
    other_lost = (
        other_side.get("ok") is False
        and other_side.get("error_kind") == "lost"
        and other_side.get("lock_lost") is True
        and isinstance(other_side.get("exit_code"), int)
        and other_side.get("exit_code") != 0
    )
    return rust_clean and other_lost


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
    "rust-drop-nonthrowing-release": DeviationClass(
        name="rust-drop-nonthrowing-release",
        description="Rust RAII `Drop::drop` non-throwing unwind cleanup versus throwing `LockLostError`.",
        matcher=_match_rust_drop_nonthrowing_release,
    ),
}

# Explicit per-surface declined scenario registry (exact scenario IDs only).
DECLINED_SCENARIOS: dict[str, set[str]] = {
    "python": set(),
    "rust": set(),
    "typescript": set(),
}


def validate_declined_scenarios(known_scenario_ids: Iterable[str]) -> None:
    """Verify every declined scenario ID is a real scenario ID in `core_scenarios.json`."""
    known = set(known_scenario_ids)
    for surface, declined in DECLINED_SCENARIOS.items():
        unknown = sorted(declined - known)
        if unknown:
            raise ValueError(
                f"DECLINED_SCENARIOS[{surface!r}] references unknown scenario ID(s): {unknown}"
            )


def default_active_classes(
    left_surface: str,
    right_surface: str,
    *,
    include_diagnostic_text: bool = True,
    include_rust_drop: bool = False,
) -> tuple[str, ...]:
    """Return the active deviation classes expected for comparing two surfaces."""
    classes = ["meta-provenance-header"]
    if include_diagnostic_text:
        classes.append("diagnostic-message-text")
    if include_rust_drop and "rust" in {left_surface, right_surface}:
        classes.append("rust-drop-nonthrowing-release")
    return tuple(classes)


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
        k for k in (set(left.keys()) | set(right.keys())) if left.get(k) != right.get(k)
    )


def classify_parity_diff(
    leg_a: Mapping[str, Any],
    leg_b: Mapping[str, Any],
    *,
    active_classes: Sequence[str] | None = None,
    declined_scenarios: Mapping[str, set[str]] | None = None,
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

    resolved_active = (
        tuple(active_classes)
        if active_classes is not None
        else default_active_classes(surface_a, surface_b)
    )
    for class_name in resolved_active:
        if class_name not in DEVIATION_CLASSES:
            raise KeyError(f"unknown deviation class: {class_name!r}")

    declined_map = DECLINED_SCENARIOS if declined_scenarios is None else declined_scenarios
    declined_a = set(declined_map.get(surface_a, set()))
    declined_b = set(declined_map.get(surface_b, set()))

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
        if left_payload == right_payload and entry_a.get("kind") == entry_b.get("kind"):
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
