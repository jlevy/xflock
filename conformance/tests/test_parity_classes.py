"""
Meta-tests for `conformance/parity_classes.py` and `conformance/scenarios/core_scenarios.json`.

Proves:
1. Zero-orphan enforcement: any active deviation class with `count == 0` fails hard.
2. Polluted-fixture negative probe for EVERY registered `DeviationClass`: adding a single
   genuinely altered semantic field (`error_kind`, `holder_state`, `ok`, `released`,
   `exit_code`, `tree`, unexpected key, or empty message) causes the matcher to return
   `False` and `classify_parity_diff` to reject the hunk as unclassified.
3. Provenance sentinel enforcement: identical `meta.surface`, missing `meta`, or empty
   `executed_scenarios` raises `ParitySentinelError`.
4. Registry and scenario corpus integrity: all 36 required Tier 2 scenario IDs exist with
   valid `XF-*` spec IDs and `DECLINED_SCENARIOS` contains zero stale entries.
"""

from __future__ import annotations

import copy
import re
import sys
from pathlib import Path
from typing import Any, cast

import pytest

CONFORMANCE_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = CONFORMANCE_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from conformance import parity_classes, run_conformance  # noqa: E402
from conformance.parity_classes import (  # noqa: E402
    DECLINED_SCENARIOS,
    DEVIATION_CLASSES,
    ParityError,
    ParityHunk,
    ParitySentinelError,
    assert_parity,
    classify_parity_diff,
    json_equal_strict,
    validate_declined_scenarios,
)

EXPECTED_SCENARIO_IDS = {
    "basic-lifecycle-and-make-parents",
    "split-acquire-release-idempotent",
    "timeout-holder-diagnostics-matrix",
    "timeout-running-requires-verified-start",
    "aba-evicted-holder-late-release",
    "refuse-symlink-file-and-foreign-dir",
    "live-process-reclaim-zombie-recycled-scope",
    "lock-dir-retention-and-pruning",
    "timed-out-acquire-prunes-nothing",
    "pruner-preserves-foreign-and-live-locks",
    "fifo-owner-and-retire-nonblocking",
    "mixed-case-volume-alias-interop",
    "lock-name-rule",
    "pruner-preserves-foreign-json",
    "foreign-entries-in-lock-dir-never-block",
    "other-record-versions-fail-closed",
    "lock-of-xflock-0.2-fails-at-once",
    "marker-of-linux-smb-is-not-used-elsewhere",
    "lock-dir-stays-and-symlink-refusal",
    "release-through-linked-lock-dir-changes-nothing",
    "operator-release-token-validation",
    "lost-lock-normal-exit-vs-body-exception",
    "unreadable-record-counts-as-held",
    "start-time-malformed-future-and-recycled",
    "hostile-owner-host-rejected-or-neutralized",
    "prune-zero-length-crash-leftovers",
    "writer-output-validates-against-reader",
    "earlier-boot-reclaim-verified-local-fs",
    "same-hostname-different-machine-id-waits",
    "early-release-inside-scoped-block",
    "two-operators-racing-release-at-most-one-wins",
    "release-empty-vs-unreadable-record",
    "early-release-after-external-loss-reports-lost",
    "dirs-mode-0775-never-world-writable",
    "release-retires-owner-with-foreign-siblings",
    "release-handles-appledouble-sibling",
    "renamed-lock-stays-valid",
    "release-retryable-after-parent-restored",
    "invalid-lock-message-never-advises-removal",
    "parent-directory-name-with-backslash",
    "hidden-procfs-live-foreign-uid-never-dead",
    "sticky-parent-refuses-lock-dir-of-another-user",
    "inspect-readonly-all-states",
    "validate-lock-name-public-api",
}


def _make_leg(
    surface: str,
    *,
    artifact: str | None = None,
    pid: int = 1001,
    executed: list[str] | None = None,
    extra_records: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    meta = {
        "surface": surface,
        "version": "0.1.0",
        "artifact": artifact or f"/opt/{surface}/xflock",
        "pid": pid,
        "capabilities": {"fork": True, "fifo": True, "posix_mode": True},
    }
    records: list[dict[str, Any]] = [
        {"id": "meta", "kind": "meta", "payload": meta},
        *(extra_records or []),
    ]
    return {
        "meta": meta,
        "executed_scenarios": (
            executed if executed is not None else ["basic-lifecycle-and-make-parents"]
        ),
        "records": records,
    }


def _step_record(
    rec_id: str,
    *,
    scenario_id: str = "basic-lifecycle-and-make-parents",
    step_op: str = "acquire",
    ok: bool = False,
    error_kind: str | None = "timeout",
    holder_state: str | None = "running",
    holder_token: str | None = "<TOKEN_1>",
    released: bool | None = None,
    lock_lost: bool | None = None,
    exit_code: int = 1,
    message: str = "could not acquire lock",
    tree: dict[str, Any] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "ok": ok,
        "error_kind": error_kind,
        "holder_state": holder_state,
        "holder_token": holder_token,
        "released": released,
        "exit_code": exit_code,
        "message": message,
        "tree": tree if tree is not None else {"a.lock": {"type": "dir"}},
    }
    if lock_lost is not None:
        payload["lock_lost"] = lock_lost
    return {
        "id": rec_id,
        "kind": "step",
        "scenario_id": scenario_id,
        "step_index": 0,
        "step_op": step_op,
        "payload": payload,
    }


# ---- 1. Zero-orphan enforcement ----


def test_zero_orphan_enforcement_fails_hard_on_unused_active_class() -> None:
    leg_py = _make_leg("python", pid=100)
    leg_rs = _make_leg("rust", pid=200)

    # Only `meta` differs; activating `diagnostic-message-text` leaves it orphaned (count == 0).
    report = classify_parity_diff(
        leg_py,
        leg_rs,
        active_classes=("meta-provenance-header", "diagnostic-message-text"),
    )
    assert report.ok is False
    assert report.unclassified_hunks == ()
    assert report.orphan_classes == ("diagnostic-message-text",)
    assert report.class_counts == {
        "meta-provenance-header": 1,
        "diagnostic-message-text": 0,
    }
    with pytest.raises(ParityError, match="orphan active deviation classes"):
        assert_parity(report)

    # Activating only `meta-provenance-header` succeeds with zero orphans.
    clean = classify_parity_diff(leg_py, leg_rs, active_classes=("meta-provenance-header",))
    assert clean.ok is True
    assert clean.orphan_classes == ()
    assert clean.class_counts == {"meta-provenance-header": 1}
    assert_parity(clean)


# ---- 2. Polluted-fixture negative probes for EVERY DeviationClass ----


def _owner_tree(start: object, **members: object) -> dict[str, Any]:
    content = {"token": "<TOKEN_1>", "pid": "<PID_1>", "start": start, **members}
    return {
        "a.lock": {"type": "dir"},
        "a.lock/owner-<TOKEN_1>.json": {"type": "owner_file", "content": content},
    }


def _clean_fixture_for_class(class_name: str) -> tuple[ParityHunk, dict[str, Any], dict[str, Any]]:
    if class_name == "meta-provenance-header":
        leg_a = _make_leg("python", pid=101)
        leg_b = _make_leg("rust", pid=202)
        hunk = ParityHunk(
            record_id="meta",
            kind="meta",
            scenario_id=None,
            step_op=None,
            left_surface="python",
            right_surface="rust",
            left_payload=dict(leg_a["meta"]),
            right_payload=dict(leg_b["meta"]),
            changed_fields=frozenset({"surface", "artifact", "pid"}),
        )
        return hunk, leg_a, leg_b

    if class_name == "diagnostic-message-text":
        rec_a = _step_record("s1#0", message="Python timeout message")
        rec_b = _step_record("s1#0", message="Rust timeout message")
        leg_a = _make_leg("python", pid=101, extra_records=[rec_a])
        leg_b = _make_leg("rust", pid=202, extra_records=[rec_b])
        hunk = ParityHunk(
            record_id="s1#0",
            kind="step",
            scenario_id="s1",
            step_op="acquire",
            left_surface="python",
            right_surface="rust",
            left_payload=dict(rec_a["payload"]),
            right_payload=dict(rec_b["payload"]),
            changed_fields=frozenset({"message"}),
        )
        return hunk, leg_a, leg_b

    if class_name == "no-process-times":
        rec_a = _step_record("s1#0", message="Python message", tree=_owner_tree("<START>"))
        rec_b = _step_record(
            "s1#0",
            message="TypeScript message",
            holder_state="unknown",
            tree=_owner_tree(None),
        )
        leg_a = _make_leg("python", pid=101, extra_records=[rec_a])
        leg_b = _make_leg("typescript", pid=202, extra_records=[rec_b])
        hunk = ParityHunk(
            record_id="s1#0",
            kind="step",
            scenario_id="s1",
            step_op="acquire",
            left_surface="python",
            right_surface="typescript",
            left_payload=dict(rec_a["payload"]),
            right_payload=dict(rec_b["payload"]),
            changed_fields=frozenset({"message", "holder_state", "tree"}),
        )
        return hunk, leg_a, leg_b

    raise AssertionError(f"no test fixture registered for deviation class {class_name!r}")


def _pollutions_for_class(class_name: str, clean_hunk: ParityHunk) -> list[tuple[str, ParityHunk]]:
    polluted: list[tuple[str, ParityHunk]] = []

    def mutate(
        label: str,
        *,
        right_updates: dict[str, Any] | None = None,
        left_updates: dict[str, Any] | None = None,
        kind: str | None = None,
        step_op: str | None = None,
        right_surface: str | None = None,
    ) -> None:
        left = copy.deepcopy(clean_hunk.left_payload)
        right = copy.deepcopy(clean_hunk.right_payload)
        if left_updates:
            left.update(left_updates)
        if right_updates:
            right.update(right_updates)
        changed = frozenset(
            k
            for k in (set(left) | set(right))
            if k not in left or k not in right or not json_equal_strict(left[k], right[k])
        )
        polluted.append(
            (
                label,
                ParityHunk(
                    record_id=clean_hunk.record_id,
                    kind=clean_hunk.kind if kind is None else kind,
                    scenario_id=clean_hunk.scenario_id,
                    step_op=clean_hunk.step_op if step_op is None else step_op,
                    left_surface=clean_hunk.left_surface,
                    right_surface=(
                        clean_hunk.right_surface if right_surface is None else right_surface
                    ),
                    left_payload=left,
                    right_payload=right,
                    changed_fields=changed,
                ),
            )
        )

    if class_name == "meta-provenance-header":
        mutate("added_error_kind", right_updates={"error_kind": "timeout"})
        mutate("added_tree", right_updates={"tree": {"leaked.lock": {"type": "dir"}}})
        mutate("added_ok", right_updates={"ok": False})
        mutate("same_surface", right_updates={"surface": clean_hunk.left_payload["surface"]})
        mutate("wrong_kind", kind="step")
        return polluted

    if class_name == "diagnostic-message-text":
        mutate("altered_error_kind", right_updates={"error_kind": "io_error"})
        mutate("altered_holder_state", right_updates={"holder_state": "unknown"})
        mutate("altered_ok", right_updates={"ok": True})
        mutate("altered_released", right_updates={"released": True})
        mutate("altered_tree", right_updates={"tree": {"extra.lock": {"type": "dir"}}})
        mutate("empty_message", right_updates={"message": ""})
        mutate(
            "null_vs_nonempty_detail", left_updates={"detail": None}, right_updates={"detail": "x"}
        )
        return polluted

    if class_name == "no-process-times":
        mutate("judging_the_holder", right_updates={"holder_state": "dead"})
        mutate("unknown_for_an_invalid_record", left_updates={"holder_state": "invalid"})
        mutate("altered_ok", right_updates={"ok": True})
        mutate("altered_holder_token", right_updates={"holder_token": "<TOKEN_2>"})
        mutate("empty_message", right_updates={"message": ""})
        mutate("other_member", right_updates={"tree": _owner_tree(None, pid="<PID_2>")})
        mutate(
            "owner_other_member_differs",
            left_updates={"owner": {"format": "f01", "pid": "<PID_1>", "start": "<START>"}},
            right_updates={"owner": {"format": "f01", "pid": "<PID_2>", "start": None}},
        )
        mutate("invalid_start", left_updates={"tree": _owner_tree(True)})
        mutate("extra_entry", right_updates={"tree": {**_owner_tree(None), "b": {"type": "dir"}}})
        mutate("surface_that_can_read_it", right_surface="rust")
        mutate(
            "null_on_the_other_side",
            left_updates={"tree": _owner_tree(None)},
            right_updates={"tree": _owner_tree("<START>")},
        )
        return polluted

    raise AssertionError(f"no pollutions registered for deviation class {class_name!r}")


def test_every_registered_deviation_class_has_polluted_fixture_negative_probes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every class in DEVIATION_CLASSES must accept its clean fixture and reject every pollution."""
    assert set(DEVIATION_CLASSES.keys()) == {
        "meta-provenance-header",
        "diagnostic-message-text",
        "no-process-times",
    }
    here = frozenset({f"typescript@{sys.platform}"})
    monkeypatch.setattr(parity_classes, "_WITHOUT_PROCESS_TIMES", here)

    for class_name, dev_class in DEVIATION_CLASSES.items():
        clean_hunk, leg_a, leg_b = _clean_fixture_for_class(class_name)
        assert dev_class.matcher(clean_hunk) is True, f"{class_name} rejected clean fixture"

        # Clean pair passes end-to-end through classify_parity_diff with zero orphans.
        active = (
            ("meta-provenance-header",)
            if class_name == "meta-provenance-header"
            else ("meta-provenance-header", class_name)
        )
        clean_report = classify_parity_diff(leg_a, leg_b, active_classes=active)
        assert clean_report.ok is True, f"{class_name} clean report failed: {clean_report}"
        assert clean_report.class_counts[class_name] == 1

        pollutions = _pollutions_for_class(class_name, clean_hunk)
        assert len(pollutions) >= 5
        for label, bad_hunk in pollutions:
            assert dev_class.matcher(bad_hunk) is False, (
                f"{class_name} matcher falsely accepted polluted fixture {label!r}: {bad_hunk}"
            )
            # Also confirm end-to-end rejection inside classify_parity_diff when not a same-surface meta mutation.
            if label != "same_surface" and bad_hunk.right_surface != bad_hunk.left_surface:
                bad_leg_a = copy.deepcopy(leg_a)
                bad_leg_b = copy.deepcopy(leg_b)
                bad_leg_b["meta"]["surface"] = bad_hunk.right_surface
                for rec in bad_leg_a["records"]:
                    if rec["id"] == bad_hunk.record_id:
                        rec["kind"] = bad_hunk.kind
                        if bad_hunk.step_op is not None:
                            rec["step_op"] = bad_hunk.step_op
                        rec["payload"] = copy.deepcopy(bad_hunk.left_payload)
                for rec in bad_leg_b["records"]:
                    if rec["id"] == bad_hunk.record_id:
                        rec["kind"] = bad_hunk.kind
                        if bad_hunk.step_op is not None:
                            rec["step_op"] = bad_hunk.step_op
                        rec["payload"] = copy.deepcopy(bad_hunk.right_payload)
                bad_report = classify_parity_diff(bad_leg_a, bad_leg_b, active_classes=active)
                assert bad_report.ok is False, (
                    f"{class_name} accepted polluted end-to-end fixture {label!r}"
                )
                assert len(bad_report.unclassified_hunks) >= 1


# ---- 3. Provenance sentinel enforcement ----


def test_provenance_sentinels_reject_identical_surface_missing_meta_or_empty_run() -> None:
    leg_py_1 = _make_leg("python", pid=100)
    leg_py_2 = _make_leg("python", pid=200)
    with pytest.raises(ParitySentinelError, match="distinct surfaces"):
        classify_parity_diff(leg_py_1, leg_py_2)

    leg_rs_empty = _make_leg("rust", pid=200, executed=[])
    with pytest.raises(ParitySentinelError, match="executed_scenarios > 0"):
        classify_parity_diff(leg_py_1, leg_rs_empty)

    leg_no_meta = {"executed_scenarios": ["basic-lifecycle-and-make-parents"], "records": []}
    with pytest.raises(ParitySentinelError, match="meta"):
        classify_parity_diff(leg_no_meta, _make_leg("rust"))

    leg_no_meta_record = _make_leg("rust")
    leg_no_meta_record["records"] = []
    with pytest.raises(ParitySentinelError, match="embedded `meta`"):
        classify_parity_diff(leg_py_1, leg_no_meta_record)


def test_unexcused_missing_scenario_fails_while_declined_scenario_is_allowed() -> None:
    extra = _step_record("s2#0", scenario_id="dirs-mode-0775-never-world-writable")
    leg_py = _make_leg(
        "python",
        executed=["basic-lifecycle-and-make-parents", "dirs-mode-0775-never-world-writable"],
        extra_records=[extra],
    )
    leg_ts = _make_leg(
        "typescript",
        executed=["basic-lifecycle-and-make-parents"],
    )

    unexcused = classify_parity_diff(
        leg_py,
        leg_ts,
        active_classes=("meta-provenance-header",),
        declined_scenarios={"python": {}, "typescript": {}},
    )
    assert unexcused.ok is False
    assert len(unexcused.unclassified_hunks) == 1

    for key, allowed in (
        ("typescript", True),
        (f"typescript@{sys.platform}", True),
        ("typescript@another-platform", False),
    ):
        declined = classify_parity_diff(
            leg_py,
            leg_ts,
            active_classes=("meta-provenance-header",),
            declined_scenarios={key: {"dirs-mode-0775-never-world-writable": 0}},
        )
        assert declined.ok is allowed, key


# ---- 4. Core scenarios & DECLINED_SCENARIOS integrity ----


def test_core_scenarios_has_exact_ids_and_valid_spec_ids(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scenarios = run_conformance.load_scenarios(
        REPO_ROOT / rel_file for rel_file in run_conformance.SCENARIO_FILES
    )
    ids = [str(s["id"]) for s in scenarios]
    assert len(ids) == len(set(ids)), "duplicate scenario IDs found"
    assert set(ids) == EXPECTED_SCENARIO_IDS

    spec_text = (REPO_ROOT / "docs" / "xflock-spec.md").read_text(encoding="utf-8")
    valid_spec_ids = set(re.findall(r"XF-[A-Z]+-[0-9]+", spec_text))
    for sc in scenarios:
        raw_sids = sc.get("spec_ids")
        assert isinstance(raw_sids, list)
        sids: list[str] = [str(s) for s in cast("list[Any]", raw_sids)]
        assert len(sids) > 0, f"{sc['id']} missing spec_ids"
        unknown = set(sids) - valid_spec_ids
        assert not unknown, f"{sc['id']} references unknown spec_ids: {unknown}"

    assert set(DECLINED_SCENARIOS) == {"python", "rust", "typescript", "typescript@win32"}
    validate_declined_scenarios(scenarios)

    monkeypatch.setitem(DECLINED_SCENARIOS, "rust", {"nonexistent-scenario-id": 0})
    with pytest.raises(ValueError, match="unknown scenario ID"):
        validate_declined_scenarios(scenarios)
    for index in (2, 4, 99):
        monkeypatch.setitem(DECLINED_SCENARIOS, "rust", {"mixed-case-volume-alias-interop": index})
        with pytest.raises(ValueError, match=f"step {index} of mixed.* does not reclaim a lock"):
            validate_declined_scenarios(scenarios)


@pytest.mark.parametrize(
    "change",
    [{"op": "release"}, {"reclaim_dead": False}, {"expect": {"ok": False}}],
)
def test_a_declined_step_must_reclaim_a_lock(
    monkeypatch: pytest.MonkeyPatch, change: dict[str, Any]
) -> None:
    step = {"op": "acquire", "reclaim_dead": True, "expect": {"ok": True}}
    monkeypatch.setattr(parity_classes, "DECLINED_SCENARIOS", {"rust": {"s": 0}})
    validate_declined_scenarios([{"id": "s", "steps": [step]}])
    with pytest.raises(ValueError, match="step 0 of s does not reclaim a lock"):
        validate_declined_scenarios([{"id": "s", "steps": [step | change]}])


def test_parity_and_scenario_expectations_reject_bool_int_and_missing_vs_null(
    tmp_path: Path,
) -> None:
    """Strict JSON comparison rejects bool/int conflation and absent-key vs explicit null."""
    assert json_equal_strict(True, 1) is False
    assert json_equal_strict(False, 0) is False
    assert json_equal_strict({"a": None}, {}) is False
    assert json_equal_strict({"nested": [True]}, {"nested": [1]}) is False

    # 1. `released: True` vs `released: 1` fails parity even when diagnostic text also differs.
    rec_py_bool = _step_record("s1#0", released=True, message="Python msg")
    rec_rs_int = _step_record("s1#0", message="Rust msg")
    rec_rs_int["payload"]["released"] = 1
    rep_bool_int = classify_parity_diff(
        _make_leg("python", extra_records=[rec_py_bool]),
        _make_leg("rust", extra_records=[rec_rs_int]),
        active_classes=("meta-provenance-header", "diagnostic-message-text"),
    )
    assert rep_bool_int.ok is False
    assert len(rep_bool_int.unclassified_hunks) == 1
    assert "released" in rep_bool_int.unclassified_hunks[0].changed_fields

    # Even with identical diagnostic messages, True vs 1 must produce an unclassified hunk.
    rec_rs_int_same_msg = copy.deepcopy(rec_rs_int)
    rec_rs_int_same_msg["payload"]["message"] = "Python msg"
    rep_same_msg = classify_parity_diff(
        _make_leg("python", extra_records=[rec_py_bool]),
        _make_leg("rust", extra_records=[rec_rs_int_same_msg]),
        active_classes=("meta-provenance-header",),
    )
    assert rep_same_msg.ok is False
    assert rep_same_msg.unclassified_hunks[0].changed_fields == frozenset({"released"})

    # 2. Explicit `None` vs absent field fails parity even when diagnostic text also differs.
    rec_py_null = _step_record("s1#0", holder_token=None, message="Python msg")
    rec_rs_absent = _step_record("s1#0", holder_token=None, message="Rust msg")
    del rec_rs_absent["payload"]["holder_token"]
    rep_null_absent = classify_parity_diff(
        _make_leg("python", extra_records=[rec_py_null]),
        _make_leg("rust", extra_records=[rec_rs_absent]),
        active_classes=("meta-provenance-header", "diagnostic-message-text"),
    )
    assert rep_null_absent.ok is False
    assert len(rep_null_absent.unclassified_hunks) == 1
    assert "holder_token" in rep_null_absent.unclassified_hunks[0].changed_fields

    # 3. Scenario `check_step_expect` enforces the same strict JSON type and key presence rules.
    _ = tmp_path
    with pytest.raises(AssertionError, match="expected released=True"):
        run_conformance.check_step_expect("[dummy] sc#0", {"released": 1}, {"released": True})
    with pytest.raises(AssertionError, match="present=False"):
        run_conformance.check_step_expect("[dummy] sc#0", {}, {"error_kind": None})
    with pytest.raises(AssertionError, match="present=False"):
        run_conformance.check_step_expect("[dummy] sc#0", {}, {"holder_token_is_null": True})
    run_conformance.check_step_expect(
        "[dummy] sc#0",
        {"released": True, "holder_token": None},
        {"released": True, "holder_token_is_null": True},
    )
