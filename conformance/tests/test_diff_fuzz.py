"""
Meta-tests for `conformance/diff_fuzz.py`.

Verifies:
1. Deterministic case generation across all Layer 0 protocol families and seed sensitivity.
2. Small-batch 3-way Python <-> Rust <-> TypeScript differential parity (`--count 200`).
3. Exact comparison of floats, and of the languages that evaluate a case.
4. Mandatory `--self-test-detect-divergence` negative probe and nonzero CLI exit on a
   synthetic 1-case divergence with exact `--seed`, `case_id`, and per-language outputs.
"""

from __future__ import annotations

import copy
import math
import ntpath
import os
import posixpath
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

import pytest

CONFORMANCE_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = CONFORMANCE_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import xflock._protocol as proto  # noqa: E402
from conformance import diff_fuzz  # noqa: E402


def test_deterministic_generation_covers_all_families() -> None:
    count = 20 * len(diff_fuzz.ALL_FAMILIES)
    cases_a = diff_fuzz.generate_cases(seed=20261224, count=count)
    cases_b = diff_fuzz.generate_cases(seed=20261224, count=count)
    cases_other = diff_fuzz.generate_cases(seed=99999, count=count)

    assert len(cases_a) == count
    assert cases_a == cases_b
    assert cases_a != cases_other

    ids = [str(c["id"]) for c in cases_a]
    assert len(ids) == len(set(ids)), "case IDs must be unique"

    family_counts: dict[str, int] = {}
    for c in cases_a:
        fam = str(c["family"])
        family_counts[fam] = family_counts.get(fam, 0) + 1
    assert set(family_counts.keys()) == set(diff_fuzz.ALL_FAMILIES)
    for fam in diff_fuzz.ALL_FAMILIES:
        assert family_counts[fam] == 20


def _records(cases: list[dict[str, Any]], output: dict[str, Any]) -> list[dict[str, Any]]:
    return [{"id": c["id"], "family": c["family"], "output": output} for c in cases]


def test_floats_are_compared_exactly() -> None:
    cases: list[dict[str, Any]] = [{"id": "0000:token", "family": "token", "input": {}}]

    def diverges(left: float, right: float) -> bool:
        per_lang = {
            "python": _records(cases, {"timestamp_utc": left}),
            "rust": _records(cases, {"timestamp_utc": right}),
        }
        return bool(diff_fuzz.compare_batches(cases, per_lang, ["python", "rust"]))

    assert diverges(1_700_000_000.25, math.nextafter(1_700_000_000.25, math.inf))
    assert diverges(1e-10, 0.0)
    assert diverges(math.nan, math.nan)
    assert diverges(math.inf, math.inf), "no language may report a non-finite number"
    # JSON writers spell a whole number or a zero in different ways.
    assert not diverges(1_700_000_000.0, 1_700_000_000)
    assert not diverges(-0.0, 0)


def test_float_divergence_of_one_unit_in_the_last_place_is_reported() -> None:
    cases = diff_fuzz.generate_cases(seed=20261224, count=2000)
    reference = diff_fuzz.evaluate_python_batch(cases)
    mutated = copy.deepcopy(reference)
    target = next(r for r in mutated if r["output"].get("timestamp_utc"))
    output = target["output"]
    output["timestamp_utc"] = math.nextafter(output["timestamp_utc"], math.inf)
    divergences = diff_fuzz.compare_batches(
        cases, {"python": reference, "typescript": mutated}, ["python", "typescript"]
    )
    assert [d.case_id for d in divergences] == [target["id"]]


def test_lock_path_generator_covers_every_form_of_both_path_rules() -> None:
    cases = diff_fuzz.generate_cases(seed=20261224, count=56_000)
    inputs = [case["input"] for case in cases if case["family"] == "lock_path"]
    assert {(type(i["win"]), type(i["cwd"]), type(i["raw"])) for i in inputs} == {(bool, str, str)}

    win = [(i["raw"], i["cwd"], PureWindowsPath(i["raw"])) for i in inputs if i["win"]]
    posix = [PurePosixPath(i["raw"]) for i in inputs if not i["win"]]
    assert {p.is_absolute() for p in posix} == {True, False}
    assert {(bool(p.drive), bool(p.root)) for _, _, p in win} == {
        (True, True),
        (True, False),
        (False, True),
        (False, False),
    }
    assert {r"\\server\share", r"\\?\C:", r"\\?\UNC\server\share", r"\\.\C:"} <= {
        p.drive for _, _, p in win
    }

    assert any(re.fullmatch(r"[\\/]{2}[^\\/]+", raw) for raw, _, _ in win), "a server, no share"
    for form in (
        r"\\:",
        r"[\\/]+\w+[\\/]C:",
        r"1:\\",
        "é:",
        "\U0001f600:",
        r"\\{3}server",
        r"\\\\\?\\UNC\\server\\\w+$",
        r"\\\\\.\\UNC\\server\\",
    ):
        assert any(re.match(form, raw) for raw, _, _ in win), form
    assert {r"1:\work", "C:work"} <= {cwd for _, cwd, _ in win}

    # The form with a known difference is left out.
    for raw, cwd, _ in win:
        if str(PureWindowsPath(cwd) / raw).startswith("\\\\?\\"):
            _, _, below_drive = proto._win_split_root(raw.replace("/", "\\").rstrip("\\"))
            assert not {"", "."} & set(below_drive.split("\\")[:-1]), raw


def test_rust_evaluates_the_lock_paths_that_are_absolute_on_this_host() -> None:
    host_win = os.name == "nt"
    root = "C:\\" if host_win else "/"
    inputs = [
        {"win": host_win, "cwd": root, "raw": f"{root}dir/app.lock"},
        {"win": host_win, "cwd": root, "raw": "app.lock"},
        {"win": not host_win, "cwd": "/" if host_win else "C:\\", "raw": "C:/app.lock"},
    ]
    cases = [
        {"id": f"{idx:04d}:lock_path", "family": "lock_path", "input": inp}
        for idx, inp in enumerate(inputs)
    ]
    everything = _records(cases, {"valid": True, "anchored": f"{root}dir/app.lock"})
    langs = ["python", "rust", "typescript"]

    def compare(rust: list[dict[str, Any]], typescript: list[dict[str, Any]]) -> list[Any]:
        per_lang = {"python": everything, "rust": rust, "typescript": typescript}
        return diff_fuzz.compare_batches(cases, per_lang, langs)

    assert compare(everything[:1], everything) == []
    for wrong_count in (everything[:0], everything):
        with pytest.raises(RuntimeError, match=rf"'rust' returned {len(wrong_count)} .*expected 1"):
            compare(wrong_count, everything)
    with pytest.raises(RuntimeError, match="alignment"):
        compare(everything[1:2], everything)

    # Another spelling of the same path is no divergence; another path is, in every language.
    respelled = _records(cases, {"valid": True, "anchored": f"{root}dir/.//app.lock"})
    assert compare(respelled[:1], respelled) == []
    elsewhere = _records(cases, {"valid": True, "anchored": f"{root}dir/../app.lock"})
    assert [d.case_id for d in compare(elsewhere[:1], everything)] == ["0000:lock_path"]
    found = compare(everything[:1], [*everything[:1], *elsewhere[1:]])
    assert [(d.case_id, sorted(d.per_lang)) for d in found] == [
        ("0001:lock_path", ["python", "typescript"]),
        ("0002:lock_path", ["python", "typescript"]),
    ]
    report = diff_fuzz.format_divergence_report(seed=7, count=3, langs=langs, divergences=found)
    assert "--seed 7" in report and "typescript:" in report and "rust:" not in report


def _diverging_cases(
    monkeypatch: pytest.MonkeyPatch, name: str, replacement: object, count: int = 10_000
) -> list[dict[str, Any]]:
    """The cases that report a language which has `replacement` in place of `name`."""
    cases = diff_fuzz.generate_cases(seed=diff_fuzz.DEFAULT_SEED, count=count)
    reference = diff_fuzz.evaluate_python_batch(cases)
    with monkeypatch.context() as patch:
        patch.setattr(proto, name, replacement)
        other = diff_fuzz.evaluate_python_batch(cases)
    found = {
        d.case_id
        for d in diff_fuzz.compare_batches(
            cases, {"python": reference, "typescript": other}, ["python", "typescript"]
        )
    }
    return [case for case in cases if case["id"] in found]


def test_language_that_recognizes_other_file_names_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = r"[0-9]{8}T[0-9]{6}Z-[0-9]{6}-[0-9a-z]{1,24}"
    for name, pattern, only_there in (
        ("_OWNER_FILE_RE", rf"(?i:owner)-({token})\.json", "OWNER-"),
        ("_OWNER_FILE_RE", rf"owner-({token})\.json\n?", ".json\n"),
        ("_STAGE_ENTRY_RE", rf"stage-({token})(?:\.json)?", ".json"),
        ("_RETIRE_ENTRY_RE", rf"retire-({token}).json", "xjson"),
        ("_CLEAN_ENTRY_RE", rf"clean-({token[:-6]}{{1,25}})", "clean-"),
        ("_CLEAN_ENTRY_RE", rf" ?clean-({token})", " clean-"),
    ):
        found = _diverging_cases(monkeypatch, name, re.compile(pattern), 20_000)
        assert found, pattern
        for case in found:
            assert case["family"] == "file_name" and only_there in case["input"]["raw"], pattern


def test_language_with_another_lock_name_rule_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first, rest, no_final_dot = "[A-Za-z0-9._]", "[A-Za-z0-9._-]", r"(?<!\.)"
    for name, pattern in (
        ("_LOCK_NAME_RE", f"{first}{rest}{{0,128}}{no_final_dot}"),
        ("_LOCK_NAME_RE", f"{first}{rest}{{0,126}}{no_final_dot}"),
        ("_LOCK_NAME_RE", f"{first}{rest}{{0,127}}"),
        ("_LOCK_NAME_RE", f"{first}{rest}{{0,127}}{no_final_dot}\n?"),
        ("_LOCK_NAME_RE", f"{rest}{{1,128}}{no_final_dot}"),
        ("_LOCK_NAME_RE", f"[A-Za-z0-9_]{rest}{{0,127}}{no_final_dot}"),
        ("_LOCK_NAME_RE", f"[A-Za-z0-9]{rest}{{0,127}}{no_final_dot}"),
        ("_LOCK_NAME_RE", rf"\w[\w.-]{{0,127}}{no_final_dot}"),
        ("_WINDOWS_DEVICE_RE", r"(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|\Z)"),
        ("_WINDOWS_DEVICE_RE", r"(?i:CON|PRN|AUX|NUL|COM[0-9]|LPT[1-9])(?:\.|\Z)"),
        ("_WINDOWS_DEVICE_RE", r"(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])\Z"),
    ):
        found = _diverging_cases(monkeypatch, name, re.compile(pattern))
        assert "name" in {case["family"] for case in found}, pattern

    real_valid = proto._is_valid_lock_name
    lock_name_re = re.compile(f"{first}{rest}{{0,127}}{no_final_dot}")
    device_re = re.compile(r"(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|\Z)")

    def allows_locktmp(raw: str) -> bool:
        return lock_name_re.fullmatch(raw) is not None and device_re.match(raw) is None

    def case_sensitive_locktmp(raw: str) -> bool:
        return allows_locktmp(raw) and not raw.endswith(".locktmp")

    def rejects_bare_locktmp(raw: str) -> bool:
        return real_valid(raw) and not raw.endswith("locktmp")

    def rejects_leading_dot_device(raw: str) -> bool:
        return real_valid(raw) and device_re.match(raw.lstrip(".")) is None

    for wrong in (
        allows_locktmp,
        case_sensitive_locktmp,
        rejects_bare_locktmp,
        rejects_leading_dot_device,
    ):
        found = _diverging_cases(monkeypatch, "_is_valid_lock_name", wrong)
        assert "name" in {case["family"] for case in found}, wrong.__name__


def test_writer_of_another_record_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    write = proto._serialize_owner_record

    def patched(change: Callable[[bytes], bytes]) -> list[dict[str, Any]]:
        def writer(token: str, owner: dict[str, object]) -> bytes:
            return change(write(token, owner))

        found = _diverging_cases(monkeypatch, "_serialize_owner_record", writer)
        assert {case["family"] for case in found} <= {"serialize"}
        return found

    assert patched(lambda raw: raw.replace(b',"timens":null', b"")), "a member is left out"
    assert patched(lambda raw: raw.replace(b'"host":null', b'"host":""')), "another unknown"
    assert patched(lambda raw: raw.replace(b'"start":9007199254740991', b'"start":null'))

    # Another spelling of the same record is no divergence.
    assert patched(lambda raw: raw.replace(b'":', b'": ')) == []


def test_reader_of_proc_text_with_a_looser_grammar_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def ops(found: list[dict[str, Any]]) -> set[str]:
        return {case["input"].get("op", case["family"]) for case in found}

    def any_integer(field: str) -> int | None:
        try:
            return int(field)
        except ValueError:
            return None

    assert ops(_diverging_cases(monkeypatch, "_proc_fields", str.split)) == {
        "proc_stat",
        "nstgid",
        "btime",
    }
    found = _diverging_cases(monkeypatch, "_proc_number", any_integer, 40_000)
    assert ops(found) == {"proc_stat", "btime"}
    texts = "".join(case["input"].get("raw", "") for case in found)
    for spelling in (
        r" \+[0-9]",
        " 0[0-9]",
        "[0-9]_[0-9]",
        "[\u0660-\u0669]",
        "[\uff10-\uff19]",
        str(2**53),
        str(2**64),
    ):
        assert re.search(spelling, texts), spelling


def test_reader_of_another_mount_or_type_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    def reported(name: str, replacement: object) -> set[tuple[str, str]]:
        found = _diverging_cases(monkeypatch, name, replacement)
        return {(case["family"], case["input"].get("op")) for case in found}

    def value_with_any_blank(fdinfo: str) -> str | None:
        lines = [line.split(":", 1) for line in fdinfo.split("\n") if ":" in line]
        return next((value.strip() or None for key, value in lines if key == "mnt_id"), None)

    def name_without_a_colon(fdinfo: str) -> str | None:
        lines = [line.partition(":") for line in fdinfo.split("\n")]
        return next((val.strip(" \t") or None for key, _, val in lines if key == "mnt_id"), None)

    for parse in (value_with_any_blank, name_without_a_colon):
        assert reported("_parse_linux_fdinfo_mnt_id", parse) == {("proc_mount", "fdinfo")}

    def first_line_with_a_type(mountinfo: str, mount_id: str) -> str | None:
        for line in mountinfo.split("\n"):
            fields, dash, source = line.partition(" - ")
            if mount_id and dash and fields.split(" ")[0] == mount_id:
                return source.split(" ")[0] or None
        return None

    def split_at_any_blank(mountinfo: str, mount_id: str) -> str | None:
        for line in mountinfo.split("\n"):
            fields, _, source = line.partition(" - ")
            if mount_id and fields.split()[:1] == [mount_id]:
                return next(iter(source.split()), None)
        return None

    for parse_type in (first_line_with_a_type, split_at_any_blank):
        assert reported("_parse_linux_mountinfo_fstype", parse_type) == {("proc_mount", "fstype")}


def test_language_that_takes_another_file_system_for_local_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    is_macos_local = proto._is_macos_local_fs

    def linux_by_magic_only(magic: int | None, _fstype: str | None) -> bool:
        return magic in proto._LINUX_LOCAL_FS_MAGICS

    def linux_by_type_only(_magic: int | None, fstype: str | None) -> bool:
        return fstype in proto._LINUX_LOCAL_FSTYPES

    def macos_with_seven_bits(flags: int, raw_fstype: bytes) -> bool:
        return is_macos_local(flags, bytes(b & 0x7F for b in raw_fstype))

    def macos_without_flags(_flags: int, raw_fstype: bytes) -> bool:
        return is_macos_local(proto._MACOS_MNT_LOCAL, raw_fstype)

    for name, replacement, op in (
        ("_is_linux_local_fs", linux_by_magic_only, "linux"),
        ("_is_linux_local_fs", linux_by_type_only, "linux"),
        ("_is_macos_local_fs", macos_with_seven_bits, "macos"),
        ("_is_macos_local_fs", macos_without_flags, "macos"),
    ):
        # The default run reports each of them.
        found = _diverging_cases(monkeypatch, name, replacement, diff_fuzz.DEFAULT_COUNT)
        assert {(c["family"], c["input"]["op"]) for c in found} == {("local_fs", op)}, replacement


def test_the_default_run_reports_a_bound_that_is_off_by_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    count = diff_fuzz.DEFAULT_COUNT
    found = _diverging_cases(monkeypatch, "_MAX_RECORD_INT", 2**53, count)
    assert {"btime", "proc_stat"} <= {case["input"].get("op") for case in found}

    for tolerance, differences in ((999, {-1000, 1000}), (1001, {-1001, 1001})):
        found = _diverging_cases(monkeypatch, "_START_TOLERANCE_MS", tolerance, count)
        assert differences <= {
            case["input"]["expected_start"] - case["input"]["actual_start"] for case in found
        }

    # Format tag grammar and current format number divergences are caught in the default run.
    found = _diverging_cases(monkeypatch, "_RECORD_FORMAT_NUM", 2, count)
    assert "owner_json" in {case["family"] for case in found}
    for bad_re in (
        r"f(0[0-9]|[1-9][0-9]{1,3})",  # accepts f00
        r"f([0-9]{1,4})",  # accepts f1, f001, f010
        r"[fF](0[1-9]|[1-9][0-9]{1,3})",  # accepts F01
        r"f(0[1-9]|[1-9][0-9]{1,4})",  # accepts f10000
    ):
        found = _diverging_cases(monkeypatch, "_RECORD_FORMAT_RE", re.compile(bad_re), count)
        assert "owner_json" in {case["family"] for case in found}, bad_re


def test_a_path_that_windows_takes_literally_is_compared_exactly() -> None:
    def differ(left: str, right: str) -> bool:
        inp = {"win": True, "cwd": "C:\\", "raw": left}
        case = {"id": "0000:lock_path", "family": "lock_path", "input": inp}
        records = {
            lang: _records([case], {"valid": True, "anchored": path})
            for lang, path in (("python", left), ("typescript", right))
        }
        return bool(diff_fuzz.compare_batches([case], records, ["python", "typescript"]))

    literal = "\\\\?\\C:\\dir\\app.lock"
    assert not differ(literal, literal)
    for other in (
        "\\\\?\\C:\\dir\\.\\app.lock",
        "\\\\?\\C:\\dir\\\\app.lock",
        "\\\\?\\C:\\dir/app.lock",
    ):
        assert differ(literal, other), other
    assert not differ(literal.replace("?", "."), "\\\\.\\C:\\dir\\.\\app.lock")


def test_language_that_normalizes_lock_paths_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    anchor = proto._anchor_lock_path

    def normalized(raw: str, *, cwd: Callable[[], str], win: bool) -> str:
        return (ntpath if win else posixpath).normpath(anchor(raw, cwd=cwd, win=win))

    found = _diverging_cases(monkeypatch, "_anchor_lock_path", normalized)
    assert {(case["family"], case["input"]["win"]) for case in found} == {
        ("lock_path", True),
        ("lock_path", False),
    }

    def rooted_in_the_directory(raw: str, *, cwd: Callable[[], str], win: bool) -> str:
        return anchor(
            raw.lstrip("\\/") if win and raw[:1] in {"\\", "/"} else raw, cwd=cwd, win=win
        )

    found = _diverging_cases(monkeypatch, "_anchor_lock_path", rooted_in_the_directory)
    assert found and all(case["input"]["win"] for case in found)


def test_language_that_takes_a_later_part_of_a_path_for_a_drive_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    anchor = proto._anchor_lock_path

    def drive_in_a_later_part(raw: str, *, cwd: Callable[[], str], win: bool) -> str:
        parts = re.split(r"[\\/]C:", raw) if win and raw[:1] not in {"\\", "/"} else [raw]
        return anchor("C:" + parts[-1] if len(parts) > 1 else raw, cwd=cwd, win=win)

    found = _diverging_cases(monkeypatch, "_anchor_lock_path", drive_in_a_later_part)
    assert found and all("C:" in case["input"]["raw"][1:] for case in found)


def test_language_that_takes_a_device_for_a_server_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    anchor = proto._anchor_lock_path

    def device_is_a_server(raw: str, *, cwd: Callable[[], str], win: bool) -> str:
        text = "\\\\server" + raw[3:] if win and raw.startswith("\\\\.") else raw
        return anchor(text, cwd=cwd, win=win)

    found = _diverging_cases(monkeypatch, "_anchor_lock_path", device_is_a_server)
    assert found and all(case["input"]["raw"].startswith("\\\\.") for case in found)


def test_three_way_small_batch_parity() -> None:
    rc = diff_fuzz.main(["--seed", "20261224", "--count", "200"])
    assert rc == 0


def test_self_test_detect_divergence_negative_probe() -> None:
    # 1. Self-test mode passes (exit 0) after confirming baseline + synthetic divergence detection.
    rc = diff_fuzz.main(["--seed", "20261224", "--count", "200", "--self-test-detect-divergence"])
    assert rc == 0

    # 2. Subprocess CLI probe: injecting a 1-case mutation exits nonzero and prints
    #    --seed, case_id, and per-language outputs.
    proc = subprocess.run(
        [
            sys.executable,
            str(CONFORMANCE_DIR / "diff_fuzz.py"),
            "--seed",
            "424242",
            "--count",
            "18",
            "--langs",
            "python,rust,typescript",
            "--inject-divergence",
            "rust",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "--seed 424242" in proc.stderr
    assert "0000:token" in proc.stderr
    assert "python:" in proc.stderr
    assert "rust:" in proc.stderr
    assert "typescript:" in proc.stderr
