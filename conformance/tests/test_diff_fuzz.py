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

_NO_PROCESS: dict[str, Any] = {"create_time": None}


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
    cases: list[dict[str, Any]] = [{"id": "0000:proc_mount", "family": "proc_mount", "input": {}}]

    def diverges(left: float, right: float) -> bool:
        per_lang = {
            "python": _records(cases, {"parsed": {"create_time": left}}),
            "rust": _records(cases, {"parsed": {"create_time": right}}),
        }
        return bool(diff_fuzz.compare_batches(cases, per_lang, ["python", "rust"]))

    # What Python and Rust once returned for the same 2**53 + 1 clock ticks.
    assert diverges(90073692547409.94, 90073692547409.92)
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
    target = next(r for r in mutated if (r["output"].get("parsed") or _NO_PROCESS)["create_time"])
    parsed_out = target["output"]["parsed"]
    parsed_out["create_time"] = math.nextafter(parsed_out["create_time"], math.inf)
    divergences = diff_fuzz.compare_batches(
        cases, {"python": reference, "typescript": mutated}, ["python", "typescript"]
    )
    assert [d.case_id for d in divergences] == [target["id"]]


def test_language_that_rounds_a_large_tick_count_differently_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    parse = proto._parse_linux_proc_stat

    def rounds_once(raw: str, *, clk_tck: int, boot_time_s: int | None) -> Any:
        parsed = parse(raw, clk_tck=clk_tck, boot_time_s=boot_time_s)
        if parsed is not None and boot_time_s is not None:
            alive, create_time, ticks = parsed
            if create_time is not None and ticks is not None:
                return alive, boot_time_s + ticks / clk_tck, ticks
        return parsed

    found = _diverging_cases(monkeypatch, "_parse_linux_proc_stat", rounds_once, 70_000)
    assert found
    for case in found:
        assert int(case["input"]["raw"].rpartition(")")[2].split()[19]) > 2**53


def test_lock_path_generator_covers_every_form_of_both_path_rules() -> None:
    cases = diff_fuzz.generate_cases(seed=20261224, count=14_000)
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
        r"\\{3}server",
        r"\\\\\?\\UNC\\server\\\w+$",
    ):
        assert any(re.match(form, raw) for raw, _, _ in win), form
    assert any(cwd == r"1:\work" for _, cwd, _ in win)

    # The two forms with a known difference are left out.
    for raw, cwd, path in win:
        if str(PureWindowsPath(cwd) / raw).startswith("\\\\?\\"):
            _, _, below_drive = proto._win_split_root(raw.replace("/", "\\").rstrip("\\"))
            assert not {"", "."} & set(below_drive.split("\\")[:-1]), raw
        if re.match(r"[A-Z]:", path.drive) and not path.root:
            assert PureWindowsPath(cwd).drive == path.drive, raw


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


def _record_text(case: dict[str, Any]) -> str:
    return bytes.fromhex(case["input"]["raw_hex"]).decode()


@pytest.mark.parametrize("keep", ["first", "last"])
def test_reader_that_keeps_one_of_two_equal_names_is_reported(
    monkeypatch: pytest.MonkeyPatch, keep: str
) -> None:
    def members(pairs: list[tuple[str, object]]) -> dict[str, object]:
        return dict(pairs if keep == "last" else reversed(pairs))

    found = _diverging_cases(monkeypatch, "_unique_json_members", members)
    assert {case["family"] for case in found} == {"owner_json"}
    texts = [_record_text(case) for case in found]
    assert any(re.search(r'"ext":.*\{"[^{]*,"', text) for text in texts), "in a nested object"
    assert any(re.search(r'"host":"h","(?!pid)', text) for text in texts), "in `owner`"
    assert any('"pid":7' in text for text in texts), "of a field that readers use"
    assert any("\\ud800" in text for text in texts), "spelled with an unpaired surrogate"
    assert any("[" * 128 in text for text in texts), "that hides the depth of a value"


def test_reader_that_counts_only_the_depth_of_kept_values_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def any_depth(_decoded: object, _limit: int) -> bool:
        return True

    found = _diverging_cases(monkeypatch, "_within_json_depth", any_depth)
    assert {case["family"] for case in found} == {"owner_json"}
    assert all(re.search(r"(\[\s*){128}|(\{\"\w+\":){128}", _record_text(c)) for c in found)


def test_reader_that_uses_the_recorded_lock_name_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    parse = proto._parse_owner_record_with_detail

    def checks_the_name(raw: bytes, *, filename_token: str | None = None) -> Any:
        info, detail = parse(raw, filename_token=filename_token)
        if info is not None and not proto._is_valid_lock_name(str(info.get("lock_name", "a"))):
            return None, "invalid lock_name"
        return info, detail

    found = _diverging_cases(monkeypatch, "_parse_owner_record_with_detail", checks_the_name)
    assert found and all('"lock_name":' in _record_text(case) for case in found)


def test_an_unpaired_surrogate_in_a_recorded_lock_name_reads_as_missing() -> None:
    record = {"valid": True, "lock_name": "a\ud800"}
    case: dict[str, Any] = {"id": "0000:owner_json", "family": "owner_json", "input": {}}
    records = {
        "python": _records([case], record),
        "rust": _records([case], {**record, "lock_name": None}),
    }
    assert diff_fuzz.compare_batches([case], records, ["python", "rust"]) == []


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
    first, rest, no_final_dot = "[A-Za-z0-9_]", "[A-Za-z0-9._-]", r"(?<!\.)"
    for name, pattern in (
        ("_LOCK_NAME_RE", f"{first}{rest}{{0,128}}{no_final_dot}"),
        ("_LOCK_NAME_RE", f"{first}{rest}{{0,126}}{no_final_dot}"),
        ("_LOCK_NAME_RE", f"{first}{rest}{{0,127}}"),
        ("_LOCK_NAME_RE", f"{first}{rest}{{0,127}}{no_final_dot}\n?"),
        ("_LOCK_NAME_RE", f"{rest}{{1,128}}{no_final_dot}"),
        ("_LOCK_NAME_RE", f"[A-Za-z0-9]{rest}{{0,127}}{no_final_dot}"),
        ("_LOCK_NAME_RE", rf"\w[\w.-]{{0,127}}{no_final_dot}"),
        ("_WINDOWS_DEVICE_RE", r"(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|\Z)"),
        ("_WINDOWS_DEVICE_RE", r"(?i:CON|PRN|AUX|NUL|COM[0-9]|LPT[1-9])(?:\.|\Z)"),
        ("_WINDOWS_DEVICE_RE", r"(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])\Z"),
    ):
        found = _diverging_cases(monkeypatch, name, re.compile(pattern))
        assert "name" in {case["family"] for case in found}, pattern


def test_writer_of_another_record_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    write = proto._serialize_owner_record

    def patched(change: Callable[[bytes], bytes]) -> list[dict[str, Any]]:
        def writer(lock_name: str, token: str, owner: dict[str, object]) -> bytes:
            return change(write(lock_name, token, owner))

        found = _diverging_cases(monkeypatch, "_serialize_owner_record", writer)
        assert {case["family"] for case in found} <= {"serialize"}
        return found

    assert patched(lambda raw: raw.replace(b"\\u2028", b"")), "a character is lost"
    assert patched(lambda raw: raw.replace(b"\\t", b"\t")), "a control character is not escaped"
    assert patched(lambda raw: raw.replace(b', "timens": null', b"")), "a member is left out"
    assert patched(lambda raw: raw.replace(b"0.30000000000000004", b"0.3")), "a digit is lost"
    assert patched(lambda raw: raw.replace(b"9007199254740993", b"9007199254740992"))

    # Another spelling of the same record is no divergence.
    assert patched(lambda raw: raw.replace(b"1700000000.0", b"1700000000")) == []
    assert patched(lambda raw: raw.replace(b"\\u00e9", "é".encode())) == []
    assert patched(lambda raw: raw.replace(b'": ', b'":')) == []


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
    assert ops(found) == {"proc_stat"}
    texts = "".join(case["input"]["raw"] for case in found)
    for spelling in (
        r" \+[0-9]",
        " 0[0-9]",
        "[0-9]_[0-9]",
        "[\u0660-\u0669]",
        "[\uff10-\uff19]",
        str(2**64),
    ):
        assert re.search(spelling, texts), spelling
    found = _diverging_cases(monkeypatch, "_parse_boot_seconds", any_integer)
    assert ops(found) == {"btime", "boot_match"}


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
    is_macos_local, drive_root = proto._is_macos_local_fs, proto._win_drive_root

    def linux_by_magic_only(magic: int | None, _fstype: str | None) -> bool:
        return magic in proto._LINUX_LOCAL_FS_MAGICS

    def linux_by_type_only(_magic: int | None, fstype: str | None) -> bool:
        return fstype in proto._LINUX_LOCAL_FSTYPES

    def macos_with_seven_bits(flags: int, raw_fstype: bytes) -> bool:
        return is_macos_local(flags, bytes(b & 0x7F for b in raw_fstype))

    def macos_without_flags(_flags: int, raw_fstype: bytes) -> bool:
        return is_macos_local(proto._MACOS_MNT_LOCAL, raw_fstype)

    def windows_removable(root: str | None, drive_type: int | None) -> bool:
        return root is not None and drive_type in {2, 3}

    def any_letter(path: str) -> str | None:
        return f"{path[0]}:\\" if re.match(r"[^\W\d_]:(?:[\\/]|$)", path) else drive_root(path)

    for name, replacement, op in (
        ("_is_linux_local_fs", linux_by_magic_only, "linux"),
        ("_is_linux_local_fs", linux_by_type_only, "linux"),
        ("_is_macos_local_fs", macos_with_seven_bits, "macos"),
        ("_is_macos_local_fs", macos_without_flags, "macos"),
        ("_is_windows_local_fs", windows_removable, "windows"),
        ("_win_drive_root", any_letter, "drive_root"),
    ):
        # The default run reports each of them.
        found = _diverging_cases(monkeypatch, name, replacement, diff_fuzz.DEFAULT_COUNT)
        assert {(c["family"], c["input"]["op"]) for c in found} == {("local_fs", op)}, replacement


def test_liveness_check_that_takes_a_time_that_is_no_finite_number_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def earlier_boot(
        *, is_verified_local_fs: bool, boot_time_utc: float | None, token_utc: float | None
    ) -> str:
        if not is_verified_local_fs or boot_time_utc is None or token_utc is None:
            return "unknown"
        return "dead" if token_utc < boot_time_utc - proto._EARLIER_BOOT_MARGIN_S else "unknown"

    found = _diverging_cases(monkeypatch, "_evaluate_earlier_boot", earlier_boot)
    assert found and all(case["input"]["op"] == "earlier_boot" for case in found)
    for case in found:
        assert {"Infinity", "-Infinity"} & {
            case["input"]["boot_time_utc"],
            case["input"]["token_utc"],
        }


def test_reader_with_a_looser_boot_seconds_grammar_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def loose(boot_id: str) -> int | None:
        try:
            return int(boot_id.removeprefix("boot:"))
        except ValueError:
            return None

    found = _diverging_cases(monkeypatch, "_boot_fallback_seconds", loose)
    assert {case["input"].get("op") for case in found} == {"boot_match"}
    recorded = "".join(f"{case['input']['recorded']} {case['input']['current']}" for case in found)
    for spelling in (
        r"boot:\+",
        "boot: ",
        "boot:0[0-9]",
        "_",
        "\n",
        "[\u0660-\u0669]",
        "[\uff10-\uff19]",
    ):
        assert re.search(spelling, recorded), repr(spelling)


def test_the_default_run_reports_a_bound_that_is_off_by_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    count = diff_fuzz.DEFAULT_COUNT
    sixteen_digits = re.compile(r"0|[1-9][0-9]{0,15}")
    found = _diverging_cases(monkeypatch, "_BOOT_SECONDS_RE", sixteen_digits, count)
    assert {case["input"]["op"] for case in found} == {"btime", "boot_match"}

    just_below = math.nextafter(proto._CREATE_TIME_TOLERANCE_S, 0)
    found = _diverging_cases(monkeypatch, "_CREATE_TIME_TOLERANCE_S", just_below, count)
    difference = {
        case["input"]["expected_create_time"] - case["input"]["outcome"]["actual_create_time"]
        for case in found
    }
    assert difference == {-proto._CREATE_TIME_TOLERANCE_S, proto._CREATE_TIME_TOLERANCE_S}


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

    def drive_is_any_character(raw: str, *, cwd: Callable[[], str], win: bool) -> str:
        if win and re.match(r"[\\/]:", raw):
            raise ValueError("its drive is not a letter")
        return anchor(raw, cwd=cwd, win=win)

    found = _diverging_cases(monkeypatch, "_anchor_lock_path", drive_is_any_character)
    assert found and all(case["input"]["raw"][1] == ":" for case in found)

    def drive_in_a_later_part(raw: str, *, cwd: Callable[[], str], win: bool) -> str:
        parts = re.split(r"[\\/]C:", raw) if win and raw[:1] not in {"\\", "/"} else [raw]
        return anchor("C:" + parts[-1] if len(parts) > 1 else raw, cwd=cwd, win=win)

    found = _diverging_cases(monkeypatch, "_anchor_lock_path", drive_in_a_later_part)
    assert found and all("C:" in case["input"]["raw"][1:] for case in found)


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
