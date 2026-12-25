"""
Repo-only Tier 1 conformance vector tests verifying all 6 JSON files under `conformance/vectors/`
against `xflock._protocol` and confirming `devtools/generate_vectors.py --check` detects drift.

Excluded from the PyPI sdist (`python/pyproject.toml`) because `conformance/` lives at the
multi-language repository root.
"""

from __future__ import annotations

import json
import ntpath
import os
import subprocess
import sys
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace
from typing import Any, Literal, cast

import pytest

import xflock._protocol as proto

REPO_ROOT = Path(__file__).resolve().parents[2]
VECTORS_DIR = REPO_ROOT / "conformance" / "vectors"
GENERATOR_SCRIPT = REPO_ROOT / "devtools" / "generate_vectors.py"

EXPECTED_VECTOR_FILES = (
    "tokens.json",
    "names_and_paths.json",
    "owner_records.json",
    "hmac_machine_id.json",
    "proc_and_mountinfo.json",
    "liveness_rule6.json",
)


def _load_vector_file(name: str) -> dict[str, Any]:
    path = VECTORS_DIR / name
    assert path.is_file(), f"Missing conformance vector file: {path}"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return cast("dict[str, Any]", data)


def _parse_optional_u64_str(raw: str | None) -> int | None:
    return int(raw) if raw is not None else None


def test_vector_files_metadata_and_global_id_uniqueness() -> None:
    seen_ids: dict[str, str] = {}
    for filename in EXPECTED_VECTOR_FILES:
        doc = _load_vector_file(filename)
        assert doc["schema_version"] == 1
        assert doc["generator"] == "devtools/generate_vectors.py"
        assert doc["source_commit"] == "xflock/v1.0"
        file_cases = 0
        for value in doc.values():
            if isinstance(value, list):
                items = cast("list[dict[str, Any]]", value)
                for item in items:
                    assert isinstance(item, dict)
                    case_id = item["id"]
                    assert isinstance(case_id, str) and case_id
                    assert case_id not in seen_ids, (
                        f"Duplicate vector id {case_id!r} in {filename} and {seen_ids[case_id]}"
                    )
                    seen_ids[case_id] = filename
                    spec_ids = cast("list[object]", item["spec_ids"])
                    assert isinstance(spec_ids, list) and len(spec_ids) > 0
                    file_cases += 1
        assert file_cases > 0, f"No cases found in {filename}"


def test_generate_vectors_check_passes_and_detects_drift(tmp_path: Path) -> None:
    res = subprocess.run(
        [sys.executable, str(GENERATOR_SCRIPT), "--check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"--check failed:\nstdout={res.stdout}\nstderr={res.stderr}"

    # Negative probe: copy vectors to tmp_path, mutate one file, confirm --check fails without
    # mutating the drifted file.
    for filename in EXPECTED_VECTOR_FILES:
        (tmp_path / filename).write_text(
            (VECTORS_DIR / filename).read_text(encoding="utf-8"),
            encoding="utf-8",
        )
    drifted = tmp_path / "tokens.json"
    mutated_text = drifted.read_text(encoding="utf-8") + "\n"
    drifted.write_text(mutated_text, encoding="utf-8")

    fail = subprocess.run(
        [sys.executable, str(GENERATOR_SCRIPT), "--check", "--output-dir", str(tmp_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert fail.returncode != 0
    assert "DRIFT" in fail.stderr
    assert drifted.read_text(encoding="utf-8") == mutated_text


def test_vectors_tokens() -> None:
    doc = _load_vector_file("tokens.json")

    for case in doc["token_cases"]:
        cid = case["id"]
        inp: str = case["input"]
        exp = case["expected"]
        assert proto._is_valid_token(inp) is exp["valid_token"], cid
        actual_ts = proto._parse_token_timestamp_utc(inp)
        if exp["timestamp_utc"] is None:
            assert actual_ts is None, cid
        else:
            assert actual_ts == pytest.approx(exp["timestamp_utc"], rel=0.0, abs=1e-6), cid

    patterns = (
        ("owner", proto._OWNER_FILE_RE),
        ("stage", proto._STAGE_ENTRY_RE),
        ("retire", proto._RETIRE_ENTRY_RE),
        ("clean", proto._CLEAN_ENTRY_RE),
    )
    for case in doc["filename_cases"]:
        cid = case["id"]
        filename: str = case["filename"]
        matched_kind: str | None = None
        matched_tok: str | None = None
        for kind, pat in patterns:
            m = pat.fullmatch(filename)
            if m is not None:
                assert matched_kind is None, f"{cid}: multiple patterns matched {filename!r}"
                matched_kind = kind
                matched_tok = m.group(1)
        assert matched_kind == case["expected"]["kind"], cid
        assert matched_tok == case["expected"]["token"], cid


def test_vectors_names_and_paths() -> None:
    doc = _load_vector_file("names_and_paths.json")
    # A new family must be wired here, and in the same test of each port.
    assert {key for key, value in doc.items() if isinstance(value, list)} == {
        "text_field_cases",
        "surrogate_codepoint_cases",
        "lock_name_cases",
        "lock_path_cases",
        "win_lock_path_cases",
    }

    for case in doc["text_field_cases"]:
        cid = case["id"]
        inp: str = case["input"]
        exp = case["expected"]
        assert proto._is_text_field(inp, allow_empty=False) is exp["valid_non_empty"], cid
        assert proto._is_text_field(inp, allow_empty=True) is exp["valid_allow_empty"], cid

    for case in doc["surrogate_codepoint_cases"]:
        cid = case["id"]
        s = f"a{chr(case['codepoint'])}b"
        exp = case["expected"]
        assert proto._is_text_field(s, allow_empty=False) is exp["valid_non_empty"], cid
        assert proto._is_text_field(s, allow_empty=True) is exp["valid_allow_empty"], cid
        assert proto._is_valid_lock_name(s) is exp["valid_lock_name"], cid

    for case in doc["lock_name_cases"]:
        cid = case["id"]
        assert proto._is_valid_lock_name(case["input"]) is case["expected"]["valid"], cid

    for case in doc["lock_path_cases"]:
        cid = case["id"]
        try:
            proto._validate_lock_path(case["input"])
            valid = True
        except ValueError:
            valid = False
        assert valid is case["expected"]["valid"], cid

    for case in doc["win_lock_path_cases"]:
        cid = case["id"]
        exp = case["expected"]
        cwd: str = case["cwd"]
        try:
            path = proto._anchor_lock_path(case["input"], cwd=lambda cwd=cwd: cwd, win=True)
        except ValueError:
            assert exp["valid"] is False, cid
        else:
            assert exp["valid"] is True, cid
            assert path == exp["anchored"], cid


def test_validated_windows_path_does_not_depend_on_the_python_version(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    `_validate_lock_path` with the paths of Windows, on any host.

    `pathlib` of Python 3.11 parses each part of a path object again when it makes a path of it,
    and takes `d:` in a later part for the drive. It also loses a server that is followed by two
    separators.
    """
    fake_os = SimpleNamespace(name="nt", fspath=os.fspath, getcwd=lambda: "C:\\work", path=ntpath)
    monkeypatch.setattr(proto, "os", fake_os)
    monkeypatch.setattr(proto, "Path", PureWindowsPath)
    for raw, expected in (
        ("C:\\dir\\..\\d:sub\\app.lock", "C:\\dir\\..\\d:sub\\app.lock"),
        ("..\\c:sub\\app.lock", "C:\\work\\..\\c:sub\\app.lock"),
        ("\\d:\\app.lock", "C:\\d:\\app.lock"),
        ("\\\\?\\Volume{0}\\dir\\app.lock", "\\\\?\\Volume{0}\\dir\\app.lock"),
        ("\\\\server\\\\share\\app.lock", "\\\\server\\share\\app.lock"),
        ("//server//share/dir/app.lock", "\\\\server\\share\\dir\\app.lock"),
        ("\\\\\\server\\share\\app.lock", "\\\\server\\share\\app.lock"),
    ):
        assert str(proto._validate_lock_path(raw)) == expected
    # A repeated separator counts as one. Here that leaves a share, which names no lock.
    for raw in ("\\\\server\\\\app.lock", "\\\\\\server\\app.lock"):
        with pytest.raises(ValueError, match="invalid lock path name"):
            proto._validate_lock_path(raw)


def test_vectors_owner_records() -> None:
    doc = _load_vector_file("owner_records.json")
    assert doc["max_owner_bytes"] == proto._MAX_OWNER_BYTES == 65_536

    for case in doc["cases"]:
        cid = case["id"]
        if "raw_utf8" in case:
            pad = int(case.get("pad_trailing_spaces", 0))
            raw = case["raw_utf8"].encode("utf-8") + (b" " * pad)
        else:
            raw = bytes.fromhex(case["raw_hex"])
        filename_token: str | None = case["filename_token"]
        exp = case["expected"]

        info, detail = proto._parse_owner_record_with_detail(raw, filename_token=filename_token)
        if not exp["valid"]:
            assert info is None, cid
            assert (
                detail.startswith(proto._UNSUPPORTED_FORMAT_DETAIL) is exp["unsupported_format"]
            ), cid
        else:
            assert info is not None, f"{cid}: unexpected rejection detail={detail!r}"
            assert info["format"] == exp["format"], cid
            assert info["token"] == exp["token"], cid
            owner = cast("dict[str, object]", info["owner"])
            exp_owner = exp["owner"]
            assert owner["host"] == exp_owner["host"], cid
            assert owner["pid"] == exp_owner["pid"], cid
            assert owner["machine_id"] == exp_owner["machine_id"], cid
            assert owner["boot_id"] == exp_owner["boot_id"], cid
            assert owner["pidns"] == exp_owner["pidns"], cid
            assert owner["timens"] == exp_owner["timens"], cid
            assert owner["start_ticks"] == _parse_optional_u64_str(exp_owner["start_ticks_str"]), (
                cid
            )
            assert owner["create_time"] == exp_owner["create_time"], cid


def test_vectors_hmac_machine_id() -> None:
    doc = _load_vector_file("hmac_machine_id.json")
    assert doc["hmac_message"].encode("ascii") == proto._MACHINE_ID_HMAC_MESSAGE
    assert doc["hex_chars"] == proto._MACHINE_ID_HEX_CHARS

    for case in doc["hmac_cases"]:
        cid = case["id"]
        raw = (
            case["input_utf8"].encode("utf-8")
            if "input_utf8" in case
            else bytes.fromhex(case["input_hex"])
        )
        assert proto._hash_machine_id(raw) == case["expected"]["machine_id"], cid

    for case in doc["linux_cases"]:
        cid = case["id"]
        norm = proto._normalize_linux_machine_id(case["raw_utf8"].encode("utf-8"))
        exp = case["expected"]
        if exp["normalized_utf8"] is None:
            assert norm is None, cid
            assert exp["machine_id"] is None, cid
        else:
            assert norm is not None, cid
            assert norm == exp["normalized_utf8"].encode("ascii"), cid
            assert proto._hash_machine_id(norm) == exp["machine_id"], cid

    for case in doc["macos_cases"]:
        cid = case["id"]
        formatted = proto._format_macos_machine_id(bytes.fromhex(case["uuid_hex"]))
        exp = case["expected"]
        if exp["formatted_utf8"] is None:
            assert formatted is None, cid
            assert exp["machine_id"] is None, cid
        else:
            assert formatted is not None, cid
            assert formatted == exp["formatted_utf8"].encode("ascii"), cid
            assert proto._hash_machine_id(formatted) == exp["machine_id"], cid

    for case in doc["windows_cases"]:
        cid = case["id"]
        norm = proto._normalize_windows_machine_id(case["raw_utf8"])
        exp = case["expected"]
        if exp["normalized_utf8"] is None:
            assert norm is None, cid
            assert exp["machine_id"] is None, cid
        else:
            assert norm is not None, cid
            assert norm == exp["normalized_utf8"].encode("utf-8"), cid
            assert proto._hash_machine_id(norm) == exp["machine_id"], cid


def test_vectors_proc_and_mountinfo() -> None:
    doc = _load_vector_file("proc_and_mountinfo.json")

    for case in doc["nstgid_cases"]:
        assert proto._nstgid_names_only(case["status"], case["pid"]) is case["expected"], case["id"]

    for case in doc["btime_cases"]:
        assert proto._parse_linux_btime(case["proc_stat"]) == case["expected"], case["id"]

    for case in doc["proc_stat_cases"]:
        cid = case["id"]
        actual = proto._parse_linux_proc_stat(
            case["raw"],
            clk_tck=case["clk_tck"],
            boot_time_s=case["boot_time_s"],
        )
        exp = case["expected"]
        if exp is None:
            assert actual is None, cid
        else:
            assert actual is not None, cid
            alive, ct, ticks = actual
            assert alive is exp["alive"], cid
            if exp["create_time"] is None:
                assert ct is None, cid
            else:
                assert ct == pytest.approx(exp["create_time"], rel=0.0, abs=1e-9), cid
            assert ticks == _parse_optional_u64_str(exp["start_ticks_str"]), cid

    for case in doc["mountinfo_unescape_cases"]:
        assert proto._unescape_mountinfo_path(case["raw"]) == case["expected"], case["id"]

    for case in doc["mountinfo_covers_cases"]:
        assert (
            proto._mountinfo_covers_path(case["mountinfo"], case["target_posix"])
            is case["expected"]
        ), case["id"]

    for case in doc["fdinfo_mnt_id_cases"]:
        assert proto._parse_linux_fdinfo_mnt_id(case["fdinfo"]) == case["expected"], case["id"]

    for case in doc["mountinfo_fstype_cases"]:
        assert (
            proto._parse_linux_mountinfo_fstype(case["mountinfo"], case["mount_id"])
            == case["expected"]
        ), case["id"]

    for case in doc["win_drive_root_cases"]:
        assert proto._win_drive_root(case["path"]) == case["expected"], case["id"]

    for case in doc["linux_local_fs_cases"]:
        assert proto._is_linux_local_fs(case["fs_magic"], case["fstype"]) is case["expected"], case[
            "id"
        ]

    for case in doc["macos_local_fs_cases"]:
        assert (
            proto._is_macos_local_fs(case["f_flags"], case["raw_fstype_utf8"].encode("ascii"))
            is case["expected"]
        ), case["id"]

    for case in doc["windows_local_fs_cases"]:
        assert (
            proto._is_windows_local_fs(case["drive_root"], case["drive_type"]) is case["expected"]
        ), case["id"]


def test_vectors_liveness_rule6() -> None:
    doc = _load_vector_file("liveness_rule6.json")

    for case in doc["boot_id_cases"]:
        assert proto._boot_ids_match(case["recorded"], case["current"]) is case["expected"], case[
            "id"
        ]

    for case in doc["exact_boot_id_cases"]:
        platform = cast("proto._PlatformOS", case["platform"])
        assert proto._is_exact_boot_id_for_os(case["value"], platform) is case["expected"], case[
            "id"
        ]

    for case in doc["stage1_scope_cases"]:
        cid = case["id"]
        raw_owner = dict(case["owner"])
        ticks_str = cast("str | None", raw_owner.pop("start_ticks_str"))
        raw_owner["start_ticks"] = _parse_optional_u64_str(ticks_str)
        loc = case["local"]
        local = proto._LocalLivenessScope(
            platform=cast("proto._PlatformOS", loc["platform"]),
            host=loc["host"],
            machine_id=loc["machine_id"],
            pidns=loc["pidns"],
            boot_id=loc["boot_id"],
            timens=loc["timens"],
        )
        decision = proto._evaluate_liveness_scope(raw_owner, local, token_utc=case["token_utc"])
        assert decision.action == case["expected"]["action"], cid
        assert decision.need_create_time is case["expected"]["need_create_time"], cid

    for case in doc["stage2a_earlier_boot_cases"]:
        cid = case["id"]
        verdict = proto._evaluate_earlier_boot(
            is_verified_local_fs=case["is_verified_local_fs"],
            boot_time_utc=case["boot_time_utc"],
            token_utc=case["token_utc"],
        )
        assert verdict == case["expected"], cid

    for case in doc["stage2b_pid_probe_cases"]:
        cid = case["id"]
        out = case["outcome"]
        outcome = proto._PidProbeOutcome(
            state=cast('Literal["alive", "dead", "unknown"]', out["state"]),
            actual_create_time=out["actual_create_time"],
            actual_start_ticks=_parse_optional_u64_str(out["actual_start_ticks_str"]),
        )
        verdict = proto._evaluate_pid_probe(
            cast("proto._PlatformOS", case["platform"]),
            outcome,
            expected_create_time=case["expected_create_time"],
            expected_start_ticks=_parse_optional_u64_str(case["expected_start_ticks_str"]),
        )
        assert verdict == case["expected_verdict"], cid
