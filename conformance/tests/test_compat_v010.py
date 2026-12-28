"""Frozen v0.1.0 wire-compatibility regression tests (xf-5dn3).

Verifies that current xflock implementations keep reading every v0.1.0 `f01` owner record,
matching v0.1.0 tokens and `machine_id` digests, and accepting every v0.1.0 valid lock name.

The one intended break is the layout of the lock directory (`XF-LAY-06`): v0.1.0 published its
record directly in `<lock>/` and staged in a sibling directory (`..<name>.locktmp/` for a dotfile
lock). The current version refuses such a lock at once instead of sharing it.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
PYTHON_SRC = REPO_ROOT / "python" / "src"
if str(PYTHON_SRC) not in sys.path:
    sys.path.insert(0, str(PYTHON_SRC))

import xflock  # noqa: E402
from xflock import _protocol as proto  # noqa: E402

COMPAT_V010_DIR = REPO_ROOT / "conformance" / "compat" / "v0.1.0"
_OWNER_FIELDS = ("host", "pid", "machine_id", "boot_id", "pidns", "timens", "start")


def _load(name: str) -> dict[str, Any]:
    return json.loads((COMPAT_V010_DIR / name).read_text(encoding="utf-8"))


def test_v010_owner_records_still_parse_identically() -> None:
    data = _load("owner_records.json")
    default_token: str = data["filename_token"]
    cases: list[dict[str, Any]] = data["cases"]
    assert len(cases) > 0
    for case in cases:
        raw = bytes.fromhex(case["raw_hex"]) if "raw_hex" in case else case["raw"].encode("utf-8")
        fn_token: str = case.get("filename_token", default_token)
        filename = proto._owner_filename(fn_token)
        expected = case["expected"]
        rec, detail = proto._parse_owner_record_with_detail(
            raw, filename=filename, filename_token=fn_token
        )
        if expected["valid"]:
            assert rec is not None, f"{case['id']}: unexpectedly rejected ({detail})"
            for field in _OWNER_FIELDS:
                assert rec[field] == expected[field], f"{case['id']}.{field}: drift"
        else:
            assert rec is None, f"{case['id']}: unexpectedly accepted"
            if expected.get("unsupported_format"):
                assert detail.startswith("unsupported lock format:"), f"{case['id']}: {detail}"


def test_v010_tokens_and_hmac_still_match() -> None:
    tokens = _load("tokens.json")
    for case in tokens["token_cases"]:
        assert proto._is_valid_token(case["input"]) is case["expected"]["valid_token"], case["id"]
        ts = proto._parse_token_timestamp_utc(case["input"])
        assert ts == case["expected"]["timestamp_utc"], case["id"]

    hmac_data = _load("hmac_machine_id.json")
    for case in hmac_data["hmac_cases"]:
        raw_key = (
            bytes.fromhex(case["input_hex"])
            if "input_hex" in case
            else case["input_utf8"].encode("utf-8")
        )
        actual = proto._hash_machine_id(raw_key)
        assert actual == case["expected"]["machine_id"], case["id"]


def test_v010_valid_lock_names_remain_valid_for_recovery() -> None:
    data = _load("names_and_paths.json")
    for case in data["lock_name_cases"]:
        if case["expected"]["valid"]:
            assert proto._is_valid_lock_name(case["input"]) is True, (
                f"v0.1.0 valid lock name {case['input']!r} ({case['id']}) was rejected"
            )


def test_v010_lock_layout_is_the_one_intended_break(tmp_path: Path) -> None:
    """
    A dotfile lock that v0.1.0 holds, staged in its `..app.lock.locktmp/` and published as
    `.app.lock/owner-<token>.json`, is not shared: the current version fails at once, whatever
    the timeout, and inspection reports it invalid. Nothing of it changes.

    The message names the sibling directory as xflock 0.2 names it (`.app.lock.locktmp`); the
    one of v0.1.0 is left alone too.
    """
    lock_path = tmp_path / ".app.lock"
    v010_sidecar = tmp_path / "..app.lock.locktmp"
    v010_sidecar.mkdir()

    token = proto._new_lock_token()
    stage = v010_sidecar / f"stage-{token}"
    stage.mkdir()
    owner_payload = {
        "xflock": "f01",
        "token": token,
        "host": "remote-v010-peer.example",
        "pid": 4242,
        "machine_id": None,
        "boot_id": None,
        "pidns": None,
        "timens": None,
        "start": None,
    }
    record = json.dumps(owner_payload, separators=(",", ":")) + "\n"
    (stage / f"owner-{token}.json").write_text(record, encoding="utf-8")
    os.rename(stage, lock_path)

    # The record of v0.1.0 is still a valid `f01` record: only where it is has changed.
    rec, detail = proto._parse_owner_record_with_detail(
        record.encode("utf-8"), filename=f"owner-{token}.json", filename_token=token
    )
    assert rec is not None, detail
    assert rec["host"] == "remote-v010-peer.example"

    message = (
        f"lock {lock_path} is held by xflock 0.2 or earlier ({lock_path / f'owner-{token}.json'} "
        "names its process), and this version cannot share a lock with it: stop every program that "
        f"uses xflock 0.2 or earlier on this lock, delete {lock_path} and, if present, "
        f"{tmp_path / '.app.lock.locktmp'}, upgrade those programs to xflock 0.3 or later, and "
        "run this again"
    )
    info = xflock.inspect_xflock(lock_path)
    assert info.status == "invalid"
    assert info.invalid_reason == "unsupported_format"
    assert info.detail == message

    started = time.monotonic()
    with pytest.raises(xflock.XfLockError) as exc_info:
        xflock.acquire_xflock(lock_path, timeout=10, reclaim_dead=True)
    assert time.monotonic() - started < 5
    assert type(exc_info.value) is xflock.XfLockError
    assert str(exc_info.value) == message

    assert sorted(os.listdir(tmp_path)) == ["..app.lock.locktmp", ".app.lock"]
    assert os.listdir(lock_path) == [f"owner-{token}.json"]
    assert os.listdir(v010_sidecar) == []
