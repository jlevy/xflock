"""Frozen v0.1.0 wire-compatibility regression tests (xf-5dn3).

Verifies that current xflock implementations keep reading every v0.1.0 `f01` owner record,
matching v0.1.0 tokens and `machine_id` digests, accepting every v0.1.0 valid lock name
for exact-token recovery, and contending/releasing cleanly alongside v0.1.0 dotfile
sidecars (`..<name>.locktmp/`).
"""

from __future__ import annotations

import json
import os
import sys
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


def test_v010_dotfile_lock_interoperates_with_current_version(tmp_path: Path) -> None:
    """A dotfile lock staged under v0.1.0's `..app.lock.locktmp/` layout can be contended
    against and exact-token-released by the current version."""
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
    (stage / f"owner-{token}.json").write_text(
        json.dumps(owner_payload, separators=(",", ":")) + "\n", encoding="utf-8"
    )
    os.rename(stage, lock_path)

    info = xflock.inspect_xflock(lock_path)
    assert info.status == "locked"
    assert info.holder_state == "unknown"
    assert info.token == token
    assert info.owner is not None and info.owner.host == "remote-v010-peer.example"

    with pytest.raises(xflock.LockTimeoutError) as exc_info:
        xflock.acquire_xflock(lock_path, timeout=0)
    assert exc_info.value.holder_token == token
    assert exc_info.value.holder_state == "unknown"

    assert xflock.release_xflock(lock_path, token=token) is True
    assert not lock_path.exists()

    # Re-acquiring succeeds cleanly and does not disturb the v0.1.0 sidecar directory.
    with xflock.xflock(lock_path, timeout=0) as lease:
        assert lease.lock_path == lock_path
    assert v010_sidecar.is_dir()
