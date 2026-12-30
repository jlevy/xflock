"""Legacy `f01` clean-cutover refusal tests (replaces v0.1.0 compatibility fixtures).

`xflock` v0.3.0 (`f02`) intentionally carries no legacy `f01` reader or mixed-version
compatibility, and MUST refuse any pre-existing `f01` lock directory or `f01` owner record
loudly and fail-closed without modifying it on disk.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
PYTHON_SRC = REPO_ROOT / "python" / "src"
if str(PYTHON_SRC) not in sys.path:
    sys.path.insert(0, str(PYTHON_SRC))

import xflock  # noqa: E402
from xflock import _protocol as proto  # noqa: E402


def _f01_record_bytes(token: str) -> bytes:
    payload = {
        "xflock": "f01",
        "token": token,
        "host": "legacy-v010-peer.example",
        "pid": 4242,
        "machine_id": None,
        "boot_id": None,
        "pidns": None,
        "timens": None,
        "start": None,
    }
    return (json.dumps(payload, separators=(",", ":")) + "\n").encode("ascii")


def test_f01_owner_record_rejected_as_unsupported_format() -> None:
    tok = proto._new_lock_token()
    rec, detail = proto._parse_owner_record_with_detail(
        _f01_record_bytes(tok), filename=proto._owner_filename(tok), filename_token=tok
    )
    assert rec is None
    assert detail == "unsupported lock format: f01"


def test_f01_lock_directory_refused_fail_closed_without_mutation(tmp_path: Path) -> None:
    lock_path = tmp_path / "app.lock"
    lock_path.mkdir()
    tok = proto._new_lock_token()
    owner_file = lock_path / f"owner-{tok}.json"
    raw = _f01_record_bytes(tok)
    owner_file.write_bytes(raw)

    # Acquire fails fast with InvalidLockContainerError(reason="legacy_f01_lock").
    with pytest.raises(xflock.InvalidLockContainerError) as acq_exc:
        xflock.acquire_xflock(lock_path, timeout=0.0, fsync=False)
    assert acq_exc.value.reason == "legacy_f01_lock"
    assert acq_exc.value.record_token == tok
    assert not (lock_path / ".xflock-f02").exists()
    assert owner_file.read_bytes() == raw

    # Inspect reports invalid(legacy_f01_lock) with record_token and release_command() == None.
    info = xflock.inspect_xflock(lock_path)
    assert info.status == "invalid"
    assert info.invalid_reason == "legacy_f01_lock"
    assert info.record_token == tok
    assert info.owner is None
    assert info.release_command() is None

    # Clean refuses with legacy_f01_lock and leaves the directory untouched.
    with pytest.raises(xflock.InvalidLockContainerError) as cln_exc:
        xflock.clean_xflock(lock_path)
    assert cln_exc.value.reason == "legacy_f01_lock"
    assert cln_exc.value.record_token == tok
    assert owner_file.read_bytes() == raw


def test_f01_dotfile_lock_with_v010_sidecar_refused_untouched(tmp_path: Path) -> None:
    lock_path = tmp_path / ".app.lock"
    v010_sidecar = tmp_path / "..app.lock.locktmp"
    lock_path.mkdir()
    v010_sidecar.mkdir()
    tok = proto._new_lock_token()
    owner_file = lock_path / f"owner-{tok}.json"
    raw = _f01_record_bytes(tok)
    owner_file.write_bytes(raw)

    with pytest.raises(xflock.InvalidLockContainerError) as exc_info:
        xflock.acquire_xflock(lock_path, timeout=0.0, fsync=False)
    assert exc_info.value.reason == "legacy_f01_lock"
    assert exc_info.value.record_token == tok
    assert owner_file.read_bytes() == raw
    assert v010_sidecar.is_dir()
    assert not (lock_path / ".xflock-f02").exists()
