"""
Thin black-box conformance CLI adapter for the Python `xflock` package.

Imports ONLY `xflock`'s public API (`xflock`, `acquire_xflock`, `release_xflock`,
`inspect_xflock`, `is_valid_lock_name`, `XfLockError`, `LockTimeoutError`,
`LockLostError`, `ForeignEntriesLeftoverError`, `LockWrongProcessError`, `XfLock`,
`__version__`) — never private `_protocol`, `_fs`, `_liveness`, or `locking` symbols —
so executing this script from an isolated venv containing the built wheel exercises
the real packaged artifact.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

import xflock
from xflock import (
    ForeignEntriesLeftoverError,
    InvalidLockContainerError,
    LockLostError,
    LockTimeoutError,
    LockWrongProcessError,
    XfLock,
    XfLockError,
    acquire_xflock,
    clean_xflock,
    inspect_xflock,
    is_valid_lock_name,
    release_xflock,
)

_BASE36_CHARS = "0123456789abcdefghijklmnopqrstuvwxyz"


class _BodyError(RuntimeError):
    """Sentinel exception raised by built-in or external `with-lock` bodies."""


def _emit(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, sort_keys=True) + "\n")
    sys.stdout.flush()


def _parse_bool(raw: str) -> bool:
    low = raw.strip().lower()
    if low in {"true", "1", "yes"}:
        return True
    if low in {"false", "0", "no"}:
        return False
    raise argparse.ArgumentTypeError(f"invalid boolean value: {raw!r}")


def _random_base36(bits: int = 96) -> str:
    n = secrets.randbits(bits)
    if n == 0:
        return "0"
    digits: list[str] = []
    while n > 0:
        n, rem = divmod(n, 36)
        digits.append(_BASE36_CHARS[rem])
    return "".join(reversed(digits))


def _error_kind(exc: BaseException) -> str:
    if isinstance(exc, LockTimeoutError):
        return "timeout"
    if isinstance(exc, LockLostError):
        return "lost"
    if isinstance(exc, ForeignEntriesLeftoverError):
        return "foreign_entries_leftover"
    if isinstance(exc, InvalidLockContainerError):
        return "invalid_container"
    if isinstance(exc, LockWrongProcessError):
        return "wrong_process"
    if isinstance(exc, _BodyError):
        return "body_error"
    if isinstance(exc, ValueError):
        return "invalid_input"
    if isinstance(exc, NotADirectoryError):
        return "not_a_directory"
    if isinstance(exc, FileNotFoundError):
        return "parent_not_found"
    if isinstance(exc, OSError):
        return "io_error"
    return "io_error"


def _error_payload(exc: BaseException) -> dict[str, Any]:
    holder_state: str | None = None
    holder_token: str | None = None
    if isinstance(exc, LockTimeoutError):
        holder_state = exc.holder_state
        holder_token = exc.holder_token
    payload: dict[str, Any] = {
        "ok": False,
        "error_kind": _error_kind(exc),
        "holder_state": holder_state,
        "holder_token": holder_token,
        "message": str(exc),
    }
    if isinstance(exc, ForeignEntriesLeftoverError):
        payload["token"] = exc.token
        payload["foreign_entries"] = list(exc.entries)
    elif isinstance(exc, InvalidLockContainerError):
        payload["invalid_reason"] = exc.reason
        payload["record_token"] = exc.record_token
        payload["foreign_entries"] = list(exc.entries)
    return payload


def _apply_umask(raw_umask: str | None) -> int | None:
    if raw_umask is None or os.name != "posix":
        return None
    return os.umask(int(raw_umask, 8))


def _restore_umask(old_umask: int | None) -> None:
    if old_umask is not None and os.name == "posix":
        os.umask(old_umask)


def _cmd_meta(_args: argparse.Namespace) -> int:
    artifact = str(Path(xflock.__file__).resolve())
    _emit(
        {
            "surface": "python",
            "version": xflock.__version__,
            "artifact": artifact,
            "pid": os.getpid(),
            "capabilities": {
                "fork": hasattr(os, "fork"),
                "fifo": hasattr(os, "mkfifo"),
                "posix_mode": os.name == "posix",
            },
        }
    )
    return 0


def _cmd_identity(args: argparse.Namespace) -> int:
    target_dir = Path(args.path)
    target_dir.mkdir(parents=True, exist_ok=True)
    probe_id = _random_base36(48)
    probe_lock = target_dir / f"xflock-id-{probe_id}.lock"
    lease = acquire_xflock(probe_lock, timeout=5.0, fsync=False)
    try:
        owner_file = probe_lock / "held" / f"owner-{lease.token}.json"
        record: dict[str, Any] = json.loads(owner_file.read_text(encoding="utf-8"))
        owner: dict[str, Any] = record
    finally:
        lease.release()
        clean_xflock(probe_lock)

    # Determine `is_verified_local_fs` purely behaviorally using ONLY public
    # `acquire_xflock(reclaim_dead=True)` against a synthetic earlier-boot lock. On a Linux SMB
    # mount, nobody looks at the holder, and the state is "contended".
    synth_lock = target_dir / f"xflock-localprobe-{probe_id}.lock"
    # Year-2000 UTC timestamp is >120 s before any current machine's boot time.
    synth_token = f"20000101T000000Z-000000-{_random_base36(64)}"
    own_boot = str(owner.get("boot_id") or "").lower()
    synth_boot = str(uuid.uuid4())
    while synth_boot.lower() == own_boot:
        synth_boot = str(uuid.uuid4())

    synth_record = owner | {
        "token": synth_token,
        "pid": os.getpid(),
        "boot_id": synth_boot,
        "start": None,
    }
    is_verified_local_fs = False
    try:
        synth_lock.mkdir()
        (synth_lock / ".xflock-f02").write_bytes(b"")
        (synth_lock / "held").mkdir()
        (synth_lock / "held" / f"owner-{synth_token}.json").write_text(
            json.dumps(synth_record), encoding="utf-8"
        )
        try:
            reclaimed = acquire_xflock(synth_lock, timeout=0.0, reclaim_dead=True, fsync=False)
        except LockTimeoutError as exc:
            if exc.holder_state not in ("unknown", "contended"):
                raise RuntimeError(
                    f"unexpected holder_state during behavioral local-FS probe: {exc.holder_state!r}"
                ) from exc
            is_verified_local_fs = False
        else:
            is_verified_local_fs = True
            reclaimed.release()
    finally:
        if synth_lock.exists():
            shutil.rmtree(synth_lock, ignore_errors=True)

    _emit({"owner": owner, "is_verified_local_fs": is_verified_local_fs})
    return 0


def _cmd_acquire(args: argparse.Namespace) -> int:
    old_umask = _apply_umask(args.umask)
    lease: XfLock | None = None
    try:
        lease = acquire_xflock(
            args.lock,
            timeout=args.timeout,
            poll_interval=args.poll_interval,
            reclaim_dead=args.reclaim_dead,
            make_parents=args.make_parents,
            fsync=args.fsync,
        )
        released = lease.release() if args.release_after else False
        _emit({"ok": True, "token": lease.token, "released": released})
        return 0
    except (XfLockError, ValueError, OSError) as exc:
        payload = _error_payload(exc)
        if lease is not None:
            payload["token"] = lease.token
            payload["released"] = lease.released
        _emit(payload)
        return 1
    finally:
        _restore_umask(old_umask)


def _cmd_hold(args: argparse.Namespace) -> int:
    old_umask = _apply_umask(args.umask)
    try:
        lease = acquire_xflock(
            args.lock,
            timeout=args.timeout,
            poll_interval=args.poll_interval,
            reclaim_dead=args.reclaim_dead,
            make_parents=args.make_parents,
            fsync=args.fsync,
        )
    except (XfLockError, ValueError, OSError) as exc:
        _emit(_error_payload(exc))
        return 1
    finally:
        _restore_umask(old_umask)

    _emit({"event": "acquired", "token": lease.token, "pid": os.getpid()})

    for raw_line in sys.stdin:
        cmd = raw_line.strip()
        if not cmd:
            continue
        if cmd == "release":
            try:
                released = lease.release()
            except (XfLockError, ValueError, OSError, RuntimeError) as exc:
                payload = _error_payload(exc)
                payload["event"] = "released"
                payload["released"] = lease.released
                _emit(payload)
                return 1
            _emit({"event": "released", "ok": True, "released": released})
            return 0
        if cmd == "try-release":
            try:
                released = lease.release()
            except (XfLockError, ValueError, OSError, RuntimeError) as exc:
                payload = _error_payload(exc)
                payload["event"] = "try_released"
                payload["handle_released"] = lease.released
                _emit(payload)
            else:
                _emit(
                    {
                        "event": "try_released",
                        "ok": True,
                        "released": released,
                        "handle_released": lease.released,
                    }
                )
            continue
        if cmd == "acquire-nested":
            try:
                nested = acquire_xflock(lease.lock_path, timeout=0.05, poll_interval=0.01)
            except (XfLockError, ValueError, OSError) as exc:
                payload = _error_payload(exc)
                payload["event"] = "acquire_nested"
                _emit(payload)
            else:
                nested.release()
                _emit({"event": "acquire_nested", "ok": True, "token": nested.token})
            continue
        if cmd == "exit":
            return 0
    return 0


def _cmd_release(args: argparse.Namespace) -> int:
    try:
        released = release_xflock(args.lock, token=args.token)
        _emit({"ok": True, "released": released})
        return 0
    except (XfLockError, ValueError, OSError) as exc:
        _emit(_error_payload(exc))
        return 1


def _cmd_inspect(args: argparse.Namespace) -> int:
    try:
        info = inspect_xflock(args.lock)
    except (XfLockError, ValueError, OSError) as exc:
        _emit(_error_payload(exc))
        return 1
    owner_payload: dict[str, Any] | None = None
    if info.owner is not None:
        owner_payload = {
            "format": info.owner.format,
            "token": info.owner.token,
            "host": info.owner.host,
            "pid": info.owner.pid,
            "machine_id": info.owner.machine_id,
            "boot_id": info.owner.boot_id,
            "pidns": info.owner.pidns,
            "timens": info.owner.timens,
            "start": info.owner.start,
        }
    _emit(
        {
            "ok": True,
            "status": info.status,
            "holder_state": info.holder_state,
            "invalid_reason": info.invalid_reason,
            "token": info.token,
            "record_token": info.record_token,
            "owner": owner_payload,
            "foreign_entries": list(info.foreign_entries),
            "detail": info.detail,
        }
    )
    return 0


def _cmd_clean(args: argparse.Namespace) -> int:
    try:
        cleaned = clean_xflock(args.lock)
        _emit({"ok": True, "cleaned": cleaned})
        return 0
    except (XfLockError, ValueError, OSError) as exc:
        _emit(_error_payload(exc))
        return 1


def _cmd_validate_name(args: argparse.Namespace) -> int:
    _emit({"ok": True, "valid": is_valid_lock_name(args.name)})
    return 0


def _run_with_lock_body(
    lk: XfLock, body: str | None, cmd: list[str], extra: dict[str, Any]
) -> None:
    if cmd:
        env = dict(os.environ)
        env["XFLOCK_LOCK_PATH"] = str(lk.lock_path)
        env["XFLOCK_TOKEN"] = lk.token
        proc = subprocess.run(cmd, env=env, check=False)
        extra["cmd_exit_code"] = proc.returncode
        if proc.returncode != 0:
            raise _BodyError(f"body command exited with status {proc.returncode}")
        return

    mode = body or "ok"
    if mode == "ok":
        return
    if mode == "raise":
        raise _BodyError("body failed")
    if mode == "early-release":
        extra["first_release"] = lk.release()
        extra["second_release"] = lk.release()
        return
    if mode == "early-release-then-raise":
        extra["first_release"] = lk.release()
        raise _BodyError("body failed")
    if mode == "external-steal":
        extra["stolen"] = release_xflock(lk.lock_path, token=lk.token)
        return
    if mode == "external-steal-then-raise":
        extra["stolen"] = release_xflock(lk.lock_path, token=lk.token)
        raise _BodyError("body failed")
    if mode == "early-release-after-steal":
        extra["stolen"] = release_xflock(lk.lock_path, token=lk.token)
        extra["early_release"] = lk.release()
        return
    if mode == "unlink-owner":
        (lk.lock_path / "held" / f"owner-{lk.token}.json").unlink()
        return
    if mode == "corrupt-owner":
        (lk.lock_path / "held" / f"owner-{lk.token}.json").write_text("{corrupt", encoding="utf-8")
        return
    if mode.startswith("add-foreign:"):
        foreign_name = mode.split(":", 1)[1]
        (lk.lock_path / "held" / foreign_name).write_bytes(b"junk")
        return
    raise ValueError(f"unknown --body mode: {mode!r}")


def _cmd_with_lock(args: argparse.Namespace) -> int:
    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    old_umask = _apply_umask(args.umask)
    extra: dict[str, Any] = {}
    held_ref: list[XfLock] = []
    try:
        with xflock.xflock(
            args.lock,
            timeout=args.timeout,
            poll_interval=args.poll_interval,
            reclaim_dead=args.reclaim_dead,
            make_parents=args.make_parents,
            fsync=args.fsync,
        ) as lk:
            held_ref.append(lk)
            _run_with_lock_body(lk, args.body, cmd, extra)
    except LockLostError as exc:
        payload = _error_payload(exc)
        payload["lock_lost"] = True
        payload["token"] = exc.token
        payload["released"] = held_ref[0].released if held_ref else False
        payload.update(extra)
        _emit(payload)
        return 1
    except _BodyError as exc:
        payload = _error_payload(exc)
        payload["lock_lost"] = False
        payload["released"] = held_ref[0].released if held_ref else False
        payload.update(extra)
        _emit(payload)
        return 1
    except (XfLockError, ValueError, OSError) as exc:
        payload = _error_payload(exc)
        payload["lock_lost"] = False
        if held_ref:
            payload["released"] = held_ref[0].released
            payload["token"] = held_ref[0].token
        payload.update(extra)
        _emit(payload)
        return 1
    finally:
        _restore_umask(old_umask)

    payload = {
        "ok": True,
        "lock_lost": False,
        "released": held_ref[0].released if held_ref else True,
        **extra,
    }
    _emit(payload)
    return 0


def _cmd_broken_hold(_args: argparse.Namespace) -> int:
    _emit({"event": "acquired", "token": "broken", "pid": os.getpid()})
    for raw_line in sys.stdin:
        if raw_line.strip() == "release":
            _emit({"event": "released", "released": True})
            return 0
    return 0


def _add_lock_opts(sub: argparse.ArgumentParser, *, default_timeout: float) -> None:
    sub.add_argument("--lock", required=True, help="Target lock path.")
    sub.add_argument("--timeout", type=float, default=default_timeout)
    sub.add_argument("--poll-interval", type=float, default=0.05)
    sub.add_argument("--reclaim-dead", type=_parse_bool, default=True)
    sub.add_argument("--make-parents", type=_parse_bool, default=False)
    sub.add_argument("--fsync", type=_parse_bool, default=True)
    sub.add_argument("--umask", default=None, help="Optional octal umask (POSIX only).")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="xflock Python black-box conformance driver.")
    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    meta = subparsers.add_parser("meta", help="Print surface provenance and capabilities.")
    meta.set_defaults(func=_cmd_meta)

    ident = subparsers.add_parser("identity", help="Report live owner identity and local-FS probe.")
    ident.add_argument("--path", required=True, help="Directory on target filesystem.")
    ident.set_defaults(func=_cmd_identity)

    acq = subparsers.add_parser("acquire", help="Acquire lock (and optionally release).")
    _add_lock_opts(acq, default_timeout=0.0)
    acq.add_argument("--release-after", type=_parse_bool, default=False)
    acq.set_defaults(func=_cmd_acquire)

    hold = subparsers.add_parser("hold", help="Acquire and hold lock until stdin command/SIGKILL.")
    _add_lock_opts(hold, default_timeout=30.0)
    hold.set_defaults(func=_cmd_hold)

    rel = subparsers.add_parser("release", help="Operator release by token.")
    rel.add_argument("--lock", required=True)
    rel.add_argument("--token", required=True)
    rel.set_defaults(func=_cmd_release)

    insp = subparsers.add_parser("inspect", help="Read-only lock inspection.")
    insp.add_argument("--lock", required=True)
    insp.set_defaults(func=_cmd_inspect)

    cln = subparsers.add_parser("clean", help="Offline removal of an unused f02 lock container.")
    cln.add_argument("--lock", required=True)
    cln.set_defaults(func=_cmd_clean)

    vname = subparsers.add_parser("validate-name", help="Validate a single lock filename.")
    vname.add_argument("--name", required=True)
    vname.set_defaults(func=_cmd_validate_name)

    wl = subparsers.add_parser("with-lock", help="Run scoped context-manager lock.")
    _add_lock_opts(wl, default_timeout=0.5)
    wl.add_argument("--body", default=None, help="Built-in body mode.")
    wl.add_argument("cmd", nargs=argparse.REMAINDER, help="Optional command after `--`.")
    wl.set_defaults(func=_cmd_with_lock)

    bh = subparsers.add_parser("broken-hold", help="Deliberate no-op lock for negative probes.")
    _add_lock_opts(bh, default_timeout=30.0)
    bh.set_defaults(func=_cmd_broken_hold)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
