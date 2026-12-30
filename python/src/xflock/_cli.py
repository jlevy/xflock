"""
Zero-dependency standalone CLI for `xflock` (`xflock run`, `xflock inspect`, `xflock release`,
`xflock clean`).

Layer 4 module sitting strictly above `xflock.locking` (Layer 3) and `xflock._protocol`
(Layer 0). Uses Python stdlib only.
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any, NoReturn

import xflock._protocol as _protocol
import xflock.locking as _locking

SCHEMA_VERSION = "xflock-cli/v1"

EXIT_OK = 0
EXIT_NOT_HELD = 1
EXIT_USAGE = 64
EXIT_FOREIGN_ENTRIES = 73
EXIT_IO = 74
EXIT_TIMEOUT = 75
EXIT_LOCK_LOST = 76
EXIT_NOT_EXECUTABLE = 126
EXIT_NOT_FOUND = 127

_DECIMAL_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)?$")
_UINT_RE = re.compile(r"^[0-9]+$")
_TEXT_FOREIGN_DISPLAY_LIMIT = 10

# ASCII control chars, C1 controls, Unicode line/paragraph separators, and bidi controls.
_CONTROL_CHAR_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]"
)

_POSIX_MANAGED_SIGNALS: tuple[int, ...] = tuple(
    getattr(signal, name)
    for name in ("SIGTERM", "SIGHUP", "SIGINT", "SIGQUIT", "SIGUSR1", "SIGUSR2")
    if hasattr(signal, name)
)
_TTY_GROUP_SIGNALS: frozenset[int] = frozenset(
    getattr(signal, name) for name in ("SIGINT", "SIGQUIT") if hasattr(signal, name)
)


class _CliUsageError(Exception):
    """Raised on CLI usage or input validation errors (mapped to exit 64)."""


class _CliInterrupted(BaseException):
    """One-shot BaseException interrupting `acquire_xflock()` so rollback runs cleanly."""

    signum: int

    def __init__(self, signum: int) -> None:
        super().__init__(f"interrupted by signal {signum}")
        self.signum = signum


@dataclass
class _RunSignalState:
    phase: str = "acquiring"
    interrupted_sig: int | None = None
    lease: _locking.XfLock | None = None
    child_proc: subprocess.Popen[bytes] | None = None
    pending_forward: list[int] = field(default_factory=list)


class _Exit64ArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that reports usage errors via `_CliUsageError` (exit 64)."""

    def error(self, message: str) -> NoReturn:
        raise _CliUsageError(message)

    def print_help(self, file: Any = None) -> None:
        if file is not None:
            super().print_help(file=file)
            return
        err_rc = _write_stdout(self.format_help())
        if err_rc is not None:
            self.exit(err_rc)


def _package_version() -> str:
    try:
        return version("xflock")
    except PackageNotFoundError:
        return "0.0.0.dev0"


def _escape_text(raw: str) -> str:
    """Sanitize lone surrogates and escape control characters for safe terminal display."""
    safe = _protocol._sanitize_display_name(raw)

    def _repl(match: re.Match[str]) -> str:
        cp = ord(match.group(0))
        if cp <= 0xFF:
            return f"\\x{cp:02x}"
        return f"\\u{cp:04x}"

    return _CONTROL_CHAR_RE.sub(_repl, safe)


def _display_path(path: Path | str) -> str:
    return _protocol._sanitize_display_name(str(path))


def _write_stream(stream: Any, text: str) -> None:
    try:
        stream.write(text)
    except UnicodeEncodeError:
        enc = getattr(stream, "encoding", None) or "ascii"
        safe = text.encode(enc, errors="backslashreplace").decode(enc)
        stream.write(safe)
    stream.flush()


def _write_stdout(text: str) -> int | None:
    """Write and flush `stdout`; return `EXIT_IO` if flushing fails."""
    if sys.stdout is None:
        return EXIT_IO
    try:
        _write_stream(sys.stdout, text)
    except OSError as exc:
        if sys.stderr is not None:
            with contextlib.suppress(OSError):
                _write_stream(
                    sys.stderr,
                    f"xflock: failed writing stdout: {_escape_text(str(exc))}\n",
                )
        return EXIT_IO
    return None


def _write_stderr(text: str, *, quiet: bool = False) -> None:
    if quiet or sys.stderr is None:
        return
    with contextlib.suppress(OSError):
        _write_stream(sys.stderr, text)


def _parse_strict_decimal(raw: str, *, name: str) -> float:
    if not _DECIMAL_RE.fullmatch(raw):
        raise _CliUsageError(f"{name} must be a non-negative decimal number, got {raw!r}")
    val = float(raw)
    try:
        _protocol._validate_timing(val, 0.0)
    except ValueError as exc:
        raise _CliUsageError(str(exc)) from exc
    return val


def _parse_timeout_arg(raw: str) -> float:
    return _parse_strict_decimal(raw, name="--timeout")


def _parse_poll_interval_arg(raw: str) -> float:
    return _parse_strict_decimal(raw, name="--poll-interval")


def _parse_conflict_exit_code(raw: str) -> int:
    stripped = raw.lstrip("0")
    if not _UINT_RE.fullmatch(raw) or len(stripped) > 3:
        raise _CliUsageError(f"--conflict-exit-code must be an integer in 0..255, got {raw!r}")
    val = int(stripped or "0")
    if not (0 <= val <= 255):
        raise _CliUsageError(f"--conflict-exit-code must be an integer in 0..255, got {raw!r}")
    return val


def _parse_token_arg(raw: str) -> str:
    if not _protocol._is_valid_token(raw):
        raise _CliUsageError(f"invalid --token value (expected XF-TOK-01 token): {raw!r}")
    return raw


def _format_lock_age(token: str, *, now_utc: float | None = None) -> str:
    tok_utc = _protocol._parse_token_timestamp_utc(token)
    if tok_utc is None:
        return "(unknown)"
    now = time.time() if now_utc is None else now_utc
    delta = now - tok_utc
    if delta < -1.0:
        return f"(clock ahead by {-delta:.1f}s)"
    delta = max(0.0, delta)
    if delta < 60.0:
        return f"{delta:.1f}s"
    total_s = int(delta)
    minutes, seconds = divmod(total_s, 60)
    if minutes < 60:
        return f"{minutes}m {seconds}s"
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours}h {minutes}m"
    days, hours = divmod(hours, 24)
    return f"{days}d {hours}h"


def _quote_for_hint(raw: str) -> str:
    escaped = _escape_text(raw)
    if os.name == "nt":
        return _protocol._quote_windows_cli_arg(escaped)
    return shlex.quote(escaped)


def _format_foreign_list(entries: Sequence[str]) -> str:
    shown = [_escape_text(name) for name in entries[:_TEXT_FOREIGN_DISPLAY_LIMIT]]
    text = ", ".join(shown)
    extra = len(entries) - _TEXT_FOREIGN_DISPLAY_LIMIT
    if extra > 0:
        text += f" (+{extra} more)"
    return text


def _has_tty() -> bool:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if stream is not None:
            with contextlib.suppress(OSError, ValueError):
                if stream.isatty():
                    return True
    return False


def _normalize_child_exit_code(code: int) -> int:
    if os.name == "nt" and code >= 2**31:
        return code - 2**32
    return code


def _exit_by_signal(signum: int) -> int:
    """Wait and Cooperative Exit (WCE): restore SIG_DFL and self-signal `signum` on POSIX."""
    if sys.stdout is not None:
        with contextlib.suppress(OSError):
            sys.stdout.flush()
    if sys.stderr is not None:
        with contextlib.suppress(OSError):
            sys.stderr.flush()
    if os.name == "posix":
        with contextlib.suppress(OSError, ValueError):
            signal.signal(signum, signal.SIG_DFL)
        unblock = getattr(signal, "pthread_sigmask", None)
        sig_unblock = getattr(signal, "SIG_UNBLOCK", None)
        if unblock is not None and sig_unblock is not None:
            with contextlib.suppress(OSError, ValueError):
                unblock(sig_unblock, {signum})
        with contextlib.suppress(OSError):
            os.kill(os.getpid(), signum)
    return 128 + signum


def _is_win_batch_command(cmd0: str) -> bool:
    low = cmd0.lower()
    return low.endswith(".cmd") or low.endswith(".bat")


def _classify_spawn_error(cmd: Sequence[str], lock_path: str, exc: OSError) -> tuple[int, str]:
    cmd0 = cmd[0]
    escaped_cmd = _escape_text(cmd0)
    winerr: int | None = getattr(exc, "winerror", None)
    is_not_found = isinstance(exc, FileNotFoundError) or exc.errno == errno.ENOENT
    if os.name == "nt":
        if winerr == 193:  # ERROR_BAD_EXE_FORMAT
            if _is_win_batch_command(cmd0):
                return (
                    EXIT_NOT_EXECUTABLE,
                    f"xflock: cannot execute batch file {escaped_cmd!r} directly; "
                    f"try: xflock run {_quote_for_hint(lock_path)} -- cmd /c {escaped_cmd}\n",
                )
            return (
                EXIT_NOT_EXECUTABLE,
                f"xflock: command not executable ({escaped_cmd!r}): {_escape_text(str(exc))}\n",
            )
        if winerr in (2, 3) or is_not_found:  # ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND
            is_batch = _is_win_batch_command(cmd0)
            if not is_batch:
                resolved = shutil.which(cmd0)
                is_batch = resolved is not None and _is_win_batch_command(resolved)
            if is_batch:
                return (
                    EXIT_NOT_FOUND,
                    f"xflock: command not found ({escaped_cmd!r}); on Windows run batch files via "
                    f"cmd /c: xflock run {_quote_for_hint(lock_path)} -- cmd /c {escaped_cmd}\n",
                )
            return (
                EXIT_NOT_FOUND,
                f"xflock: command not found ({escaped_cmd!r}): {_escape_text(str(exc))}\n",
            )
        if winerr == 5 or isinstance(exc, PermissionError):  # ERROR_ACCESS_DENIED
            return (
                EXIT_NOT_EXECUTABLE,
                f"xflock: command not executable ({escaped_cmd!r}): {_escape_text(str(exc))}\n",
            )
        return (
            EXIT_NOT_EXECUTABLE,
            f"xflock: failed to execute {escaped_cmd!r}: {_escape_text(str(exc))}\n",
        )

    if is_not_found:
        return (
            EXIT_NOT_FOUND,
            f"xflock: command not found ({escaped_cmd!r}): {_escape_text(str(exc))}\n",
        )
    if isinstance(exc, (PermissionError, IsADirectoryError)) or exc.errno in (
        errno.EACCES,
        errno.EISDIR,
        errno.ENOEXEC,
        errno.ENOTDIR,
    ):
        return (
            EXIT_NOT_EXECUTABLE,
            f"xflock: command not executable ({escaped_cmd!r}): {_escape_text(str(exc))}\n",
        )
    return (
        EXIT_IO,
        f"xflock: failed to execute {escaped_cmd!r}: {_escape_text(str(exc))}\n",
    )


def _error_kind_for_io(exc: BaseException) -> str:
    if isinstance(exc, _locking.InvalidLockContainerError):
        return "invalid_container"
    if isinstance(exc, NotADirectoryError):
        return "not_a_directory"
    return "io_error"


# ---- Subcommand Parsers ----


def _build_run_parser() -> _Exit64ArgumentParser:
    parser = _Exit64ArgumentParser(
        prog="xflock run",
        usage="xflock run [OPTIONS] <LOCK_PATH> -- <COMMAND> [ARGS...]",
        description="Acquire an exclusive xflock directory lock, run <COMMAND>, and release.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "-w",
        "--timeout",
        default=None,
        type=_parse_timeout_arg,
        metavar="SECONDS",
        help="Max contention wait in seconds (default: 30; finite).",
    )
    parser.add_argument(
        "-n",
        "--nonblock",
        action="store_true",
        help="Try once (--timeout 0); mutually exclusive with --timeout.",
    )
    parser.add_argument(
        "--poll-interval",
        default=None,
        type=_parse_poll_interval_arg,
        metavar="SECONDS",
        help="Mean poll sleep in seconds (default: 0.05).",
    )
    parser.add_argument(
        "--no-reclaim-dead",
        action="store_true",
        help="Disable automatic dead-owner reclaim.",
    )
    parser.add_argument(
        "-p",
        "--make-parents",
        action="store_true",
        help="Create missing parent directories before staging.",
    )
    parser.add_argument(
        "--no-fsync",
        action="store_true",
        help="Skip pre-commit fsync.",
    )
    parser.add_argument(
        "--private",
        action="store_true",
        help="Create new lock directories/files with owner-only POSIX modes (0700/0600).",
    )
    parser.add_argument(
        "-E",
        "--conflict-exit-code",
        default=None,
        type=_parse_conflict_exit_code,
        metavar="N",
        help="Exit code on LockTimeoutError (0..255; default: 75).",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress xflock diagnostics on stderr (child unaffected).",
    )
    parser.add_argument("lock_path", metavar="LOCK_PATH", help="Target lock directory path.")
    return parser


def _build_inspect_parser() -> _Exit64ArgumentParser:
    parser = _Exit64ArgumentParser(
        prog="xflock inspect",
        usage="xflock inspect [--json] [--] <LOCK_PATH>",
        description="Strictly read-only inspection of <LOCK_PATH>.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit structured xflock-cli/v1 JSON to stdout.",
    )
    parser.add_argument("lock_path", metavar="LOCK_PATH", help="Target lock directory path.")
    return parser


def _build_release_parser() -> _Exit64ArgumentParser:
    parser = _Exit64ArgumentParser(
        prog="xflock release",
        usage="xflock release [--json] --token <TOKEN> [--] <LOCK_PATH>",
        description="ABA-safe operator retirement of a specific lock token.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit structured xflock-cli/v1 JSON to stdout.",
    )
    parser.add_argument(
        "--token",
        required=True,
        type=_parse_token_arg,
        metavar="TOKEN",
        help="Exact owner token to retire (validated against XF-TOK-01).",
    )
    parser.add_argument("lock_path", metavar="LOCK_PATH", help="Target lock directory path.")
    return parser


def _build_clean_parser() -> _Exit64ArgumentParser:
    parser = _Exit64ArgumentParser(
        prog="xflock clean",
        usage="xflock clean [--json] [--] <LOCK_PATH>",
        description="Offline removal of an idle xflock f02 container directory.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit structured xflock-cli/v1 JSON to stdout.",
    )
    parser.add_argument("lock_path", metavar="LOCK_PATH", help="Target lock directory path.")
    return parser


def _root_help_text() -> str:
    return (
        "usage: xflock [--version | -V] [--help | -h] <command> ...\n"
        "\n"
        "Cross-platform, flock-free advisory directory mutex CLI.\n"
        "\n"
        "commands:\n"
        "  run       Acquire a lock, run a command, and release on exit\n"
        "  inspect   Read-only inspection of a lock path\n"
        "  release   ABA-safe operator release of a lock by exact token\n"
        "  clean     Offline removal of an idle f02 lock container\n"
        "\n"
        "Run `xflock <command> --help` for command options.\n"
    )


# ---- Subcommand Implementations ----


def _release_after_run(
    lease: _locking.XfLock,
    *,
    quiet: bool,
) -> int:
    """Release `lease` after child completion (or pre-spawn abort); return wrapper exit code."""
    try:
        released = lease.release()
    except _locking.ForeignEntriesLeftoverError as exc:
        _write_stderr(
            f"xflock: lock released, but foreign entries remain in "
            f"{_escape_text(str(_protocol._held_dir(exc.lock_path)))}: "
            f"{_format_foreign_list(exc.entries)}\n",
            quiet=quiet,
        )
        return EXIT_FOREIGN_ENTRIES
    except (OSError, _locking.XfLockError) as exc:
        cmd_hint = _escape_text(
            _protocol.format_release_command(lease.lock_path, token=lease.token)
        )
        _write_stderr(
            f"xflock: failed to release lock {_escape_text(str(lease.lock_path))} "
            f"(token={lease.token}): {_escape_text(str(exc))}; "
            f"recover with: {cmd_hint}\n",
            quiet=quiet,
        )
        return EXIT_IO
    if not released:
        _write_stderr(
            f"xflock: lock was lost before release: {_escape_text(str(lease.lock_path))} "
            f"(token={lease.token})\n",
            quiet=quiet,
        )
        return EXIT_LOCK_LOST
    return EXIT_OK


def _cmd_run(sub_argv: Sequence[str]) -> int:
    parser = _build_run_parser()
    dash_idx: int | None = None
    for idx, tok in enumerate(sub_argv):
        if tok == "--":
            dash_idx = idx
            break
    if dash_idx is None:
        # Let `-h` / `--help` print help and exit 0 cleanly before complaining about missing `--`.
        if "-h" in sub_argv or "--help" in sub_argv:
            parser.parse_intermixed_args(list(sub_argv))
            return EXIT_OK
        raise _CliUsageError("missing '--' separator before <COMMAND>")

    pre_dash = list(sub_argv[:dash_idx])
    cmd = list(sub_argv[dash_idx + 1 :])
    args = parser.parse_intermixed_args(pre_dash)

    if args.nonblock and args.timeout is not None:
        raise _CliUsageError("--nonblock cannot be used with --timeout")
    if not cmd:
        raise _CliUsageError("missing <COMMAND> after '--'")

    timeout: float = (
        0.0
        if args.nonblock
        else (_locking.DEFAULT_LOCK_TIMEOUT_S if args.timeout is None else args.timeout)
    )
    poll_interval: float = (
        _locking.DEFAULT_LOCK_POLL_INTERVAL_S if args.poll_interval is None else args.poll_interval
    )
    conflict_exit_code: int = (
        EXIT_TIMEOUT if args.conflict_exit_code is None else args.conflict_exit_code
    )
    quiet = bool(args.quiet)

    try:
        anchored = _protocol._validate_lock_path(args.lock_path)
        _protocol._validate_timing(timeout, poll_interval)
    except ValueError as exc:
        raise _CliUsageError(str(exc)) from exc

    # Four-phase signal state machine.
    sig_state = _RunSignalState()
    previous_handlers: list[tuple[int, Any]] = []

    def _forward_to_child(proc: subprocess.Popen[bytes], signum: int) -> None:
        if os.name != "posix":
            return
        if signum in _TTY_GROUP_SIGNALS and _has_tty():
            return
        with contextlib.suppress(ProcessLookupError, OSError):
            proc.send_signal(signum)

    def _on_signal(signum: int, _frame: object) -> None:
        if sig_state.phase == "acquiring":
            sig_state.interrupted_sig = signum
            sig_state.phase = "draining"
            raise _CliInterrupted(signum)
        if sig_state.phase == "pre_spawn":
            if sig_state.interrupted_sig is None:
                sig_state.interrupted_sig = signum
            sig_state.phase = "draining"
            return
        if sig_state.phase == "spawning":
            sig_state.pending_forward.append(signum)
            return
        if sig_state.phase == "running":
            if sig_state.child_proc is not None:
                _forward_to_child(sig_state.child_proc, signum)
            return
        # phase in {"draining", "releasing"}: ignore subsequent signals until cleanup finishes.

    if os.name == "posix":
        for sig in _POSIX_MANAGED_SIGNALS:
            old = signal.getsignal(sig)
            if old == signal.SIG_IGN:
                continue  # Preserve inherited SIG_IGN (e.g. `nohup`).
            previous_handlers.append((sig, old))
            signal.signal(sig, _on_signal)
    elif hasattr(signal, "SIGINT"):
        # Windows: install a custom Python handler (NEVER SIG_IGN, which children inherit).
        old_int = signal.getsignal(signal.SIGINT)
        if old_int != signal.SIG_IGN:
            previous_handlers.append((signal.SIGINT, old_int))
            signal.signal(signal.SIGINT, _on_signal)

    def _restore_handlers() -> None:
        for sig, old in previous_handlers:
            with contextlib.suppress(OSError, ValueError):
                signal.signal(sig, old)

    try:
        try:
            sig_state.lease = _locking.acquire_xflock(
                anchored,
                timeout=timeout,
                poll_interval=poll_interval,
                reclaim_dead=not args.no_reclaim_dead,
                make_parents=bool(args.make_parents),
                fsync=not args.no_fsync,
                private=bool(args.private),
            )
            sig_state.phase = "pre_spawn"
        except _CliInterrupted as exc:
            if sig_state.lease is not None:
                sig_state.phase = "releasing"
                _release_after_run(sig_state.lease, quiet=quiet)
            for note in getattr(exc, "__notes__", ()):
                _write_stderr(f"xflock: {_escape_text(str(note))}\n", quiet=quiet)
            _restore_handlers()
            return _exit_by_signal(exc.signum)
        except _locking.LockTimeoutError as exc:
            _write_stderr(f"xflock: {_escape_text(str(exc))}\n", quiet=quiet)
            return conflict_exit_code
        except ValueError as exc:
            raise _CliUsageError(str(exc)) from exc
        except (OSError, _locking.XfLockError) as exc:
            _write_stderr(f"xflock: {_escape_text(str(exc))}\n", quiet=quiet)
            for note in getattr(exc, "__notes__", ()):
                _write_stderr(f"xflock: {_escape_text(str(note))}\n", quiet=quiet)
            return EXIT_IO

        lease = sig_state.lease
        assert lease is not None

        # Reset SIGCHLD to SIG_DFL while still in `pre_spawn` so an inherited ignored SIGCHLD
        # never hides child status and any signal arriving during this call still cancels cleanly.
        if os.name == "posix" and hasattr(signal, "SIGCHLD"):
            with contextlib.suppress(OSError, ValueError):
                signal.signal(signal.SIGCHLD, signal.SIG_DFL)

        if sig_state.interrupted_sig is not None:
            sig_state.phase = "releasing"
            _release_after_run(lease, quiet=quiet)
            _restore_handlers()
            return _exit_by_signal(sig_state.interrupted_sig)

        sig_state.phase = "spawning"
        # Re-check immediately in case a signal arrived between the check above and the transition.
        if sig_state.interrupted_sig is not None:
            sig_state.phase = "releasing"
            _release_after_run(lease, quiet=quiet)
            _restore_handlers()
            return _exit_by_signal(sig_state.interrupted_sig)
        try:
            proc = subprocess.Popen(cmd, shell=False, close_fds=False)
        except OSError as exc:
            sig_state.phase = "releasing"
            spawn_code, spawn_msg = _classify_spawn_error(cmd, str(anchored), exc)
            _write_stderr(spawn_msg, quiet=quiet)
            _release_after_run(lease, quiet=quiet)
            return spawn_code

        sig_state.child_proc = proc
        sig_state.phase = "running"
        for queued_sig in sig_state.pending_forward:
            _forward_to_child(proc, queued_sig)
        sig_state.pending_forward.clear()

        child_rc = proc.wait()
        sig_state.phase = "releasing"
        sig_state.child_proc = None

        release_rc = _release_after_run(lease, quiet=quiet)
        if os.name == "posix" and child_rc < 0:
            _restore_handlers()
            return _exit_by_signal(-child_rc)
        if child_rc == 0:
            return release_rc
        return _normalize_child_exit_code(child_rc)
    finally:
        _restore_handlers()


def _owner_to_cli_json(owner: _locking.LockOwner) -> dict[str, Any]:
    return {
        "xflock": owner.format,
        "token": owner.token,
        "host": owner.host,
        "pid": owner.pid,
        "machine_id": owner.machine_id,
        "boot_id": owner.boot_id,
        "pidns": owner.pidns,
        "timens": owner.timens,
        "start": owner.start,
    }


def _inspect_hint(info: _locking.LockInfo) -> str | None:
    rel_cmd = info.release_command()
    escaped_cmd = _escape_text(rel_cmd) if rel_cmd is not None else None
    if info.status == "locked" and info.holder_state == "dead" and escaped_cmd is not None:
        return f"holder appears dead; after confirming, release with: {escaped_cmd}"
    if info.status == "unlisted":
        return "inspect on the server or after stopping waiters (XF-INS-05)"
    if info.status == "invalid":
        if info.invalid_reason == "legacy_f01_lock":
            return (
                "legacy xflock f01 lock detected (v0.1/v0.2); stop all f01 callers, release or "
                "clear the f01 lock, and upgrade those callers to xflock f02"
            )
        if info.invalid_reason == "unsupported_format":
            if info.detail is not None and info.detail.startswith("unsupported lock format: f01"):
                return (
                    "legacy xflock f01 record detected; stop f01 callers and upgrade to xflock f02"
                )
            return "a newer xflock format holds this lock; upgrade xflock instead of removing it"
        if info.invalid_reason == "unreadable_record" and escaped_cmd is not None:
            return (
                f"confirm no holder is active, then retire the damaged record with: {escaped_cmd}"
            )
        if info.invalid_reason == "foreign_entries" and escaped_cmd is not None:
            return (
                f"if the holder is gone, release with `{escaped_cmd}` "
                f"and then remove the listed foreign entries"
            )
    return None


def _format_inspect_text(info: _locking.LockInfo) -> str:
    lines: list[str] = [
        f"status: {info.status}",
        f"lock_path: {_escape_text(str(info.lock_path))}",
    ]
    if info.holder_state is not None:
        lines.append(f"holder_state: {info.holder_state}")
    if info.invalid_reason is not None:
        lines.append(f"invalid_reason: {info.invalid_reason}")
    if info.owner is not None:
        lines.append(f"token: {info.owner.token}")
        host_disp = _escape_text(info.owner.host) if info.owner.host is not None else "(unknown)"
        lines.append(f"host: {host_disp}")
        lines.append(f"pid: {info.owner.pid}")
        lines.append(f"age: {_format_lock_age(info.owner.token)}")
    elif info.record_token is not None:
        lines.append(f"record_token: {info.record_token}")
    if info.foreign_entries:
        lines.append(f"foreign_entries: {_format_foreign_list(info.foreign_entries)}")
    if info.detail is not None:
        lines.append(f"detail: {_escape_text(info.detail)}")
    hint = _inspect_hint(info)
    if hint is not None:
        lines.append(f"hint: {hint}")
    return "\n".join(lines) + "\n"


def _cmd_inspect(sub_argv: Sequence[str]) -> int:
    parser = _build_inspect_parser()
    args = parser.parse_intermixed_args(list(sub_argv))
    as_json = bool(args.as_json)

    try:
        anchored = _protocol._validate_lock_path(args.lock_path)
    except ValueError as exc:
        raise _CliUsageError(str(exc)) from exc

    try:
        info = _locking.inspect_xflock(anchored)
    except ValueError as exc:
        raise _CliUsageError(str(exc)) from exc
    except (OSError, _locking.XfLockError) as exc:
        if as_json:
            err_payload: dict[str, Any] = {
                "schema": SCHEMA_VERSION,
                "command": "inspect",
                "lock_path": _display_path(anchored),
                "status": None,
                "holder_state": None,
                "invalid_reason": None,
                "token": None,
                "record_token": None,
                "owner": None,
                "foreign_entries": [],
                "detail": None,
                "error": {
                    "kind": _error_kind_for_io(exc),
                    "message": _protocol._sanitize_display_name(str(exc)),
                },
            }
            _write_stdout(json.dumps(err_payload, indent=2, ensure_ascii=True) + "\n")
            return EXIT_IO
        _write_stderr(f"xflock: {_escape_text(str(exc))}\n")
        return EXIT_IO

    if as_json:
        ok_payload: dict[str, Any] = {
            "schema": SCHEMA_VERSION,
            "command": "inspect",
            "lock_path": _display_path(info.lock_path),
            "status": info.status,
            "holder_state": info.holder_state,
            "invalid_reason": info.invalid_reason,
            "token": info.token,
            "record_token": info.record_token,
            "owner": None if info.owner is None else _owner_to_cli_json(info.owner),
            "foreign_entries": list(info.foreign_entries),
            "detail": (
                None if info.detail is None else _protocol._sanitize_display_name(info.detail)
            ),
            "error": None,
        }
        err_rc = _write_stdout(json.dumps(ok_payload, indent=2, ensure_ascii=True) + "\n")
        return EXIT_OK if err_rc is None else err_rc

    err_rc = _write_stdout(_format_inspect_text(info))
    return EXIT_OK if err_rc is None else err_rc


def _cmd_release(sub_argv: Sequence[str]) -> int:
    parser = _build_release_parser()
    args = parser.parse_intermixed_args(list(sub_argv))
    as_json = bool(args.as_json)
    token: str = args.token

    try:
        anchored = _protocol._validate_lock_path(args.lock_path)
    except ValueError as exc:
        raise _CliUsageError(str(exc)) from exc

    try:
        released = _locking.release_xflock(anchored, token=token)
    except ValueError as exc:
        raise _CliUsageError(str(exc)) from exc
    except _locking.ForeignEntriesLeftoverError as exc:
        if as_json:
            fe_payload: dict[str, Any] = {
                "schema": SCHEMA_VERSION,
                "command": "release",
                "lock_path": _display_path(exc.lock_path),
                "token": token,
                "released": True,
                "foreign_entries": list(exc.entries),
                "error": {
                    "kind": "foreign_entries_leftover",
                    "message": _protocol._sanitize_display_name(str(exc)),
                },
            }
            err_rc = _write_stdout(json.dumps(fe_payload, indent=2, ensure_ascii=True) + "\n")
            return EXIT_FOREIGN_ENTRIES if err_rc is None else err_rc
        _write_stderr(
            f"xflock: lock released, but foreign entries remain in "
            f"{_escape_text(str(_protocol._held_dir(exc.lock_path)))}: "
            f"{_format_foreign_list(exc.entries)}\n"
        )
        return EXIT_FOREIGN_ENTRIES
    except (OSError, _locking.XfLockError) as exc:
        if as_json:
            io_payload: dict[str, Any] = {
                "schema": SCHEMA_VERSION,
                "command": "release",
                "lock_path": _display_path(anchored),
                "token": token,
                "released": None,
                "foreign_entries": [],
                "error": {
                    "kind": _error_kind_for_io(exc),
                    "message": _protocol._sanitize_display_name(str(exc)),
                },
            }
            _write_stdout(json.dumps(io_payload, indent=2, ensure_ascii=True) + "\n")
            return EXIT_IO
        _write_stderr(f"xflock: {_escape_text(str(exc))}\n")
        return EXIT_IO

    if as_json:
        rel_payload: dict[str, Any] = {
            "schema": SCHEMA_VERSION,
            "command": "release",
            "lock_path": _display_path(anchored),
            "token": token,
            "released": released,
            "foreign_entries": [],
            "error": None,
        }
        err_rc = _write_stdout(json.dumps(rel_payload, indent=2, ensure_ascii=True) + "\n")
        if err_rc is not None:
            return err_rc
        return EXIT_OK if released else EXIT_NOT_HELD

    if released:
        err_rc = _write_stdout(f"released {_escape_text(str(anchored))} (token={token})\n")
        return EXIT_OK if err_rc is None else err_rc
    _write_stderr(f"xflock: token not held at {_escape_text(str(anchored))} (token={token})\n")
    return EXIT_NOT_HELD


def _cmd_clean(sub_argv: Sequence[str]) -> int:
    parser = _build_clean_parser()
    args = parser.parse_intermixed_args(list(sub_argv))
    as_json = bool(args.as_json)

    try:
        anchored = _protocol._validate_lock_path(args.lock_path)
    except ValueError as exc:
        raise _CliUsageError(str(exc)) from exc

    try:
        cleaned = _locking.clean_xflock(anchored)
    except ValueError as exc:
        raise _CliUsageError(str(exc)) from exc
    except (OSError, _locking.XfLockError) as exc:
        if as_json:
            err_payload: dict[str, Any] = {
                "schema": SCHEMA_VERSION,
                "command": "clean",
                "lock_path": _display_path(anchored),
                "cleaned": None,
                "invalid_reason": (
                    exc.reason if isinstance(exc, _locking.InvalidLockContainerError) else None
                ),
                "entries": (
                    list(exc.entries) if isinstance(exc, _locking.InvalidLockContainerError) else []
                ),
                "error": {
                    "kind": _error_kind_for_io(exc),
                    "message": _protocol._sanitize_display_name(str(exc)),
                },
            }
            _write_stdout(json.dumps(err_payload, indent=2, ensure_ascii=True) + "\n")
            return EXIT_IO
        _write_stderr(f"xflock: {_escape_text(str(exc))}\n")
        return EXIT_IO

    if as_json:
        ok_payload: dict[str, Any] = {
            "schema": SCHEMA_VERSION,
            "command": "clean",
            "lock_path": _display_path(anchored),
            "cleaned": cleaned,
            "invalid_reason": None,
            "entries": [],
            "error": None,
        }
        err_rc = _write_stdout(json.dumps(ok_payload, indent=2, ensure_ascii=True) + "\n")
        if err_rc is not None:
            return err_rc
        return EXIT_OK if cleaned else EXIT_NOT_HELD

    if cleaned:
        err_rc = _write_stdout(f"cleaned {_escape_text(str(anchored))}\n")
        return EXIT_OK if err_rc is None else err_rc
    _write_stderr(f"xflock: lock container not found at {_escape_text(str(anchored))}\n")
    return EXIT_NOT_HELD


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for `xflock` console script and `python -P -m xflock`."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    try:
        if not raw_argv:
            raise _CliUsageError(
                "missing subcommand (expected one of: run, inspect, release, clean)"
            )
        first = raw_argv[0]
        if first in ("-h", "--help"):
            err_rc = _write_stdout(_root_help_text())
            return EXIT_OK if err_rc is None else err_rc
        if first in ("-V", "--version"):
            if len(raw_argv) > 1:
                raise _CliUsageError(f"unexpected arguments after {first}: {raw_argv[1:]!r}")
            err_rc = _write_stdout(f"xflock {_package_version()} (python)\n")
            return EXIT_OK if err_rc is None else err_rc

        rest = raw_argv[1:]
        if first == "run":
            return _cmd_run(rest)
        if first == "inspect":
            return _cmd_inspect(rest)
        if first == "release":
            return _cmd_release(rest)
        if first == "clean":
            return _cmd_clean(rest)
        raise _CliUsageError(
            f"unknown subcommand {first!r} (expected one of: run, inspect, release, clean)"
        )
    except _CliUsageError as exc:
        _write_stderr(f"xflock: usage error: {_escape_text(str(exc))}\n")
        return EXIT_USAGE
    except SystemExit as exc:
        # `--help` in a subparser calls `sys.exit(0)`.
        if isinstance(exc.code, int):
            return exc.code
        return EXIT_OK if exc.code is None else EXIT_USAGE
