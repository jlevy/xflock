"""
Cross-host checks for ``xflock.xflock``. Standard library plus ``xflock`` only.

``verify_network_fs.py`` compares ``CLOCK_MONOTONIC`` times, which only works on one host.
Here a TCP witness orders events instead, so no clocks are compared. A worker sends "enter"
after acquiring and "leave" before releasing, and waits for each reply. With a correct lock,
no worker enters while another is still inside. A holder killed by ``SIGKILL`` drops its
connection without sending "leave", which ends its hold.

Run ``serve`` on one machine, then ``work`` on every host that mounts the drive, then
``stats``. ``hold``, ``try``, ``release``, and ``info`` each perform one lock action, for
manual tests. See ``docs/network-fs-qa.md``.
"""

from __future__ import annotations

import argparse
import collections
import contextlib
import json
import os
import queue
import random
import shlex
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Sequence
from pathlib import Path
from typing import IO, Any, TextIO, final

import xflock
from xflock import _fs

# How long to wait for a killed holder's connection to drop before calling an overlap real.
DROP_GRACE_S = 10.0

_VALID_IMPLS = ("python", "rust", "ts", "mixed")
_DRIVER_ENV_VARS = {
    "python": "XFLOCK_DRIVER_PYTHON",
    "rust": "XFLOCK_DRIVER_RUST",
    "ts": "XFLOCK_DRIVER_TS",
}
_SCRUB_DRIVER_ENV = frozenset(
    {
        "PYTHONPATH",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "UV_EXCLUDE_NEWER",
        "NODE_OPTIONS",
        "CARGO_TARGET_DIR",
    }
)
_NAMED_DRIVER_KEYS = frozenset({"python", "rust", "ts", "typescript"})


def _parse_driver_argv(raw_cmd: str, label: str) -> tuple[str, ...]:
    parts = shlex.split(raw_cmd, posix=(os.name != "nt"))
    if os.name == "nt":
        parts = [
            tok[1:-1] if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in {'"', "'"} else tok
            for tok in parts
        ]
    if not parts:
        raise ValueError(f"empty --driver-cmd for {label!r}")
    exe_raw = parts[0]
    if "/" not in exe_raw and "\\" not in exe_raw and not Path(exe_raw).is_absolute():
        raise ValueError(
            f"driver {label!r} executable must be an explicit path (no PATH fallback): {exe_raw!r}"
        )
    exe_path = Path(exe_raw)
    if not exe_path.is_file():
        raise FileNotFoundError(f"driver {label!r} executable not found: {exe_path}")
    if os.name == "posix" and not os.access(exe_path, os.X_OK):
        raise PermissionError(f"driver {label!r} executable is not executable: {exe_path}")
    return tuple(parts)


def resolve_driver_cmds(
    impl: str = "python",
    driver_cmds: Sequence[str] | None = None,
) -> list[tuple[str, ...]] | None:
    """Resolve explicit driver commands; returns `None` for native `--impl python`."""
    if impl not in _VALID_IMPLS:
        raise ValueError(f"unsupported --impl {impl!r}; expected one of {_VALID_IMPLS}")
    if impl == "python" and not driver_cmds:
        return None
    named: dict[str, tuple[str, ...]] = {}
    unnamed: list[tuple[str, ...]] = []
    for raw in driver_cmds or ():
        if "=" in raw:
            key, cmd = raw.split("=", 1)
            stripped_key = key.strip()
            if stripped_key in _NAMED_DRIVER_KEYS:
                norm = "ts" if stripped_key == "typescript" else stripped_key
                named[norm] = _parse_driver_argv(cmd.strip(), norm)
                continue
        unnamed.append(_parse_driver_argv(raw.strip(), impl))
    if impl == "mixed":
        resolved = list(named.values()) + unnamed
        if not resolved:
            for name, env_key in _DRIVER_ENV_VARS.items():
                env_val = os.environ.get(env_key, "").strip()
                if env_val:
                    resolved.append(_parse_driver_argv(env_val, name))
        if len(resolved) < 2:
            raise ValueError(
                "--impl mixed requires at least 2 drivers via --driver-cmd or XFLOCK_DRIVER_*"
            )
        return resolved
    if impl in named:
        return [named[impl]]
    if unnamed:
        return unnamed
    env_key = _DRIVER_ENV_VARS[impl]
    env_val = os.environ.get(env_key, "").strip()
    if env_val:
        return [_parse_driver_argv(env_val, impl)]
    raise ValueError(f"--impl {impl!r} requires --driver-cmd or environment variable {env_key}")


def _driver_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k not in _SCRUB_DRIVER_ENV}


def _run_driver_once(
    driver_argv: tuple[str, ...], args: list[str], *, timeout: float = 60.0
) -> tuple[int, dict[str, Any]]:
    proc = subprocess.run(
        [*driver_argv, *args],
        env=_driver_env(),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    if not lines:
        raise RuntimeError(
            f"driver {driver_argv} ({args}) produced no JSON stdout "
            f"(rc={proc.returncode}, stderr={proc.stderr!r})"
        )
    return proc.returncode, dict(json.loads(lines[-1]))


def _readline_with_timeout(stream: IO[str], timeout: float) -> str:
    """Read one line from `stream` with a hard cross-platform wall-clock deadline."""
    result: queue.Queue[tuple[bool, str | BaseException]] = queue.Queue(maxsize=1)

    def _reader() -> None:
        try:
            result.put((True, stream.readline()))
        except BaseException as exc:  # noqa: BLE001
            result.put((False, exc))

    threading.Thread(target=_reader, daemon=True).start()
    try:
        ok, payload = result.get(timeout=max(0.0, timeout))
    except queue.Empty as exc:
        raise TimeoutError(f"driver did not reply within {timeout:.2f}s") from exc
    if not ok:
        assert isinstance(payload, BaseException)
        raise payload
    assert isinstance(payload, str)
    return payload


def _start_driver_hold(
    driver_argv: tuple[str, ...],
    lock_path: Path,
    *,
    timeout: float,
    poll_interval: float = 0.02,
    broken_lock: bool = False,
    reply_timeout: float | None = None,
) -> tuple[subprocess.Popen[str], dict[str, Any]]:
    subcmd = "broken-hold" if broken_lock else "hold"
    proc = subprocess.Popen(
        [
            *driver_argv,
            subcmd,
            "--lock",
            str(lock_path),
            "--timeout",
            str(timeout),
            "--poll-interval",
            str(poll_interval),
        ],
        env=_driver_env(),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        wait_s = max(timeout + 15.0, 30.0) if reply_timeout is None else reply_timeout
        line = _readline_with_timeout(proc.stdout, wait_s)
        if not line:
            stderr = proc.stderr.read() if proc.stderr else ""
            proc.wait(timeout=5.0)
            raise RuntimeError(
                f"driver {subcmd} exited before acquiring (rc={proc.returncode}, stderr={stderr!r})"
            )
        ev = dict(json.loads(line))
        if ev.get("event") != "acquired":
            proc.wait(timeout=5.0)
            raise RuntimeError(f"driver {subcmd} failed to acquire: {ev!r}")
        return proc, ev
    except BaseException:
        _cleanup_driver_proc(proc)
        raise


def _release_driver_hold(proc: subprocess.Popen[str], *, timeout: float = 15.0) -> dict[str, Any]:
    assert proc.stdin is not None and proc.stdout is not None
    try:
        proc.stdin.write("release\n")
        proc.stdin.flush()
        line = _readline_with_timeout(proc.stdout, timeout)
        proc.wait(timeout=max(1.0, timeout))
        if not line:
            stderr = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"driver hold exited without release reply (stderr={stderr!r})")
        return dict(json.loads(line))
    except BaseException:
        _cleanup_driver_proc(proc)
        raise


def _cleanup_driver_proc(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is None:
        with contextlib.suppress(OSError):
            proc.kill()
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            proc.wait(timeout=5.0)
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            with contextlib.suppress(OSError):
                stream.close()


@final
class WitnessState:
    """Who is inside each room, and what has been observed there."""

    def __init__(self) -> None:
        self.changed = threading.Condition()
        self.inside: dict[str, dict[int, str]] = collections.defaultdict(dict)
        self.left: set[int] = set()
        self.stats: dict[str, collections.Counter[str]] = collections.defaultdict(
            collections.Counter
        )
        self._serial = 0

    def enter(self, room: str, who: str) -> int:
        with self.changed:
            others = dict(self.inside[room])
            self._serial += 1
            hold = self._serial
            self.inside[room][hold] = who
            self.stats[room]["holds"] += 1
            self.stats[room][f"holds_on_{who.split(':')[0]}"] += 1
        if others:
            threading.Thread(target=self._judge, args=(room, others, who), daemon=True).start()
        return hold

    def leave(self, room: str, hold: int) -> None:
        with self.changed:
            self.left.add(hold)
            self.inside[room].pop(hold, None)
            self.changed.notify_all()

    def dropped(self, room: str, hold: int) -> None:
        with self.changed:
            self.inside[room].pop(hold, None)
            self.stats[room]["killed_inside"] += 1
            self.changed.notify_all()

    def _judge(self, room: str, others: dict[int, str], who: str) -> None:
        """Excuse an earlier holder only if its connection drops without a "leave"."""
        deadline = time.monotonic() + DROP_GRACE_S
        with self.changed:
            while any(h in self.inside[room] for h in others) and time.monotonic() < deadline:
                self.changed.wait(0.1)
            for hold, name in others.items():
                if hold in self.left or hold in self.inside[room]:
                    self.stats[room]["violations"] += 1
                    print(f"VIOLATION {room}: {who} entered while {name} was inside", flush=True)
                else:
                    self.stats[room]["excused_killed"] += 1

    def summary(self, room: str) -> str:
        with self.changed:
            base = {"holds": 0, "violations": 0, "killed_inside": 0, "excused_killed": 0}
            return json.dumps(
                {**base, **self.stats[room], "still_inside": len(self.inside[room])},
                sort_keys=True,
            )


STATE = WitnessState()


class WitnessHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        current: tuple[str, int] | None = None
        try:
            for raw in self.rfile:
                op, room, who = raw.decode().split()
                reply = "ok"
                if op == "enter":
                    current = (room, STATE.enter(room, who))
                elif op == "leave" and current is not None:
                    STATE.leave(*current)
                    current = None
                elif op == "stats":
                    reply = STATE.summary(room)
                self.wfile.write(f"{reply}\n".encode())
        except (ConnectionError, ValueError):
            pass
        finally:
            if current is not None:
                STATE.dropped(*current)


@final
class WitnessServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128


def connect(address: str) -> TextIO:
    host, port = address.rsplit(":", 1)
    sock = socket.create_connection((host, int(port)), timeout=60)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return sock.makefile("rw", encoding="utf-8")


def ask(conn: TextIO, message: str) -> str:
    conn.write(message + "\n")
    conn.flush()
    reply = conn.readline()
    if not reply:
        raise ConnectionError("witness closed the connection")
    return reply.strip()


_SMB_FSTYPES = frozenset({"cifs", "smb3"})


def mount_fstype(path: Path) -> str:
    """Return the filesystem type of the mount that holds ``path``."""
    mountinfo = Path("/proc/self/mountinfo")
    if not mountinfo.is_file():
        return "unknown"
    best_mount, best_type = "", "unknown"
    resolved = path.resolve()
    for line in mountinfo.read_text(encoding="utf-8").splitlines():
        before, after = line.split(" - ", 1)
        mount = before.split()[4]
        if resolved.is_relative_to(mount) and len(mount) >= len(best_mount):
            best_mount, best_type = mount, after.split()[0]
    return best_type


def _worker(
    args: argparse.Namespace,
    deadline: float,
    errors: Path,
    driver_argv: tuple[str, ...] | None = None,
) -> None:
    if driver_argv is not None and os.name == "posix":
        with contextlib.suppress(OSError):
            os.setsid()
    rng = random.Random(os.getpid() ^ time.time_ns())
    who = f"{args.name}:{os.getpid()}"
    conn = connect(args.witness)
    while time.monotonic() < deadline:
        if driver_argv is None:
            lock: contextlib.AbstractContextManager[Any] = (
                contextlib.nullcontext()
                if args.broken_lock
                else xflock.xflock(args.lock, timeout=args.timeout, poll_interval=0.02)
            )
            try:
                with lock:
                    ask(conn, f"enter {args.room} {who}")
                    time.sleep(rng.uniform(0.001, 0.02))
                    if rng.random() < args.die_holding:
                        os.kill(os.getpid(), signal.SIGKILL)
                    ask(conn, f"leave {args.room} {who}")
            except Exception as exc:  # noqa: BLE001 - every failure is reported by the coordinator
                with errors.open("a", encoding="utf-8") as fh:
                    fh.write(f"{type(exc).__name__}: {exc}\n")
                conn = connect(args.witness)
        else:
            proc: subprocess.Popen[str] | None = None
            try:
                proc, _ev = _start_driver_hold(
                    driver_argv,
                    args.lock,
                    timeout=args.timeout,
                    poll_interval=0.02,
                    broken_lock=args.broken_lock,
                )
                ask(conn, f"enter {args.room} {who}")
                time.sleep(rng.uniform(0.001, 0.02))
                if rng.random() < args.die_holding:
                    if os.name == "posix":
                        os.killpg(os.getpid(), signal.SIGKILL)
                    os.kill(os.getpid(), signal.SIGKILL)
                ask(conn, f"leave {args.room} {who}")
                rel = _release_driver_hold(proc)
                if rel.get("released") is not True:
                    raise RuntimeError(f"driver release failed: {rel}")
            except Exception as exc:  # noqa: BLE001
                with errors.open("a", encoding="utf-8") as fh:
                    fh.write(f"{type(exc).__name__}: {exc}\n")
                conn = connect(args.witness)
            finally:
                if proc is not None:
                    _cleanup_driver_proc(proc)
        time.sleep(rng.uniform(0.0, 0.02))


def cmd_work(args: argparse.Namespace) -> int:
    """Contend for one lock from this host, optionally killing workers at random."""
    resolved_drivers = resolve_driver_cmds(args.impl, args.driver_cmd)
    fstype = mount_fstype(args.lock.parent)
    if args.fstype and fstype != args.fstype:
        print(
            f"{args.lock.parent} is {fstype}, expected {args.fstype}. Is it mounted?",
            file=sys.stderr,
        )
        return 2
    errors = Path(tempfile.mkdtemp(prefix="xflock-witness-")) / "errors"
    deadline = time.monotonic() + args.seconds
    rng = random.Random()

    def spawn(slot: int) -> int:
        drv = None if resolved_drivers is None else resolved_drivers[slot % len(resolved_drivers)]
        pid = os.fork()
        if pid == 0:
            try:
                _worker(args, deadline, errors, driver_argv=drv)
            except BaseException as exc:  # noqa: BLE001 - a worker must not fail silently
                with errors.open("a", encoding="utf-8") as fh:
                    fh.write(f"worker died: {type(exc).__name__}: {exc}\n")
            finally:
                os._exit(0)
        return pid

    def next_kill() -> float:
        if args.kill_every <= 0:
            return deadline
        return time.monotonic() + rng.uniform(0.5, 1.5) * args.kill_every

    workers = [spawn(slot) for slot in range(args.procs)]
    kills = 0
    kill_at = next_kill()
    while time.monotonic() < deadline:
        time.sleep(0.05)
        if time.monotonic() >= kill_at:
            victim = rng.choice(workers)
            if resolved_drivers is not None and os.name == "posix":
                try:
                    os.killpg(victim, signal.SIGKILL)
                except OSError:
                    with contextlib.suppress(ProcessLookupError):
                        os.kill(victim, signal.SIGKILL)
            else:
                os.kill(victim, signal.SIGKILL)
            kill_at = next_kill()
        for slot, pid in enumerate(workers):
            if os.waitpid(pid, os.WNOHANG)[0] == pid and time.monotonic() < deadline:
                kills += 1
                workers[slot] = spawn(slot)
    for pid in workers:
        with contextlib.suppress(ChildProcessError):
            os.waitpid(pid, 0)
    if not args.broken_lock:
        # Only this host can reclaim a worker that died holding the lock near the end, and
        # the other hosts may be waiting for it.
        try:
            if resolved_drivers is None:
                with xflock.xflock(args.lock, timeout=args.timeout, poll_interval=0.02):
                    pass
            else:
                rc, res = _run_driver_once(
                    resolved_drivers[0],
                    [
                        "acquire",
                        "--lock",
                        str(args.lock),
                        "--timeout",
                        str(args.timeout),
                        "--poll-interval",
                        "0.02",
                        "--release-after",
                        "true",
                    ],
                )
                if rc != 0 or not res.get("ok") or res.get("released") is not True:
                    raise RuntimeError(f"driver final acquire failed: {res}")
        except Exception as exc:  # noqa: BLE001
            with errors.open("a", encoding="utf-8") as fh:
                fh.write(f"final acquire: {type(exc).__name__}: {exc}\n")
    lines = errors.read_text(encoding="utf-8").splitlines() if errors.exists() else []
    print(
        json.dumps(
            {
                "host": args.name,
                "impl": args.impl,
                "fstype": fstype,
                "kills": kills,
                "errors": lines[:5],
            }
        )
    )
    return 1 if lines else 0


def cmd_hold(args: argparse.Namespace) -> int:
    resolved_drivers = resolve_driver_cmds(args.impl, args.driver_cmd)
    if resolved_drivers is None:
        held = xflock.acquire_xflock(args.lock, timeout=args.timeout)
        print(json.dumps({"held": held.token, "pid": os.getpid()}), flush=True)
        time.sleep(args.seconds)
        print(json.dumps({"released": held.release()}), flush=True)
        return 0
    proc, ev = _start_driver_hold(resolved_drivers[0], args.lock, timeout=args.timeout)
    try:
        print(json.dumps({"held": ev["token"], "pid": ev["pid"]}), flush=True)
        time.sleep(args.seconds)
        rel = _release_driver_hold(proc)
        print(json.dumps({"released": bool(rel.get("released"))}), flush=True)
    finally:
        _cleanup_driver_proc(proc)
    return 0


def cmd_try(args: argparse.Namespace) -> int:
    resolved_drivers = resolve_driver_cmds(args.impl, args.driver_cmd)
    result: dict[str, Any]
    if resolved_drivers is None:
        try:
            held = xflock.acquire_xflock(args.lock, timeout=args.timeout)
            held.release()
            result = {"result": "acquired"}
        except xflock.LockTimeoutError as exc:
            result = {"result": "timeout", "holder_state": exc.holder_state}
        except OSError as exc:
            result = {"result": type(exc).__name__, "detail": str(exc)}
    else:
        rc, res = _run_driver_once(
            resolved_drivers[0],
            [
                "acquire",
                "--lock",
                str(args.lock),
                "--timeout",
                str(args.timeout),
                "--release-after",
                "true",
            ],
        )
        if rc == 0 and res.get("ok"):
            result = {"result": "acquired"}
        elif res.get("error_kind") == "timeout":
            result = {"result": "timeout", "holder_state": res.get("holder_state")}
        else:
            result = {
                "result": str(res.get("error_kind", "io_error")),
                "detail": str(res.get("message", "")),
            }
    print(json.dumps(result))
    return 0


def cmd_release(args: argparse.Namespace) -> int:
    resolved_drivers = resolve_driver_cmds(args.impl, args.driver_cmd)
    if resolved_drivers is None:
        print(json.dumps({"released": xflock.release_xflock(args.lock, token=args.token)}))
        return 0
    rc, res = _run_driver_once(
        resolved_drivers[0], ["release", "--lock", str(args.lock), "--token", args.token]
    )
    if rc != 0:
        raise RuntimeError(f"driver release failed: {res}")
    print(json.dumps({"released": bool(res.get("released"))}))
    return 0


def cmd_info(args: argparse.Namespace) -> int:
    resolved_drivers = resolve_driver_cmds(args.impl, args.driver_cmd)
    lock: Path = args.lock
    parent = lock.parent
    if resolved_drivers is None:
        verified_local = _fs._is_verified_local_filesystem(parent)
    else:
        rc, id_res = _run_driver_once(resolved_drivers[0], ["identity", "--path", str(parent)])
        if rc != 0:
            raise RuntimeError(f"driver identity failed: {id_res}")
        verified_local = bool(id_res.get("is_verified_local_fs"))
    fstype = mount_fstype(parent)
    held = lock / "held"
    info: dict[str, object] = {
        "impl": args.impl,
        "fstype": fstype,
        "verified_local": verified_local,
        "entries": sorted(os.listdir(lock)) if lock.exists() else None,
        # A look into `held` through a Linux SMB mount could block the kernel (XF-INS-05).
        "held": sorted(os.listdir(held)) if fstype not in _SMB_FSTYPES and held.is_dir() else None,
    }
    print(json.dumps(info))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").strip().splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)

    serve = commands.add_parser("serve", help="run the witness")
    serve.add_argument("--port", type=int, default=7777)

    stats = commands.add_parser("stats", help="print a room's totals; exit 1 on any violation")
    work = commands.add_parser("work", help="contend for a lock from this host")
    for sub in (stats, work):
        sub.add_argument("--witness", required=True, metavar="HOST:PORT")
        sub.add_argument("--room", default="default", help="name shared by all hosts in one run")

    hold = commands.add_parser("hold", help="acquire, wait, release")
    attempt = commands.add_parser("try", help="attempt to acquire once")
    release = commands.add_parser("release", help="operator release by token")
    info = commands.add_parser("info", help="show how xflock classifies the mount")
    for sub in (work, hold, attempt, release, info):
        sub.add_argument("lock", type=Path)
        sub.add_argument(
            "--impl",
            choices=_VALID_IMPLS,
            default="python",
            help="Implementation surface to exercise (python, rust, ts, or mixed).",
        )
        sub.add_argument(
            "--driver-cmd",
            action="append",
            default=None,
            help="Explicit conformance driver command (repeatable; `<cmd>` or `<impl>=<cmd>`).",
        )
    for sub in (work, hold):
        sub.add_argument("--seconds", type=float, default=30.0)
    for sub, timeout in ((work, 60.0), (hold, 60.0), (attempt, 5.0)):
        sub.add_argument("--timeout", type=float, default=timeout)
    release.add_argument("--token", required=True)

    work.add_argument("--name", default=socket.gethostname())
    work.add_argument("--procs", type=int, default=4)
    work.add_argument("--kill-every", type=float, default=0.0, help="mean seconds between SIGKILLs")
    work.add_argument(
        "--die-holding", type=float, default=0.0, help="chance that a worker dies during a hold"
    )
    work.add_argument("--fstype", help="fail unless the lock is on this filesystem type")
    work.add_argument("--broken-lock", action="store_true", help="negative probe: use no lock")
    args = parser.parse_args()

    match args.command:
        case "serve":
            WitnessServer(("0.0.0.0", args.port), WitnessHandler).serve_forever()
        case "stats":
            summary = ask(connect(args.witness), f"stats {args.room} -")
            print(summary)
            return 1 if json.loads(summary)["violations"] else 0
        case "release":
            return cmd_release(args)
        case "work":
            return cmd_work(args)
        case "hold":
            return cmd_hold(args)
        case "try":
            return cmd_try(args)
        case _:
            return cmd_info(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
