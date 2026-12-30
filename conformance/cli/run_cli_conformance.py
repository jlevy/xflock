#!/usr/bin/env python3
"""
Black-box CLI conformance suite for `xflock` (`run`, `inspect`, `release`, `clean`).

Stdlib-only. Can either build the Python wheel offline into an isolated venv and test
BOTH the installed `xflock` console script and `python -P -m xflock` (`--build-python-wheel`),
or test explicit commands passed via `--cli-cmd` (and optional `--module-cmd`).

Fails immediately with a non-zero exit status if any promised entry point is missing.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Generator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

CONFORMANCE_CLI_DIR = Path(__file__).resolve().parent
REPO_ROOT = CONFORMANCE_CLI_DIR.parent.parent

_VERSION_RE = re.compile(r"^xflock \d+\.\d+\.\d+[^\s]* \([a-z]+\)\r?\n$")

_EXPECTED_INSPECT_JSON_KEYS = frozenset(
    {
        "schema",
        "command",
        "lock_path",
        "status",
        "holder_state",
        "invalid_reason",
        "token",
        "record_token",
        "owner",
        "foreign_entries",
        "detail",
        "error",
    }
)
_EXPECTED_OWNER_JSON_KEYS = frozenset(
    {
        "xflock",
        "token",
        "host",
        "pid",
        "machine_id",
        "boot_id",
        "pidns",
        "timens",
        "start",
    }
)
_EXPECTED_RELEASE_JSON_KEYS = frozenset(
    {
        "schema",
        "command",
        "lock_path",
        "token",
        "released",
        "foreign_entries",
        "error",
    }
)
_EXPECTED_CLEAN_JSON_KEYS = frozenset(
    {
        "schema",
        "command",
        "lock_path",
        "cleaned",
        "invalid_reason",
        "entries",
        "error",
    }
)


@dataclass(frozen=True)
class CliTarget:
    cli_argv: tuple[str, ...]
    module_argv: tuple[str, ...] | None = None


def _scrubbed_env() -> dict[str, str]:
    env = dict(os.environ)
    for var in ("PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "UV_EXCLUDE_NEWER"):
        env.pop(var, None)
    return env


def _split_cmd(raw: str) -> tuple[str, ...]:
    parts = shlex.split(raw, posix=(os.name != "nt"))
    if os.name == "nt":
        # `shlex.split(..., posix=False)` retains surrounding quotes from `subprocess.list2cmdline`.
        parts = [
            p[1:-1] if len(p) >= 2 and p[0] == p[-1] and p[0] in ('"', "'") else p for p in parts
        ]
    if not parts:
        raise ValueError(f"empty command string: {raw!r}")
    return tuple(parts)


def _preflight_cmd(argv: Sequence[str], *, label: str) -> tuple[str, ...]:
    if not argv:
        raise ValueError(f"{label}: empty command")
    exe = argv[0]
    exe_path = Path(exe)
    if exe_path.parent != Path(".") or exe_path.is_absolute():
        if not exe_path.is_file():
            raise FileNotFoundError(f"{label}: executable does not exist: {exe_path}")
        if os.name == "posix" and not os.access(exe_path, os.X_OK):
            raise PermissionError(f"{label}: executable is not executable: {exe_path}")
    else:
        resolved = shutil.which(exe)
        if resolved is None:
            raise FileNotFoundError(f"{label}: command not found on PATH: {exe!r}")
    return tuple(argv)


@contextlib.contextmanager
def build_packaged_python_cli(repo_root: Path = REPO_ROOT) -> Generator[CliTarget, None, None]:
    """Build the Python wheel offline into an isolated venv and verify both entry points exist."""
    with tempfile.TemporaryDirectory(prefix="xflock-cli-wheel-") as tmp_str:
        tmp_dir = Path(tmp_str)
        dist_dir = tmp_dir / "dist"
        venv_dir = tmp_dir / "venv"
        uv_env = _scrubbed_env()
        uv_toml = repo_root / "python" / "uv.toml"
        if uv_toml.is_file():
            uv_env["UV_CONFIG_FILE"] = str(uv_toml.resolve())

        build_uv_env = dict(uv_env)
        build_uv_env["UV_PROJECT_ENVIRONMENT"] = str(tmp_dir / "build-venv")
        py_res = subprocess.run(
            [
                "uv",
                "run",
                "--project",
                str(repo_root / "python"),
                "--locked",
                "--offline",
                "--only-group",
                "build",
                "python",
                "-c",
                "import sys; sys.stdout.write(sys.executable)",
            ],
            env=build_uv_env,
            capture_output=True,
            text=True,
            check=True,
        )
        build_py = py_res.stdout.strip()
        subprocess.run(
            [
                "uv",
                "build",
                "--wheel",
                "--clear",
                "--no-build-isolation",
                "--offline",
                "--python",
                build_py,
                "--out-dir",
                str(dist_dir),
                str(repo_root / "python"),
            ],
            env=uv_env,
            check=True,
        )
        wheels = sorted(dist_dir.glob("*.whl"))
        if len(wheels) != 1:
            raise RuntimeError(f"expected 1 wheel in {dist_dir}, found {wheels}")
        wheel_path = wheels[0].resolve()

        subprocess.run(
            [
                "uv",
                "venv",
                "--no-project",
                "--offline",
                "--python",
                build_py,
                str(venv_dir),
            ],
            cwd=tmp_dir,
            env=uv_env,
            check=True,
        )
        scripts_dir = venv_dir / ("Scripts" if os.name == "nt" else "bin")
        venv_python = scripts_dir / ("python.exe" if os.name == "nt" else "python")
        cli_script = scripts_dir / ("xflock.exe" if os.name == "nt" else "xflock")

        subprocess.run(
            [
                "uv",
                "pip",
                "install",
                "--offline",
                "--python",
                str(venv_python),
                "--no-deps",
                str(wheel_path),
            ],
            cwd=tmp_dir,
            env=uv_env,
            check=True,
        )

        cli_argv = _preflight_cmd([os.path.abspath(cli_script)], label="installed xflock script")
        mod_argv = _preflight_cmd(
            [os.path.abspath(venv_python), "-P", "-m", "xflock"],
            label="python -P -m xflock",
        )

        # Prove the isolated venv imports `xflock` strictly from `venv_dir`, not repo checkout.
        check_origin = subprocess.run(
            [
                os.path.abspath(venv_python),
                "-P",
                "-c",
                "import xflock; print(xflock.__file__)",
            ],
            cwd=tmp_dir,
            env=_scrubbed_env(),
            capture_output=True,
            text=True,
            check=True,
        )
        origin = Path(check_origin.stdout.strip()).resolve()
        if not origin.is_relative_to(venv_dir.resolve()):
            raise RuntimeError(f"packaged CLI imported xflock outside isolated venv: {origin}")

        yield CliTarget(cli_argv=cli_argv, module_argv=mod_argv)


def _run_cli(
    argv_prefix: Sequence[str],
    args: Sequence[str],
    *,
    cwd: Path | None = None,
    input_bytes: bytes | None = None,
    timeout: float = 30.0,
    env: dict[str, str] | None = None,
    pass_fds: Sequence[int] = (),
) -> subprocess.CompletedProcess[bytes]:
    run_env = _scrubbed_env() if env is None else env
    cwd_str = str(cwd) if cwd is not None else None
    if pass_fds:
        return subprocess.run(
            [*argv_prefix, *args],
            cwd=cwd_str,
            input=input_bytes,
            capture_output=True,
            timeout=timeout,
            env=run_env,
            pass_fds=tuple(pass_fds),
        )
    return subprocess.run(
        [*argv_prefix, *args],
        cwd=cwd_str,
        input=input_bytes,
        capture_output=True,
        timeout=timeout,
        env=run_env,
    )


def _run_cli_text(
    argv_prefix: Sequence[str],
    args: Sequence[str],
    *,
    cwd: Path | None = None,
    timeout: float = 30.0,
    env: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    proc = _run_cli(argv_prefix, args, cwd=cwd, timeout=timeout, env=env)
    return (
        proc.returncode,
        proc.stdout.decode("utf-8", errors="replace"),
        proc.stderr.decode("utf-8", errors="replace"),
    )


def _parse_json(stdout: str, context: str) -> dict[str, Any]:
    try:
        parsed = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(f"{context}: invalid JSON stdout: {stdout!r}") from exc
    if not isinstance(parsed, dict):
        raise AssertionError(f"{context}: expected JSON object, got {type(parsed).__name__}")
    return cast(dict[str, Any], parsed)


def _wait_until(predicate: Callable[[], bool], *, timeout: float = 10.0, label: str = "") -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    raise AssertionError(f"timed out waiting for condition: {label}")


def _write_raw_owner_lock(lock_path: Path, token: str, payload: bytes) -> None:
    lock_path.mkdir(parents=True, exist_ok=True)
    (lock_path / ".xflock-f02").write_bytes(b"")
    held = lock_path / "held"
    held.mkdir(parents=True, exist_ok=True)
    (held / f"owner-{token}.json").write_bytes(payload)


def _valid_token(suffix: str = "k8f2x9q1m0v7c3b5p4n") -> str:
    return f"20261219T143012Z-481920-{suffix}"


def _sample_owner_bytes(
    token: str, *, host: str = "remote-host.invalid", pid: int = 424242
) -> bytes:
    return json.dumps(
        {
            "xflock": "f02",
            "token": token,
            "host": host,
            "pid": pid,
            "machine_id": None,
            "boot_id": None,
            "pidns": None,
            "timens": None,
            "start": None,
        },
        separators=(",", ":"),
    ).encode("ascii")


# ---- Conformance Scenarios ----


def scenario_version_and_help(target: CliTarget, work: Path) -> None:
    for flag in ("--version", "-V"):
        rc, out, err = _run_cli_text(target.cli_argv, [flag], cwd=work)
        assert rc == 0, (flag, rc, out, err)
        assert err == "", (flag, err)
        assert _VERSION_RE.fullmatch(out), f"unexpected version format: {out!r}"

    for help_args in (
        ["--help"],
        ["-h"],
        ["run", "--help"],
        ["inspect", "--help"],
        ["release", "--help"],
        ["clean", "--help"],
    ):
        rc, out, err = _run_cli_text(target.cli_argv, help_args, cwd=work)
        assert rc == 0, (help_args, rc, out, err)
        assert "usage:" in out.lower(), (help_args, out)
        assert err == "", (help_args, err)

    for bad_args in ([], ["unknown-cmd"], ["--version", "extra"]):
        rc, out, err = _run_cli_text(target.cli_argv, bad_args, cwd=work)
        assert rc == 64, (bad_args, rc, out, err)
        assert out == ""
        assert err.startswith("xflock:")


def scenario_run_basic_and_options(target: CliTarget, work: Path) -> None:
    lock = work / "nested" / "sub" / "app.lock"
    # Missing parent without -p fails with exit 74.
    rc, _out, err = _run_cli_text(
        target.cli_argv, ["run", str(lock), "--", sys.executable, "-c", "print('no')"]
    )
    assert rc == 74, (rc, err)
    assert err.startswith("xflock:")

    # -p creates parents, forwards stdout/stderr, and cleans lock on exit.
    rc, out, err = _run_cli_text(
        target.cli_argv,
        [
            "run",
            "-p",
            "--no-reclaim-dead",
            "--no-fsync",
            str(lock),
            "--",
            sys.executable,
            "-c",
            "import sys; print('hello-out'); print('hello-err', file=sys.stderr)",
        ],
    )
    assert rc == 0, (rc, out, err)
    assert out.strip() == "hello-out"
    assert err.strip() == "hello-err"
    assert not (lock / "held").exists() and (lock / ".xflock-f02").is_file()

    # Options after <LOCK_PATH> and non-zero child exit code forwarded verbatim.
    rc, out, err = _run_cli_text(
        target.cli_argv,
        [
            "run",
            str(lock),
            "-w",
            "2",
            "--poll-interval",
            "0.01",
            "--",
            sys.executable,
            "-c",
            "import sys; sys.exit(42)",
        ],
    )
    assert rc == 42, (rc, out, err)
    assert err == ""
    assert not (lock / "held").exists()


def scenario_run_contention_and_conflict_codes(target: CliTarget, work: Path) -> None:
    lock = work / "busy.lock"
    ready = work / "holder.ready"
    release_flag = work / "holder.go"
    holder_code = (
        "from pathlib import Path; import sys, time; "
        "Path(sys.argv[1]).write_text('ready'); "
        "end = time.monotonic() + 20.0\n"
        "while time.monotonic() < end and not Path(sys.argv[2]).exists(): time.sleep(0.02)\n"
    )
    holder = subprocess.Popen(
        [
            *target.cli_argv,
            "run",
            "--no-fsync",
            str(lock),
            "--",
            sys.executable,
            "-c",
            holder_code,
            str(ready),
            str(release_flag),
        ],
        env=_scrubbed_env(),
    )
    try:
        _wait_until(ready.exists, label="holder ready")

        # -n -> 75 with xflock: stderr
        rc, out, err = _run_cli_text(
            target.cli_argv, ["run", "-n", str(lock), "--", sys.executable, "-c", "print('ran')"]
        )
        assert rc == 75, (rc, out, err)
        assert out == ""
        assert err.startswith("xflock:")

        # -w 0.15 -> 75
        rc, out, err = _run_cli_text(
            target.cli_argv,
            [
                "run",
                "-w",
                "0.15",
                "--poll-interval",
                "0.02",
                str(lock),
                "--",
                sys.executable,
                "-c",
                "print('ran')",
            ],
        )
        assert rc == 75, (rc, out, err)
        assert out == ""
        assert err.startswith("xflock:")

        # -n -E 0 -> 0 (cron skip-if-busy)
        rc, out, err = _run_cli_text(
            target.cli_argv,
            ["run", "-n", "-E", "0", str(lock), "--", sys.executable, "-c", "print('ran')"],
        )
        assert rc == 0, (rc, out, err)
        assert out == ""

        # -n -E 42 -> 42
        rc, _out, _err = _run_cli_text(
            target.cli_argv,
            ["run", "-n", "-E", "42", str(lock), "--", sys.executable, "-c", "print('ran')"],
        )
        assert rc == 42

        # -n -q -> 75 with empty stderr
        rc, out, err = _run_cli_text(
            target.cli_argv,
            ["run", "-n", "-q", str(lock), "--", sys.executable, "-c", "print('ran')"],
        )
        assert rc == 75
        assert out == ""
        assert err == ""

        release_flag.write_text("go")
        assert holder.wait(timeout=15.0) == 0
    finally:
        release_flag.write_text("go")
        if holder.poll() is None:
            holder.kill()
            holder.wait(timeout=5.0)
    assert not (lock / "held").exists()


def scenario_run_strict_parsing_and_usage_errors(target: CliTarget, work: Path) -> None:
    lock = work / "parse.lock"
    py = sys.executable
    bad_cases: list[list[str]] = [
        ["run", str(lock), py, "-c", "pass"],  # missing --
        ["run", str(lock), "--"],  # missing command
        ["run", "-n", "-w", "1", str(lock), "--", py, "-c", "pass"],  # mutually exclusive
        ["run", "--time", "1", str(lock), "--", py, "-c", "pass"],  # no option abbreviation
        ["run", "-w", "bad", "-w", "1", str(lock), "--", py, "-c", "pass"],  # repeated invalid
        ["run", "-w", "", str(lock), "--", py, "-c", "pass"],
        ["run", "-w", " 5 ", str(lock), "--", py, "-c", "pass"],
        ["run", "-w", "0x10", str(lock), "--", py, "-c", "pass"],
        ["run", "-w", "1_0", str(lock), "--", py, "-c", "pass"],
        ["run", "-w", "NaN", str(lock), "--", py, "-c", "pass"],
        ["run", "-w", "inf", str(lock), "--", py, "-c", "pass"],
        ["run", "--timeout=-1", str(lock), "--", py, "-c", "pass"],
        ["run", "-w", "1e2", str(lock), "--", py, "-c", "pass"],
        ["run", "-w", "+1", str(lock), "--", py, "-c", "pass"],
        ["run", "-w", ".5", str(lock), "--", py, "-c", "pass"],
        ["run", "-w", "1.", str(lock), "--", py, "-c", "pass"],
        ["run", "--poll-interval", "0x1", str(lock), "--", py, "-c", "pass"],
        ["run", "--poll-interval", "NaN", str(lock), "--", py, "-c", "pass"],
        ["run", "-E", "256", str(lock), "--", py, "-c", "pass"],
        ["run", "-E", "9" * 5000, str(lock), "--", py, "-c", "pass"],
        ["run", "--conflict-exit-code=-1", str(lock), "--", py, "-c", "pass"],
        ["run", "-E", "0x10", str(lock), "--", py, "-c", "pass"],
        ["run", str(work / "-bad.lock"), "--", py, "-c", "pass"],
        ["run", str(work / "NUL"), "--", py, "-c", "pass"],
    ]
    for argv in bad_cases:
        rc, out, err = _run_cli_text(target.cli_argv, argv, cwd=work)
        assert rc == 64, f"expected 64 for {argv!r}, got rc={rc} out={out!r} err={err!r}"
        assert out == "", (argv, out)
        assert err.startswith("xflock:"), (argv, err)
    assert not lock.exists()


def scenario_run_binary_stdio_and_inherited_fds(target: CliTarget, work: Path) -> None:
    lock = work / "stdio.lock"
    payload = bytes(range(256)) * 4
    proc = _run_cli(
        target.cli_argv,
        [
            "run",
            "--no-fsync",
            str(lock),
            "--",
            sys.executable,
            "-c",
            "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())",
        ],
        input_bytes=payload,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == payload

    if os.name == "posix":
        # Inherited extra pipe fd (`close_fds=False`).
        r_fd, w_fd = os.pipe()
        try:
            os.set_inheritable(r_fd, True)
            os.write(w_fd, b"inherited-fd-ok")
            os.close(w_fd)
            w_fd = -1
            proc_fd = _run_cli(
                target.cli_argv,
                [
                    "run",
                    "--no-fsync",
                    str(lock),
                    "--",
                    sys.executable,
                    "-c",
                    f"import os, sys; sys.stdout.buffer.write(os.read({r_fd}, 64))",
                ],
                pass_fds=(r_fd,),
            )
            assert proc_fd.returncode == 0, proc_fd.stderr
            assert proc_fd.stdout == b"inherited-fd-ok"
        finally:
            os.close(r_fd)
            if w_fd >= 0:
                os.close(w_fd)

        # Bash `<(...)` process substitution if bash is present.
        bash = shutil.which("bash")
        if bash is not None:
            cli_shell = " ".join(shlex.quote(p) for p in target.cli_argv)
            script = (
                f'{cli_shell} run --no-fsync {shlex.quote(str(lock))} -- cat <(printf "procsub-ok")'
            )
            res = subprocess.run(
                [bash, "-c", script],
                env=_scrubbed_env(),
                capture_output=True,
                text=True,
                timeout=20.0,
            )
            assert res.returncode == 0, (res.stdout, res.stderr)
            assert res.stdout == "procsub-ok"


def scenario_run_spawn_failure_126_and_127(target: CliTarget, work: Path) -> None:
    lock = work / "spawn.lock"
    missing_cmd = str(work / "definitely_missing_executable_xyz_12345")
    rc, _out, err = _run_cli_text(
        target.cli_argv, ["run", "--no-fsync", str(lock), "--", missing_cmd]
    )
    assert rc == 127, (rc, err)
    assert err.startswith("xflock:")
    assert not (lock / "held").exists()

    if os.name == "posix":
        # Non-executable regular file -> 126 + clean release.
        non_exec = work / "not_exec.sh"
        non_exec.write_text("#!/bin/sh\necho nope\n", encoding="utf-8")
        non_exec.chmod(0o644)
        rc, _out, err = _run_cli_text(
            target.cli_argv, ["run", "--no-fsync", str(lock), "--", str(non_exec)]
        )
        assert rc == 126, (rc, err)
        assert err.startswith("xflock:")
        assert not (lock / "held").exists()

        # Directory as command -> 126 + clean release.
        a_dir = work / "some_dir"
        a_dir.mkdir()
        rc, _out, err = _run_cli_text(
            target.cli_argv, ["run", "--no-fsync", str(lock), "--", str(a_dir)]
        )
        assert rc == 126, (rc, err)
        assert not (lock / "held").exists()


def scenario_run_release_failure_precedence(target: CliTarget, work: Path) -> None:
    # 1. External lock steal while child exits 0 -> exit 76.
    lock_lost = work / "lost.lock"
    steal_code = (
        "from pathlib import Path\n"
        "import sys\n"
        "p = Path(sys.argv[1]) / 'held'\n"
        "for f in p.iterdir(): f.unlink()\n"
        "p.rmdir()\n"
    )
    rc, _out, err = _run_cli_text(
        target.cli_argv,
        [
            "run",
            "--no-fsync",
            str(lock_lost),
            "--",
            sys.executable,
            "-c",
            steal_code,
            str(lock_lost),
        ],
    )
    assert rc == 76, (rc, err)
    assert err.startswith("xflock:")

    # 2. Foreign entry planted while child exits 0 -> exit 73, owner retired, foreign preserved.
    lock_fe = work / "fe_zero.lock"
    plant_code = (
        "from pathlib import Path; import sys; "
        "(Path(sys.argv[1]) / 'held' / 'stray.txt').write_text('x', encoding='utf-8')"
    )
    rc, _out, err = _run_cli_text(
        target.cli_argv,
        ["run", "--no-fsync", str(lock_fe), "--", sys.executable, "-c", plant_code, str(lock_fe)],
    )
    assert rc == 73, (rc, err)
    assert "stray.txt" in err
    assert [p.name for p in (lock_fe / "held").iterdir()] == ["stray.txt"]

    # 3. Foreign entry planted while child exits 7 -> preserves 7 + stderr diagnostic.
    lock_fe7 = work / "fe_seven.lock"
    plant7_code = (
        "from pathlib import Path; import sys; "
        "(Path(sys.argv[1]) / 'held' / 'stray7.txt').write_text('x', encoding='utf-8'); "
        "print('child-err', file=sys.stderr); sys.exit(7)"
    )
    rc, _out, err = _run_cli_text(
        target.cli_argv,
        [
            "run",
            "--no-fsync",
            str(lock_fe7),
            "--",
            sys.executable,
            "-c",
            plant7_code,
            str(lock_fe7),
        ],
    )
    assert rc == 7, (rc, err)
    assert "child-err" in err
    assert "xflock:" in err and "stray7.txt" in err

    # 4. Same with -q -> preserves 7, child stderr preserved, xflock: diagnostic suppressed.
    lock_fe7q = work / "fe_seven_q.lock"
    rc, _out, err = _run_cli_text(
        target.cli_argv,
        [
            "run",
            "-q",
            "--no-fsync",
            str(lock_fe7q),
            "--",
            sys.executable,
            "-c",
            plant7_code,
            str(lock_fe7q),
        ],
    )
    assert rc == 7, (rc, err)
    assert "child-err" in err
    assert "xflock:" not in err


def scenario_run_direct_child_lifetime_and_self_reexec(target: CliTarget, work: Path) -> None:
    # Direct child exits immediately after spawning a sleeping background worker:
    # lock is released when direct child exits (NOT held by detached worker).
    lock = work / "bg.lock"
    bg_marker = work / "bg.alive"
    bg_stop = work / "bg.stop"
    bg_exited = work / "bg.exited"
    spawn_bg = (
        "import subprocess, sys\n"
        "bg = (\n"
        "    'from pathlib import Path\\n'\n"
        "    'import sys, time\\n'\n"
        "    'Path(sys.argv[1]).write_text(\"up\")\\n'\n"
        "    'end = time.monotonic() + 10.0\\n'\n"
        "    'while time.monotonic() < end and not Path(sys.argv[2]).exists():\\n'\n"
        "    '    time.sleep(0.02)\\n'\n"
        "    'Path(sys.argv[3]).write_text(\"done\")\\n'\n"
        ")\n"
        "subprocess.Popen(\n"
        "    [sys.executable, '-c', bg, sys.argv[1], sys.argv[2], sys.argv[3]],\n"
        "    stdin=subprocess.DEVNULL,\n"
        "    stdout=subprocess.DEVNULL,\n"
        "    stderr=subprocess.DEVNULL,\n"
        ")\n"
    )
    try:
        rc, _out, err = _run_cli_text(
            target.cli_argv,
            [
                "run",
                "--no-fsync",
                str(lock),
                "--",
                sys.executable,
                "-c",
                spawn_bg,
                str(bg_marker),
                str(bg_stop),
                str(bg_exited),
            ],
        )
        assert rc == 0, (rc, err)
        _wait_until(bg_marker.exists, label="bg worker started")
        # Immediate nonblock acquire succeeds while bg worker is still alive!
        rc2, _out2, err2 = _run_cli_text(
            target.cli_argv,
            ["run", "-n", "--no-fsync", str(lock), "--", sys.executable, "-c", "pass"],
        )
        assert rc2 == 0, (rc2, err2)
    finally:
        bg_stop.write_text("stop")
        if bg_marker.exists():
            with contextlib.suppress(AssertionError):
                _wait_until(bg_exited.exists, timeout=5.0, label="bg worker exited")

    # C14 self-re-exec Bash recipe on POSIX.
    bash = shutil.which("bash")
    if os.name == "posix" and bash is not None:
        reexec_lock = work / "reexec.lock"
        counter_file = work / "counter.txt"
        script_path = work / "job.sh"
        cli_shell = " ".join(shlex.quote(p) for p in target.cli_argv)
        script_path.write_text(
            f"#!/usr/bin/env bash\n"
            f"set -euo pipefail\n"
            f'[ -n "${{APP_LOCKED:-}}" ] || exec env APP_LOCKED=1 {cli_shell} run --no-fsync -w 10 '
            f'{shlex.quote(str(reexec_lock))} -- bash "$0" "$@"\n'
            f'bump() {{ local n=0; [ -f "$1" ] && n=$(cat "$1"); echo $((n + 1)) > "$1"; }}\n'
            f'bump "$1"\n'
            f'echo "arg=$2"\n',
            encoding="utf-8",
        )
        script_path.chmod(0o755)
        p1 = subprocess.Popen(
            [bash, str(script_path), str(counter_file), "one"],
            env=_scrubbed_env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        p2 = subprocess.Popen(
            [bash, str(script_path), str(counter_file), "two"],
            env=_scrubbed_env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        out1, err1 = p1.communicate(timeout=20.0)
        out2, err2 = p2.communicate(timeout=20.0)
        assert p1.returncode == 0, (out1, err1)
        assert p2.returncode == 0, (out2, err2)
        assert "arg=one" in out1 and "arg=two" in out2
        assert counter_file.read_text(encoding="utf-8").strip() == "2"


def scenario_run_posix_signals(target: CliTarget, work: Path) -> None:
    if os.name != "posix":
        return

    # 1. Inherited SIGCHLD = SIG_IGN must be reset so child exit status 9 is preserved.
    lock_chld = work / "sigchld.lock"
    exec_ign_chld = (
        "import os, signal, sys; "
        "signal.signal(signal.SIGCHLD, signal.SIG_IGN); "
        "os.execvp(sys.argv[1], sys.argv[1:])"
    )
    res_chld = subprocess.run(
        [
            sys.executable,
            "-c",
            exec_ign_chld,
            *target.cli_argv,
            "run",
            "--no-fsync",
            str(lock_chld),
            "--",
            sys.executable,
            "-c",
            "import sys; sys.exit(9)",
        ],
        env=_scrubbed_env(),
        capture_output=True,
        text=True,
        timeout=20.0,
    )
    assert res_chld.returncode == 9, (res_chld.returncode, res_chld.stderr)
    assert not (lock_chld / "held").exists()

    # 2. Inherited SIGHUP = SIG_IGN (`nohup`) is preserved.
    lock_hup = work / "nohup.lock"
    ready_hup = work / "nohup.ready"
    done_hup = work / "nohup.done"
    exec_ign_hup = (
        "import os, signal, sys; "
        "signal.signal(signal.SIGHUP, signal.SIG_IGN); "
        "os.execvp(sys.argv[1], sys.argv[1:])"
    )
    child_hup = (
        "from pathlib import Path; import sys, time; "
        "Path(sys.argv[1]).write_text('ready'); "
        "end = time.monotonic() + 10.0\n"
        "while time.monotonic() < end and not Path(sys.argv[2]).exists(): time.sleep(0.02)\n"
    )
    proc_hup = subprocess.Popen(
        [
            sys.executable,
            "-c",
            exec_ign_hup,
            *target.cli_argv,
            "run",
            "--no-fsync",
            str(lock_hup),
            "--",
            sys.executable,
            "-c",
            child_hup,
            str(ready_hup),
            str(done_hup),
        ],
        env=_scrubbed_env(),
    )
    try:
        _wait_until(ready_hup.exists, label="nohup child ready")
        proc_hup.send_signal(signal.SIGHUP)
        time.sleep(0.15)
        assert proc_hup.poll() is None, "nohup SIGHUP unexpectedly killed xflock"
        done_hup.write_text("ok")
        assert proc_hup.wait(timeout=15.0) == 0
    finally:
        if proc_hup.poll() is None:
            proc_hup.kill()
            proc_hup.wait(timeout=5.0)
    assert not (lock_hup / "held").exists()

    # 3. SIGTERM forwarded to child; wrapper waits for child cleanup before releasing lock.
    lock_term = work / "sigterm.lock"
    ready_term = work / "sigterm.ready"
    lock_held_at_end = work / "sigterm.held"
    child_term = (
        "from pathlib import Path; import signal, sys, time\n"
        "got = False\n"
        "def h(_s, _f):\n"
        "    global got; got = True\n"
        "signal.signal(signal.SIGTERM, h)\n"
        "Path(sys.argv[1]).write_text('ready')\n"
        "end = time.monotonic() + 10.0\n"
        "while not got and time.monotonic() < end: time.sleep(0.02)\n"
        "time.sleep(0.25)\n"
        "held_dir = Path(sys.argv[2]) / 'held'\n"
        "held = held_dir.is_dir() and any(held_dir.iterdir())\n"
        "Path(sys.argv[3]).write_text('yes' if held else 'no')\n"
    )
    proc_term = subprocess.Popen(
        [
            *target.cli_argv,
            "run",
            "--no-fsync",
            str(lock_term),
            "--",
            sys.executable,
            "-c",
            child_term,
            str(ready_term),
            str(lock_term),
            str(lock_held_at_end),
        ],
        env=_scrubbed_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        _wait_until(ready_term.exists, label="sigterm child ready")
        proc_term.send_signal(signal.SIGTERM)
        assert proc_term.wait(timeout=15.0) == 0
        assert lock_held_at_end.read_text(encoding="utf-8") == "yes"
        assert not (lock_term / "held").exists()
    finally:
        if proc_term.poll() is None:
            proc_term.kill()
            proc_term.wait(timeout=5.0)

    # 4. SIGQUIT-surviving child (non-TTY forwards SIGQUIT without killing wrapper).
    lock_quit = work / "sigquit.lock"
    ready_quit = work / "sigquit.ready"
    child_quit = (
        "from pathlib import Path; import signal, sys, time\n"
        "got = False\n"
        "def h(_s, _f):\n"
        "    global got; got = True\n"
        "signal.signal(signal.SIGQUIT, h)\n"
        "Path(sys.argv[1]).write_text('ready')\n"
        "end = time.monotonic() + 10.0\n"
        "while not got and time.monotonic() < end: time.sleep(0.02)\n"
        "print('survived-quit', flush=True)\n"
    )
    proc_quit = subprocess.Popen(
        [
            *target.cli_argv,
            "run",
            "--no-fsync",
            str(lock_quit),
            "--",
            sys.executable,
            "-c",
            child_quit,
            str(ready_quit),
        ],
        env=_scrubbed_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_until(ready_quit.exists, label="sigquit child ready")
        proc_quit.send_signal(signal.SIGQUIT)
        out_q, err_q = proc_quit.communicate(timeout=15.0)
        assert proc_quit.returncode == 0, (proc_quit.returncode, out_q, err_q)
        assert "survived-quit" in out_q
        assert not (lock_quit / "held").exists()
    finally:
        if proc_quit.poll() is None:
            proc_quit.kill()
            proc_quit.wait(timeout=5.0)

    # 5. Double-signal acquire rollback: contender dies by SIGTERM (WCE), holder untouched,
    # and no stage-* directory is stranded inside <lock>/.
    lock_dbl = work / "dblsig.lock"
    tok_holder = _valid_token("1111111111111111111")
    _write_raw_owner_lock(lock_dbl, tok_holder, _sample_owner_bytes(tok_holder))
    proc_wait = subprocess.Popen(
        [
            *target.cli_argv,
            "run",
            "--no-fsync",
            "-w",
            "10",
            "--poll-interval",
            "0.05",
            str(lock_dbl),
            "--",
            sys.executable,
            "-c",
            "print('never')",
        ],
        env=_scrubbed_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        _wait_until(
            lambda: any(p.name.startswith("stage-") for p in lock_dbl.iterdir()),
            label="waiter entered contention",
        )
        time.sleep(0.05)
        proc_wait.send_signal(signal.SIGTERM)
        time.sleep(0.01)
        with contextlib.suppress(ProcessLookupError):
            proc_wait.send_signal(signal.SIGTERM)
        rc_wait = proc_wait.wait(timeout=15.0)
        assert rc_wait == -signal.SIGTERM, f"expected WCE -SIGTERM, got {rc_wait}"
        assert (lock_dbl / "held" / f"owner-{tok_holder}.json").is_file()
        leftovers = [p.name for p in lock_dbl.iterdir() if p.name.startswith("stage-")]
        assert leftovers == [], f"stranded stage dirs: {leftovers}"
    finally:
        if proc_wait.poll() is None:
            proc_wait.kill()
            proc_wait.wait(timeout=5.0)

    # 6. Bash `for`-loop WCE termination on SIGINT.
    bash = shutil.which("bash")
    if bash is not None:
        lock_wce = work / "wce.lock"
        ready_wce = work / "wce.ready"
        cli_shell = " ".join(shlex.quote(p) for p in target.cli_argv)
        child_sleep = (
            "from pathlib import Path; import sys, time; "
            f"Path({str(ready_wce)!r}).write_text('ready'); time.sleep(10)"
        )
        loop_script = (
            f"for i in 1 2 3; do\n"
            f"  echo iter-$i\n"
            f"  {cli_shell} run --no-fsync {shlex.quote(str(lock_wce))} -- "
            f"{shlex.quote(sys.executable)} -c {shlex.quote(child_sleep)}\n"
            f"  echo after-$i\n"
            f"done\n"
        )
        proc_bash = subprocess.Popen(
            [bash, "-c", loop_script],
            env=_scrubbed_env(),
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            _wait_until(ready_wce.exists, label="bash loop child ready")
            # Send SIGINT to the whole process group (simulating Ctrl-C in a foreground loop).
            os.killpg(proc_bash.pid, signal.SIGINT)
            out_b, err_b = proc_bash.communicate(timeout=15.0)
            assert "iter-1" in out_b
            assert "iter-2" not in out_b, (out_b, err_b)
            assert "iter-3" not in out_b, (out_b, err_b)
            assert not (lock_wce / "held").exists()
        finally:
            if proc_bash.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc_bash.pid, signal.SIGKILL)
                proc_bash.wait(timeout=5.0)


def scenario_run_windows_batch_and_unsigned_exit(target: CliTarget, work: Path) -> None:
    if os.name != "nt":
        return

    lock = work / "win.lock"
    bat = work / "hello.cmd"
    bat.write_text("@echo off\r\necho batch-ok\r\n", encoding="ascii")

    # Extensionless PATHEXT batch name fails CreateProcessW (WinError 2 -> 127) with `cmd /c` hint.
    win_env = _scrubbed_env()
    win_env["PATH"] = f"{work}{os.pathsep}{win_env.get('PATH', '')}"
    rc, _out, err = _run_cli_text(
        target.cli_argv,
        ["run", "--no-fsync", str(lock), "--", "hello"],
        env=win_env,
    )
    assert rc == 127, (rc, err)
    assert "cmd /c" in err, err
    assert not (lock / "held").exists()

    # Non-PE regular file fails CreateProcessW (WinError 193 -> 126) and releases lock cleanly.
    not_exe = work / "not_an_exe.txt"
    not_exe.write_text("plain text\r\n", encoding="ascii")
    rc, _out, err = _run_cli_text(
        target.cli_argv, ["run", "--no-fsync", str(lock), "--", str(not_exe)]
    )
    assert rc == 126, (rc, err)
    assert err.startswith("xflock:")
    assert not (lock / "held").exists()

    # Invoking the `.cmd` script via `cmd /c` succeeds.
    rc, out, err = _run_cli_text(
        target.cli_argv, ["run", "--no-fsync", str(lock), "--", "cmd", "/c", str(bat)]
    )
    assert rc == 0, (rc, out, err)
    assert "batch-ok" in out
    assert not (lock / "held").exists()

    # Child exiting with Windows unsigned crash code >= 2**31 (0xC0000005).
    crash_code = "import ctypes; ctypes.windll.kernel32.ExitProcess(0xC0000005)"
    rc, _out, _err = _run_cli_text(
        target.cli_argv,
        ["run", "--no-fsync", str(lock), "--", sys.executable, "-c", crash_code],
    )
    assert (rc & 0xFFFFFFFF) == 0xC0000005, f"expected 0xC0000005, got {rc:#x}"
    assert not (lock / "held").exists()


def scenario_inspect_all_states_and_json_contract(target: CliTarget, work: Path) -> None:
    # 1. unlocked (existing parent & missing parent)
    unlocked = work / "free.lock"
    rc, out, err = _run_cli_text(target.cli_argv, ["inspect", "--json", str(unlocked)])
    assert rc == 0 and err == ""
    data = _parse_json(out, "unlocked")
    assert set(data) == _EXPECTED_INSPECT_JSON_KEYS
    assert data["schema"] == "xflock-cli/v1"
    assert data["command"] == "inspect"
    assert data["status"] == "unlocked"
    assert data["detail"] is None
    assert data["error"] is None

    missing_parent = work / "no_such_dir" / "free.lock"
    rc, out, _ = _run_cli_text(target.cli_argv, ["inspect", str(missing_parent), "--json"])
    assert rc == 0
    data = _parse_json(out, "missing_parent")
    assert data["status"] == "unlocked"
    assert data["detail"] == "parent directory does not exist"

    # 2. empty (<lock>/held exists with no entries inside a valid f02 container)
    empty_lock = work / "empty.lock"
    empty_lock.mkdir()
    (empty_lock / ".xflock-f02").write_bytes(b"")
    (empty_lock / "held").mkdir()
    rc, out, _ = _run_cli_text(target.cli_argv, ["inspect", "--json", str(empty_lock)])
    assert rc == 0
    assert _parse_json(out, "empty")["status"] == "empty"

    # 3. locked (running via live holder, and unknown via remote host)
    live_lock = work / "live.lock"
    ready = work / "live.ready"
    go = work / "live.go"
    holder_code = (
        "from pathlib import Path; import sys, time; "
        "Path(sys.argv[1]).write_text('r'); "
        "end = time.monotonic() + 15.0\n"
        "while time.monotonic() < end and not Path(sys.argv[2]).exists(): time.sleep(0.02)\n"
    )
    holder = subprocess.Popen(
        [
            *target.cli_argv,
            "run",
            "--no-fsync",
            str(live_lock),
            "--",
            sys.executable,
            "-c",
            holder_code,
            str(ready),
            str(go),
        ],
        env=_scrubbed_env(),
    )
    try:
        _wait_until(ready.exists, label="live inspect holder")
        rc, out, err = _run_cli_text(target.cli_argv, ["inspect", "--json", str(live_lock)])
        assert rc == 0 and err == ""
        data = _parse_json(out, "locked running")
        assert data["status"] == "locked"
        assert data["holder_state"] == "running"
        assert data["token"] == data["record_token"]
        assert set(data["owner"]) == _EXPECTED_OWNER_JSON_KEYS
        assert data["owner"]["xflock"] == "f02"

        rc_t, out_t, err_t = _run_cli_text(target.cli_argv, ["inspect", str(live_lock)])
        assert rc_t == 0 and err_t == ""
        assert "status: locked" in out_t
        assert "holder_state: running" in out_t
        assert "age: " in out_t

        go.write_text("go")
        assert holder.wait(timeout=15.0) == 0
    finally:
        go.write_text("go")
        if holder.poll() is None:
            holder.kill()
            holder.wait(timeout=5.0)

    remote_lock = work / "remote.lock"
    tok_r = _valid_token("2222222222222222222")
    _write_raw_owner_lock(remote_lock, tok_r, _sample_owner_bytes(tok_r, host="other.example"))
    rc, out, _ = _run_cli_text(target.cli_argv, ["inspect", "--json", str(remote_lock)])
    assert rc == 0
    data = _parse_json(out, "locked unknown")
    assert data["status"] == "locked"
    assert data["holder_state"] == "unknown"
    assert data["owner"]["host"] == "other.example"

    # 4. All 6 invalid_reason values.
    # 4a. foreign_entries (also verify >10-entry truncation & hint in text mode)
    fe_lock = work / "inv_fe.lock"
    tok_fe = _valid_token("3333333333333333333")
    _write_raw_owner_lock(fe_lock, tok_fe, _sample_owner_bytes(tok_fe))
    for i in range(12):
        (fe_lock / "held" / f"junk-{i:02d}.txt").write_text("j", encoding="utf-8")
    rc, out, _ = _run_cli_text(target.cli_argv, ["inspect", "--json", str(fe_lock)])
    assert rc == 0
    data = _parse_json(out, "invalid foreign_entries")
    assert data["status"] == "invalid"
    assert data["invalid_reason"] == "foreign_entries"
    assert data["token"] == tok_fe
    assert len(data["foreign_entries"]) == 12
    rc_fe_t, out_fe_t, _ = _run_cli_text(target.cli_argv, ["inspect", str(fe_lock)])
    assert rc_fe_t == 0
    assert "(+2 more)" in out_fe_t
    assert "xflock release" in out_fe_t

    # 4b. unsupported_format
    uf_lock = work / "inv_uf.lock"
    tok_uf = _valid_token("4444444444444444444")
    _write_raw_owner_lock(
        uf_lock,
        tok_uf,
        json.dumps({"xflock": "f99", "token": tok_uf, "pid": 1}).encode("ascii"),
    )
    rc, out, _ = _run_cli_text(target.cli_argv, ["inspect", "--json", str(uf_lock)])
    assert rc == 0
    data = _parse_json(out, "invalid unsupported_format")
    assert data["status"] == "invalid"
    assert data["invalid_reason"] == "unsupported_format"
    assert data["record_token"] == tok_uf
    rc_uf_t, out_uf_t, _ = _run_cli_text(target.cli_argv, ["inspect", str(uf_lock)])
    assert rc_uf_t == 0 and "upgrade xflock" in out_uf_t

    # 4c. unreadable_record (0-byte)
    ur_lock = work / "inv_ur.lock"
    tok_ur = _valid_token("5555555555555555555")
    _write_raw_owner_lock(ur_lock, tok_ur, b"")
    rc, out, _ = _run_cli_text(target.cli_argv, ["inspect", "--json", str(ur_lock)])
    assert rc == 0
    data = _parse_json(out, "invalid unreadable_record")
    assert data["status"] == "invalid"
    assert data["invalid_reason"] == "unreadable_record"
    assert data["token"] is None
    assert data["record_token"] == tok_ur
    rc_ur_t, out_ur_t, _ = _run_cli_text(target.cli_argv, ["inspect", str(ur_lock)])
    assert rc_ur_t == 0 and tok_ur in out_ur_t and "xflock release" in out_ur_t

    # 4d. multiple_owners
    mo_lock = work / "inv_mo.lock"
    t1 = _valid_token("6666666666666666666")
    t2 = _valid_token("7777777777777777777")
    _write_raw_owner_lock(mo_lock, t1, _sample_owner_bytes(t1))
    _write_raw_owner_lock(mo_lock, t2, _sample_owner_bytes(t2))
    rc, out, _ = _run_cli_text(target.cli_argv, ["inspect", "--json", str(mo_lock)])
    assert rc == 0
    data = _parse_json(out, "invalid multiple_owners")
    assert data["status"] == "invalid"
    assert data["invalid_reason"] == "multiple_owners"

    # 4e. not_a_lock
    nl_lock = work / "inv_nl.lock"
    nl_lock.mkdir()
    (nl_lock / "readme.txt").write_text("hi", encoding="utf-8")
    rc, out, _ = _run_cli_text(target.cli_argv, ["inspect", "--json", str(nl_lock)])
    assert rc == 0
    data = _parse_json(out, "invalid not_a_lock")
    assert data["status"] == "invalid"
    assert data["invalid_reason"] == "not_a_lock"
    assert data["foreign_entries"] == ["readme.txt"]

    # 4f. legacy_f01_lock
    f01_lock = work / "inv_f01.lock"
    f01_lock.mkdir()
    tok_f01 = _valid_token("8888888888888888888")
    (f01_lock / f"owner-{tok_f01}.json").write_bytes(
        json.dumps({"xflock": "f01", "token": tok_f01, "pid": 1}).encode("ascii")
    )
    rc, out, _ = _run_cli_text(target.cli_argv, ["inspect", "--json", str(f01_lock)])
    assert rc == 0
    data = _parse_json(out, "invalid legacy_f01_lock")
    assert data["status"] == "invalid"
    assert data["invalid_reason"] == "legacy_f01_lock"
    assert data["record_token"] == tok_f01

    # 5. Exit 74 on regular file at <LOCK_PATH> (`status: null`, `not_a_directory`).
    reg = work / "file.lock"
    reg.write_text("not a dir", encoding="utf-8")
    rc, out, err = _run_cli_text(target.cli_argv, ["inspect", "--json", str(reg)])
    assert rc == 74 and err == ""
    data = _parse_json(out, "inspect not_a_directory")
    assert set(data) == _EXPECTED_INSPECT_JSON_KEYS
    assert data["status"] is None
    assert data["error"]["kind"] == "not_a_directory"

    # 6. `--` separator for parent dir starting with `-`.
    dash_parent = work / "-dashdir"
    dash_parent.mkdir()
    rc, out, err = _run_cli_text(
        target.cli_argv, ["inspect", "--json", "--", "-dashdir/app.lock"], cwd=work
    )
    assert rc == 0 and err == ""
    assert _parse_json(out, "dash parent")["status"] == "unlocked"

    # 7. Escaped control characters in text output (POSIX).
    if os.name == "posix":
        esc_lock = work / "esc.lock"
        esc_lock.mkdir()
        (esc_lock / "evil\x1b[31m.txt").write_text("x", encoding="utf-8")
        rc, out, _ = _run_cli_text(target.cli_argv, ["inspect", str(esc_lock)])
        assert rc == 0
        assert "\x1b" not in out
        assert "\\x1b" in out

        # Non-UTF-8 parent path on Linux/POSIX where FS accepts raw bytes.
        raw_parent = os.fsencode(work) + b"/nonutf8_\xff_dir"
        try:
            os.mkdir(raw_parent)
        except OSError:
            pass
        else:
            raw_lock = os.fsdecode(raw_parent + b"/a.lock")
            rc_nu, out_nu, err_nu = _run_cli_text(target.cli_argv, ["inspect", "--json", raw_lock])
            assert rc_nu == 0, (rc_nu, out_nu, err_nu)
            data_nu = _parse_json(out_nu, "non-utf8 parent")
            assert data_nu["status"] == "unlocked"
            assert "\ufffd" in data_nu["lock_path"]


def scenario_release_contract_and_0byte_recovery(target: CliTarget, work: Path) -> None:
    # 1. Invalid --token exits 64 without emitting partial JSON.
    rc, out, err = _run_cli_text(
        target.cli_argv,
        ["release", "--json", "--token", "not-a-valid-token", str(work / "x.lock")],
    )
    assert rc == 64
    assert out == ""
    assert err.startswith("xflock:")

    # 2. Wrong token (ABA safety) -> exit 1, released: false, real owner untouched.
    lock = work / "rel.lock"
    tok_real = _valid_token("aaaaaaaaaaaaaaaaaaa")
    tok_wrong = _valid_token("bbbbbbbbbbbbbbbbbbb")
    _write_raw_owner_lock(lock, tok_real, _sample_owner_bytes(tok_real))

    rc, out, err = _run_cli_text(
        target.cli_argv, ["release", "--json", "--token", tok_wrong, str(lock)]
    )
    assert rc == 1 and err == ""
    data = _parse_json(out, "release wrong token")
    assert set(data) == _EXPECTED_RELEASE_JSON_KEYS
    assert data["schema"] == "xflock-cli/v1"
    assert data["command"] == "release"
    assert data["released"] is False
    assert data["error"] is None
    assert (lock / "held" / f"owner-{tok_real}.json").is_file()

    # 3. Exact token -> exit 0, released: true, held/ removed, container stays.
    rc, out, err = _run_cli_text(
        target.cli_argv, ["release", str(lock), "--token", tok_real, "--json"]
    )
    assert rc == 0 and err == ""
    data = _parse_json(out, "release exact token")
    assert data["released"] is True
    assert data["error"] is None
    assert not (lock / "held").exists() and (lock / ".xflock-f02").is_file()

    # 4. Foreign entries leftover -> exit 73, released: true, foreign_entries populated.
    lock_fe = work / "rel_fe.lock"
    tok_fe = _valid_token("ccccccccccccccccccc")
    _write_raw_owner_lock(lock_fe, tok_fe, _sample_owner_bytes(tok_fe))
    (lock_fe / "held" / "keep.txt").write_text("foreign", encoding="utf-8")
    rc, out, err = _run_cli_text(
        target.cli_argv, ["release", "--json", "--token", tok_fe, str(lock_fe)]
    )
    assert rc == 73 and err == ""
    data = _parse_json(out, "release foreign entries")
    assert data["released"] is True
    assert data["foreign_entries"] == ["keep.txt"]
    assert data["error"]["kind"] == "foreign_entries_leftover"
    assert [p.name for p in (lock_fe / "held").iterdir()] == ["keep.txt"]

    # 5. Regular file at <LOCK_PATH> -> exit 74, released: null.
    reg = work / "rel_file.lock"
    reg.write_text("not dir", encoding="utf-8")
    rc, out, err = _run_cli_text(
        target.cli_argv, ["release", "--json", "--token", tok_fe, str(reg)]
    )
    assert rc == 74 and err == ""
    data = _parse_json(out, "release not_a_directory")
    assert data["released"] is None
    assert data["error"]["kind"] == "not_a_directory"

    # 5b. Text-mode release exits (0, 1, 73, 74).
    lock_txt = work / "rel_txt.lock"
    tok_txt = _valid_token("1234567890abcdefghi")
    _write_raw_owner_lock(lock_txt, tok_txt, _sample_owner_bytes(tok_txt))
    rc_t1, out_t1, err_t1 = _run_cli_text(
        target.cli_argv, ["release", "--token", tok_wrong, str(lock_txt)]
    )
    assert rc_t1 == 1 and out_t1 == "" and "token not held" in err_t1
    rc_t0, out_t0, err_t0 = _run_cli_text(
        target.cli_argv, ["release", "--token", tok_txt, str(lock_txt)]
    )
    assert rc_t0 == 0 and err_t0 == "" and f"token={tok_txt}" in out_t0

    lock_txt_fe = work / "rel_txt_fe.lock"
    _write_raw_owner_lock(lock_txt_fe, tok_txt, _sample_owner_bytes(tok_txt))
    (lock_txt_fe / "held" / "extra.txt").write_text("x", encoding="utf-8")
    rc_t73, out_t73, err_t73 = _run_cli_text(
        target.cli_argv, ["release", "--token", tok_txt, str(lock_txt_fe)]
    )
    assert rc_t73 == 73 and out_t73 == "" and "extra.txt" in err_t73

    rc_t74, out_t74, err_t74 = _run_cli_text(
        target.cli_argv, ["release", "--token", tok_txt, str(reg)]
    )
    assert rc_t74 == 74 and out_t74 == "" and err_t74.startswith("xflock:")

    # 6. End-to-end 0-byte record recovery: inspect -> record_token -> release -> unlocked.
    lock_zero = work / "zero.lock"
    tok_zero = _valid_token("ddddddddddddddddddd")
    _write_raw_owner_lock(lock_zero, tok_zero, b"")
    rc1, out1, _ = _run_cli_text(target.cli_argv, ["inspect", "--json", str(lock_zero)])
    assert rc1 == 0
    insp1 = _parse_json(out1, "zero inspect")
    assert insp1["invalid_reason"] == "unreadable_record"
    rec_tok = insp1["record_token"]
    assert rec_tok == tok_zero

    rc2, out2, _ = _run_cli_text(
        target.cli_argv, ["release", "--json", "--token", rec_tok, str(lock_zero)]
    )
    assert rc2 == 0
    assert _parse_json(out2, "zero release")["released"] is True

    rc3, out3, _ = _run_cli_text(target.cli_argv, ["inspect", "--json", str(lock_zero)])
    assert rc3 == 0
    assert _parse_json(out3, "zero post-release")["status"] == "unlocked"

    # 7. `--` separator for parent dir starting with `-`.
    dash_parent = work / "-reldir"
    dash_parent.mkdir()
    rc, out, _ = _run_cli_text(
        target.cli_argv,
        ["release", "--json", "--token", tok_zero, "--", "-reldir/app.lock"],
        cwd=work,
    )
    assert rc == 1
    assert _parse_json(out, "release dash parent")["released"] is False


def scenario_clean_subcommand(target: CliTarget, work: Path) -> None:
    # 1. Absent container -> exit 1, cleaned: false
    absent = work / "absent.lock"
    rc, out, err = _run_cli_text(target.cli_argv, ["clean", "--json", str(absent)])
    assert rc == 1 and err == ""
    data = _parse_json(out, "clean absent")
    assert set(data) == _EXPECTED_CLEAN_JSON_KEYS
    assert data["schema"] == "xflock-cli/v1"
    assert data["command"] == "clean"
    assert data["cleaned"] is False
    assert data["invalid_reason"] is None
    assert data["entries"] == []
    assert data["error"] is None

    # 2. Idle f02 container -> exit 0, cleaned: true, directory removed
    idle = work / "idle.lock"
    rc_run, _, err_run = _run_cli_text(
        target.cli_argv,
        ["run", "--no-fsync", str(idle), "--", sys.executable, "-c", "pass"],
    )
    assert rc_run == 0, err_run
    assert (idle / ".xflock-f02").is_file()
    rc, out, err = _run_cli_text(target.cli_argv, ["clean", "--json", str(idle)])
    assert rc == 0 and err == ""
    data = _parse_json(out, "clean idle")
    assert set(data) == _EXPECTED_CLEAN_JSON_KEYS
    assert data["cleaned"] is True
    assert data["error"] is None
    assert not idle.exists()

    # 3. Non-empty container -> exit 74, invalid_reason="not_empty", marker preserved
    busy = work / "busy.lock"
    tok_b = _valid_token("fffffffffffffffffff")
    _write_raw_owner_lock(busy, tok_b, _sample_owner_bytes(tok_b))
    rc, out, err = _run_cli_text(target.cli_argv, ["clean", "--json", str(busy)])
    assert rc == 74 and err == ""
    data = _parse_json(out, "clean busy")
    assert data["cleaned"] is None
    assert data["invalid_reason"] == "not_empty"
    assert data["entries"] == ["held"]
    assert data["error"]["kind"] == "invalid_container"
    assert (busy / ".xflock-f02").is_file()

    # 4. Non-lock directory -> exit 74, invalid_reason="not_a_lock"
    foreign = work / "foreign.lock"
    foreign.mkdir()
    (foreign / "data.txt").write_text("keep", encoding="utf-8")
    rc, out, err = _run_cli_text(target.cli_argv, ["clean", "--json", str(foreign)])
    assert rc == 74 and err == ""
    data = _parse_json(out, "clean foreign")
    assert data["cleaned"] is None
    assert data["invalid_reason"] == "not_a_lock"
    assert data["error"]["kind"] == "invalid_container"
    assert (foreign / "data.txt").is_file()

    # 5. Legacy f01 lock -> exit 74, invalid_reason="legacy_f01_lock"
    f01 = work / "f01.lock"
    f01.mkdir()
    tok_f = _valid_token("9999999999999999999")
    (f01 / f"owner-{tok_f}.json").write_bytes(b"{}")
    rc, out, err = _run_cli_text(target.cli_argv, ["clean", "--json", str(f01)])
    assert rc == 74 and err == ""
    data = _parse_json(out, "clean legacy f01")
    assert data["cleaned"] is None
    assert data["invalid_reason"] == "legacy_f01_lock"
    assert data["error"]["kind"] == "invalid_container"
    assert (f01 / f"owner-{tok_f}.json").is_file()


def scenario_module_entrypoint_and_cwd_shadow_isolation(target: CliTarget, work: Path) -> None:
    if target.module_argv is None:
        return
    shadow_dir = work / "shadow_cwd"
    shadow_dir.mkdir()
    (shadow_dir / "json.py").write_text(
        "raise RuntimeError('cwd json shadowed stdlib!')\n", encoding="utf-8"
    )

    rc, out, err = _run_cli_text(target.module_argv, ["--version"], cwd=shadow_dir)
    assert rc == 0 and err == ""
    assert _VERSION_RE.fullmatch(out), out

    lock = shadow_dir / "mod.lock"
    rc, out, err = _run_cli_text(
        target.module_argv,
        ["run", "--no-fsync", str(lock), "--", sys.executable, "-c", "print('mod-ok')"],
        cwd=shadow_dir,
    )
    assert rc == 0 and err == ""
    assert out.strip() == "mod-ok"

    rc, out, err = _run_cli_text(
        target.module_argv, ["inspect", "--json", str(lock)], cwd=shadow_dir
    )
    assert rc == 0 and err == ""
    assert _parse_json(out, "module inspect")["status"] == "unlocked"

    tok = _valid_token("eeeeeeeeeeeeeeeeeee")
    rc, out, err = _run_cli_text(
        target.module_argv,
        ["release", "--json", "--token", tok, str(lock)],
        cwd=shadow_dir,
    )
    assert rc == 1 and err == ""
    assert _parse_json(out, "module release")["released"] is False


SCENARIOS: tuple[tuple[str, Callable[[CliTarget, Path], None]], ...] = (
    ("version_and_help", scenario_version_and_help),
    ("run_basic_and_options", scenario_run_basic_and_options),
    ("run_contention_and_conflict_codes", scenario_run_contention_and_conflict_codes),
    ("run_strict_parsing_and_usage_errors", scenario_run_strict_parsing_and_usage_errors),
    ("run_binary_stdio_and_inherited_fds", scenario_run_binary_stdio_and_inherited_fds),
    ("run_spawn_failure_126_and_127", scenario_run_spawn_failure_126_and_127),
    ("run_release_failure_precedence", scenario_run_release_failure_precedence),
    (
        "run_direct_child_lifetime_and_self_reexec",
        scenario_run_direct_child_lifetime_and_self_reexec,
    ),
    ("run_posix_signals", scenario_run_posix_signals),
    ("run_windows_batch_and_unsigned_exit", scenario_run_windows_batch_and_unsigned_exit),
    ("inspect_all_states_and_json_contract", scenario_inspect_all_states_and_json_contract),
    ("release_contract_and_0byte_recovery", scenario_release_contract_and_0byte_recovery),
    ("clean_subcommand", scenario_clean_subcommand),
    (
        "module_entrypoint_and_cwd_shadow_isolation",
        scenario_module_entrypoint_and_cwd_shadow_isolation,
    ),
)


def run_suite(target: CliTarget) -> int:
    passed = 0
    failed: list[tuple[str, str]] = []
    with tempfile.TemporaryDirectory(prefix="xflock-cli-conf-") as root_str:
        root = Path(root_str)
        for name, fn in SCENARIOS:
            work = root / name
            work.mkdir()
            try:
                fn(target, work)
            except BaseException as exc:  # noqa: BLE001
                failed.append((name, f"{type(exc).__name__}: {exc}"))
                print(f"FAIL {name}: {type(exc).__name__}: {exc}", flush=True)
            else:
                passed += 1
                print(f"PASS {name}", flush=True)

    print(
        f"CLI conformance summary: {passed}/{len(SCENARIOS)} passed, {len(failed)} failed",
        flush=True,
    )
    if failed or passed == 0:
        return 1
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run black-box CLI conformance suite against xflock CLI entry points."
    )
    parser.add_argument(
        "--build-python-wheel",
        action="store_true",
        help="Build Python wheel offline into an isolated venv and test both xflock and python -P -m xflock.",
    )
    parser.add_argument(
        "--cli-cmd",
        default=None,
        help="Explicit CLI command string to test (e.g. '/path/to/xflock').",
    )
    parser.add_argument(
        "--module-cmd",
        default=None,
        help="Optional module invocation command string (e.g. '/path/to/python -P -m xflock').",
    )
    args = parser.parse_args(argv)

    if args.build_python_wheel and args.cli_cmd is not None:
        parser.error("cannot combine --build-python-wheel with --cli-cmd")
    if not args.build_python_wheel and args.cli_cmd is None:
        parser.error("pass either --build-python-wheel or --cli-cmd")

    with contextlib.ExitStack() as stack:
        if args.build_python_wheel:
            target = stack.enter_context(build_packaged_python_cli())
        else:
            assert isinstance(args.cli_cmd, str)
            cli_argv = _preflight_cmd(_split_cmd(args.cli_cmd), label="--cli-cmd")
            mod_argv = (
                None
                if not isinstance(args.module_cmd, str)
                else _preflight_cmd(_split_cmd(args.module_cmd), label="--module-cmd")
            )
            target = CliTarget(cli_argv=cli_argv, module_argv=mod_argv)
        return run_suite(target)


if __name__ == "__main__":
    raise SystemExit(main())
