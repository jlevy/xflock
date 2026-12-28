"""
Zero-dependency Tier 2 black-box conformance and cross-language parity runner.

Executes every scenario in the files that `SCENARIO_FILES` lists on isolated
temporary workspaces (`mktemp -d` copies) per configured driver, captures normalized
full directory trees and structured step outputs, verifies failure-path retry idempotency,
and when 2+ drivers are supplied compares live `identity` output and classifies full
scenario parity diffs through `conformance/parity_classes.py`.

Driver paths must be explicit (via `--driver <name>=<cmd>` or `XFLOCK_DRIVER_<NAME>`).
Bare `PATH` fallback is forbidden so parity runs always exercise verified packaged artifacts.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import contextlib
import functools
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from collections.abc import Generator, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

CONFORMANCE_DIR = Path(__file__).resolve().parent
REPO_ROOT = CONFORMANCE_DIR.parent
# The scenario files, relative to the repository root. The gates in `devtools/` count only these.
SCENARIO_FILES = ("conformance/scenarios/core_scenarios.json",)

if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from conformance import parity_classes  # noqa: E402

_TOKEN_PAT = r"[0-9]{8}T[0-9]{6}Z-[0-9]{6}-[0-9a-z]{1,24}"
_TOKEN_RE = re.compile(rf"^{_TOKEN_PAT}$")
_ANY_TOKEN_RE = re.compile(_TOKEN_PAT)
_PID_IN_MSG_RE = re.compile(r"\bpid=[0-9]+\b")
_AGE_IN_MSG_RE = re.compile(r"\bage=[0-9]+(?:\.[0-9]+)?s\b")
_DETERMINISTIC_EARLIER_BOOT_UUIDS = (
    "00000000-0000-4000-8000-000000000001",
    "00000000-0000-4000-8000-000000000002",
)
_OWNER_FILE_RE = re.compile(rf"^owner-({_TOKEN_PAT})\.json$")
_STAGE_DIR_RE = re.compile(rf"^stage-({_TOKEN_PAT})$")
_CLEAN_DIR_RE = re.compile(rf"^clean-({_TOKEN_PAT})$")
_RETIRE_FILE_RE = re.compile(rf"^retire-({_TOKEN_PAT})\.json$")
_VAR_RE = re.compile(r"\{\{([A-Za-z0-9_]+)\}\}")
_BASE36_CHARS = "0123456789abcdefghijklmnopqrstuvwxyz"

_SCRUB_ENV_KEYS = frozenset(
    {
        "PYTHONPATH",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "UV_EXCLUDE_NEWER",
        "NODE_OPTIONS",
        "CARGO_TARGET_DIR",
    }
)

# The one capability that needs `sudo`. Without `--require-capabilities` naming it, or this
# environment variable set to 1, the runner neither probes nor uses it.
TWO_UIDS = "linux_hidepid_two_uid"
SUDO_SWITCH = "XFLOCK_CONFORMANCE_SUDO"

# Every capability that a driver reports, `_probe_host_capabilities` finds, or a scenario needs.
# Any other name is an error: a scenario that needs it would be skipped on every host.
CAPABILITIES = frozenset(
    {
        "backslash_in_names",
        "case_insensitive_fs",
        "fifo",
        "fork",
        "posix_mode",
        "symlink",
        "verified_local_fs",
        TWO_UIDS,
    }
)

_ENV_DRIVER_MAP = (
    ("python", "XFLOCK_DRIVER_PYTHON"),
    ("rust", "XFLOCK_DRIVER_RUST"),
    ("typescript", "XFLOCK_DRIVER_TS"),
)


@dataclass(frozen=True)
class DriverSpec:
    name: str
    argv: tuple[str, ...]
    raw: str


def _scrubbed_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k not in _SCRUB_ENV_KEYS}


def _random_base36(bits: int = 72) -> str:
    n = secrets.randbits(bits)
    if n == 0:
        return "0"
    digits: list[str] = []
    while n > 0:
        n, rem = divmod(n, 36)
        digits.append(_BASE36_CHARS[rem])
    return "".join(reversed(digits))


def _make_token(prefix: str = "now") -> str:
    if prefix == "ancient":
        return f"20000101T000000Z-000000-{_random_base36(64)}"
    now = datetime.now(UTC)
    return f"{now:%Y%m%dT%H%M%SZ}-{now.microsecond:06d}-{_random_base36(64)}"


# Windows gives the PID of an ended process to the next one, unless a handle to it is open.
_ended_processes: list[subprocess.Popen[bytes]] = []


def _spawn_guaranteed_dead_pid() -> int:
    proc = subprocess.Popen(
        [sys.executable, "-c", "pass"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    proc.wait(timeout=15.0)
    assert proc.pid > 0
    _ended_processes.append(proc)
    return proc.pid


def _split_driver_cmd(raw_cmd: str) -> list[str]:
    parts = shlex.split(raw_cmd, posix=(os.name != "nt"))
    if os.name == "nt":
        cleaned: list[str] = []
        for token in parts:
            if len(token) >= 2 and token[0] == token[-1] and token[0] in {'"', "'"}:
                cleaned.append(token[1:-1])
            else:
                cleaned.append(token)
        return cleaned
    return parts


def _readline_with_timeout(proc: subprocess.Popen[str], *, timeout: float = 30.0) -> str:
    """Read one stdout line from a child process with a bounded wait timeout."""
    assert proc.stdout is not None
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        fut = pool.submit(proc.stdout.readline)
        try:
            return fut.result(timeout=timeout)
        except concurrent.futures.TimeoutError as exc:
            _terminate_proc(proc)
            raise TimeoutError(f"driver stdout readline timed out after {timeout:.1f}s") from exc


def _terminate_proc(proc: subprocess.Popen[str], holder_pid: int | None = None) -> None:
    if os.name == "posix":
        if holder_pid is not None and holder_pid != proc.pid:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.kill(holder_pid, signal.SIGKILL)
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(proc.pid, signal.SIGKILL)
    with contextlib.suppress(OSError):
        if proc.poll() is None:
            proc.kill()
    with contextlib.suppress(subprocess.TimeoutExpired, OSError):
        proc.wait(timeout=5.0)
    _close_proc_pipes(proc)


def _close_proc_pipes(proc: subprocess.Popen[str]) -> None:
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            with contextlib.suppress(OSError):
                stream.close()


def parse_and_preflight_driver(name: str, raw_cmd: str) -> DriverSpec:
    """Parse a driver command and verify its executable path explicitly (no PATH fallback)."""
    norm_name = "typescript" if name == "ts" else name
    parts = _split_driver_cmd(raw_cmd)
    if not parts:
        raise ValueError(f"empty command for driver {norm_name!r}")
    exe_raw = parts[0]
    if "/" not in exe_raw and "\\" not in exe_raw and not Path(exe_raw).is_absolute():
        raise ValueError(
            f"driver {norm_name!r} executable must be an explicit path (no PATH fallback): "
            f"{exe_raw!r}"
        )
    exe_path = Path(exe_raw)
    if not exe_path.is_file():
        raise FileNotFoundError(f"driver {norm_name!r} executable not found: {exe_path}")
    if os.name == "posix" and not os.access(exe_path, os.X_OK):
        raise PermissionError(f"driver {norm_name!r} executable is not executable: {exe_path}")
    # Preflight script argument if the first non-flag argument looks like a script file.
    for arg in parts[1:]:
        if arg.startswith("-"):
            continue
        if arg.endswith((".py", ".mjs", ".js", ".cjs")):
            script_path = Path(arg)
            if not script_path.is_file():
                raise FileNotFoundError(
                    f"driver {norm_name!r} script argument not found: {script_path}"
                )
        break
    return DriverSpec(name=norm_name, argv=tuple(parts), raw=raw_cmd)


def resolve_drivers(
    cli_drivers: list[str] | None,
    *,
    extra_drivers: list[DriverSpec] | None = None,
) -> list[DriverSpec]:
    specs: list[DriverSpec] = list(extra_drivers or [])
    seen = {d.name for d in specs}
    if cli_drivers:
        for item in cli_drivers:
            if "=" not in item:
                raise ValueError(f"--driver must be in <name>=<cmd> form, got {item!r}")
            name, cmd = item.split("=", 1)
            spec = parse_and_preflight_driver(name.strip(), cmd.strip())
            if spec.name in seen:
                raise ValueError(f"duplicate driver surface: {spec.name!r}")
            seen.add(spec.name)
            specs.append(spec)
    elif not specs:
        for name, env_var in _ENV_DRIVER_MAP:
            raw = os.environ.get(env_var, "").strip()
            if raw:
                spec = parse_and_preflight_driver(name, raw)
                seen.add(spec.name)
                specs.append(spec)
    if not specs:
        raise ValueError(
            "no conformance drivers configured; pass --driver <name>=<cmd>, "
            "--build-python-wheel, or set XFLOCK_DRIVER_PYTHON / XFLOCK_DRIVER_RUST / "
            "XFLOCK_DRIVER_TS"
        )
    return specs


@contextlib.contextmanager
def build_packaged_python_driver(repo_root: Path = REPO_ROOT) -> Generator[DriverSpec, None, None]:
    """Build the Python wheel offline and install it into an isolated temp venv."""
    with tempfile.TemporaryDirectory(prefix="xflock-wheel-driver-") as tmp_str:
        tmp_dir = Path(tmp_str)
        dist_dir = tmp_dir / "dist"
        venv_dir = tmp_dir / "venv"
        uv_env = _scrubbed_env()
        uv_toml = repo_root / "python" / "uv.toml"
        if uv_toml.is_file():
            uv_env["UV_CONFIG_FILE"] = str(uv_toml.resolve())

        # Resolve the locked Python interpreter inside an isolated temp build venv so
        # we never mutate the workspace's `python/.venv` in place.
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
        venv_python = (
            venv_dir / "Scripts" / "python.exe" if os.name == "nt" else venv_dir / "bin" / "python"
        )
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
        # Keep `venv_python` unresolved (abspath only) so Python reads `venv/pyvenv.cfg`!
        venv_python_abs = os.path.abspath(venv_python)
        driver_script = (repo_root / "python" / "tests" / "conformance_driver.py").resolve()
        spec = DriverSpec(
            name="python",
            argv=(venv_python_abs, "-I", str(driver_script)),
            raw=f"{venv_python_abs} -I {driver_script}",
        )
        # Verify the driver actually imports xflock from inside venv_dir (not source tree!).
        meta = run_driver_json(spec, ["meta"])[1]
        artifact = Path(str(meta["artifact"])).resolve()
        if not artifact.is_relative_to(venv_dir.resolve()):
            raise RuntimeError(
                f"packaged python driver imported xflock outside isolated venv: {artifact}"
            )
        yield spec


@contextlib.contextmanager
def build_packaged_ts_driver(repo_root: Path = REPO_ROOT) -> Generator[DriverSpec, None, None]:
    """Build and pack the TypeScript npm tarball and install it offline outside the checkout."""
    ts_dir = repo_root / "typescript"
    pnpm_exe = shutil.which("pnpm")
    npm_exe = shutil.which("npm")
    node_exe = shutil.which("node")
    if pnpm_exe is None or npm_exe is None or node_exe is None:
        raise FileNotFoundError(
            "pnpm, npm, and node executables are required for --build-ts-package"
        )
    env = _scrubbed_env()
    subprocess.run([pnpm_exe, "run", "build"], cwd=ts_dir, env=env, check=True)
    with tempfile.TemporaryDirectory(prefix="xflock-ts-driver-") as tmp_str:
        tmp_dir = Path(tmp_str).resolve()
        pack_dir = tmp_dir / "pack"
        install_dir = tmp_dir / "install"
        pack_dir.mkdir()
        install_dir.mkdir()
        subprocess.run(
            [pnpm_exe, "pack", "--pack-destination", str(pack_dir)],
            cwd=ts_dir,
            env=env,
            check=True,
        )
        tarballs = sorted(pack_dir.glob("xflock-*.tgz"))
        if len(tarballs) != 1:
            raise RuntimeError(f"expected 1 xflock-*.tgz in {pack_dir}, found {tarballs}")
        tarball = tarballs[0].resolve()
        (install_dir / "package.json").write_text(
            json.dumps({"name": "xflock-conformance-consumer", "private": True, "type": "module"})
            + "\n",
            encoding="utf-8",
        )
        subprocess.run(
            [
                npm_exe,
                "install",
                "--offline",
                "--no-audit",
                "--no-fund",
                "--ignore-scripts",
                str(tarball),
            ],
            cwd=install_dir,
            env=env,
            check=True,
        )
        installed_entry = (install_dir / "node_modules" / "xflock" / "dist" / "index.mjs").resolve()
        if not installed_entry.is_file():
            raise FileNotFoundError(f"packed TypeScript entry missing: {installed_entry}")
        driver_script = (ts_dir / "tests" / "conformance_driver.mjs").resolve()
        node_abs = str(Path(node_exe).resolve())
        spec = DriverSpec(
            name="typescript",
            argv=(node_abs, str(driver_script), "--module", str(installed_entry)),
            raw=f"{node_abs} {driver_script} --module {installed_entry}",
        )
        meta = run_driver_json(spec, ["meta"])[1]
        artifact = Path(str(meta["artifact"])).resolve()
        if not artifact.is_relative_to(install_dir):
            raise RuntimeError(
                f"packaged typescript driver imported xflock outside isolated install: {artifact}"
            )
        yield spec


@contextlib.contextmanager
def build_packaged_rust_driver(repo_root: Path = REPO_ROOT) -> Generator[DriverSpec, None, None]:
    """Package the Rust `.crate`, unpack outside the checkout, and build its conformance driver."""
    rust_dir = repo_root / "rust"
    cargo_exe = shutil.which("cargo")
    if cargo_exe is None:
        raise FileNotFoundError("cargo executable is required for --build-rust-crate")
    env = _scrubbed_env()
    with tempfile.TemporaryDirectory(prefix="xflock-rust-driver-") as tmp_str:
        tmp_dir = Path(tmp_str).resolve()
        pkg_target = tmp_dir / "pkg-target"
        pkg_env = dict(env)
        pkg_env["CARGO_TARGET_DIR"] = str(pkg_target)
        subprocess.run(
            [cargo_exe, "package", "--locked", "--offline", "--no-verify", "--allow-dirty"],
            cwd=rust_dir,
            env=pkg_env,
            check=True,
        )
        crates = sorted((pkg_target / "package").glob("xflock-*.crate"))
        if len(crates) != 1:
            raise RuntimeError(
                f"expected 1 xflock-*.crate in {pkg_target / 'package'}, found {crates}"
            )
        crate_path = crates[0].resolve()

        unpack_dir = tmp_dir / "unpacked"
        unpack_dir.mkdir()
        with tarfile.open(crate_path, "r:gz") as tf:
            tf.extractall(unpack_dir, filter="data")
        roots = [p for p in unpack_dir.iterdir() if p.is_dir()]
        if len(roots) != 1:
            raise RuntimeError(f"expected 1 unpacked crate dir in {unpack_dir}, found {roots}")
        crate_root = roots[0].resolve()
        unpacked_lock = crate_root / "Cargo.lock"
        if not unpacked_lock.is_file():
            shutil.copy2(rust_dir / "Cargo.lock", unpacked_lock)

        subprocess.run(
            [
                cargo_exe,
                "build",
                "--locked",
                "--offline",
                "--example",
                "xflock-conformance-driver",
            ],
            cwd=crate_root,
            env=env,
            check=True,
        )
        exe_name = (
            "xflock-conformance-driver.exe" if os.name == "nt" else "xflock-conformance-driver"
        )
        driver_bin = (crate_root / "target" / "debug" / "examples" / exe_name).resolve()
        if not driver_bin.is_file():
            raise FileNotFoundError(f"packaged rust conformance driver missing: {driver_bin}")
        spec = DriverSpec(
            name="rust",
            argv=(str(driver_bin),),
            raw=str(driver_bin),
        )
        meta = run_driver_json(spec, ["meta"])[1]
        raw_artifact = str(meta["artifact"])
        if raw_artifact.startswith("\\\\?\\UNC\\"):
            raw_artifact = "\\\\" + raw_artifact[len("\\\\?\\UNC\\") :]
        elif raw_artifact.startswith("\\\\?\\"):
            raw_artifact = raw_artifact[len("\\\\?\\") :]
        artifact = Path(raw_artifact).resolve()
        if not artifact.is_relative_to(tmp_dir):
            raise RuntimeError(
                f"packaged rust driver resolved artifact outside isolated unpack: {artifact}"
            )
        yield spec


# The timer keeps running in the command.
_EXEC_WITH_LIMIT_AND_ENV = (
    "import json, os, signal, sys; "
    "signal.setitimer(signal.ITIMER_REAL, float(sys.argv[1])); "
    "os.execvpe(sys.argv[2], sys.argv[2:], json.load(sys.stdin))"
)
_HIDEPID_SH = (
    "mount -t proc -o hidepid=2 proc /proc && uid=$1 && gid=$2 && shift 2 && "
    'exec setpriv --reuid="$uid" --regid="$gid" --init-groups "$@"'
)


def _run_behind_hidepid(argv: Sequence[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
    """
    Run a command as this user behind a procfs mounted with `hidepid=2`.

    The mount is made in a private mount namespace, so the host's `/proc` stays as it is.
    `sudo` resets the environment. The command gets the runner's own back through a pipe, so no
    value appears in a file or on a command line.

    The command limits its own time, with `SIGALRM`. To kill `sudo` from here is not always
    permitted, and would leave its command running.
    """
    if sys.platform == "win32":
        raise RuntimeError("hidepid is a Linux procfs option")
    with subprocess.Popen(
        [
            # Before util-linux 2.27, `private` is not the default.
            *("sudo", "-n", "unshare", "--mount", "--propagation", "private"),
            *("sh", "-c", _HIDEPID_SH, "sh"),
            *(str(os.getuid()), str(os.getgid())),
            *(sys.executable, "-I", "-c", _EXEC_WITH_LIMIT_AND_ENV, str(timeout), *argv),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as proc:
        stdout, stderr = proc.communicate(json.dumps(_scrubbed_env()))
    if proc.returncode in (-signal.SIGALRM, 128 + signal.SIGALRM):
        raise subprocess.TimeoutExpired(list(argv), timeout, stdout, stderr)
    return subprocess.CompletedProcess(list(argv), proc.returncode, stdout, stderr)


def can_hide_a_second_uid() -> bool:
    """
    Probe `linux_hidepid_two_uid`: `sudo` without a password, and `hidepid` per mount.

    This runs `sudo`, so call it only when the person who started the runner asked for it.
    """
    if sys.platform != "linux" or os.geteuid() == 0:
        return False
    # Before Linux 5.8, `hidepid` belongs to the PID namespace: mounting procfs with it, even in
    # a private mount namespace, would change the host's `/proc`.
    release = re.match(r"(\d+)\.(\d+)", os.uname().release)
    if release is None or (int(release[1]), int(release[2])) < (5, 8):
        return False
    if any(shutil.which(tool) is None for tool in ("sudo", "unshare", "setpriv", "mount")):
        return False

    sudo = subprocess.run(("sudo", "-n", "true"), capture_output=True, timeout=30.0, check=False)
    if sudo.returncode != 0:
        return False
    return _run_behind_hidepid(["test", "!", "-e", "/proc/1"], timeout=30.0).returncode == 0


def run_driver_json(
    driver: DriverSpec, args: list[str], *, timeout: float = 30.0, hidepid: bool = False
) -> tuple[int, dict[str, Any]]:
    argv = [*driver.argv, *args]
    if hidepid:
        proc = _run_behind_hidepid(argv, timeout=timeout)
    else:
        proc = subprocess.run(
            argv,
            env=_scrubbed_env(),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    if not lines:
        raise RuntimeError(
            f"driver {driver.name!r} ({args}) produced no JSON stdout "
            f"(rc={proc.returncode}, stderr={proc.stderr!r})"
        )
    try:
        payload = json.loads(lines[-1])
    except ValueError as exc:
        raise RuntimeError(
            f"driver {driver.name!r} ({args}) emitted invalid JSON {lines[-1]!r} "
            f"(stderr={proc.stderr!r})"
        ) from exc
    if not isinstance(payload, dict):
        raise RuntimeError(f"driver {driver.name!r} emitted non-object JSON: {payload!r}")
    return proc.returncode, cast("dict[str, Any]", payload)


def _bool_arg(value: bool) -> str:
    return "true" if value else "false"


def load_scenarios(paths: Iterable[Path]) -> list[dict[str, Any]]:
    docs = [json.loads(path.read_text(encoding="utf-8")) for path in paths]
    return [scenario for doc in docs for scenario in doc["scenarios"]]


def _known_capabilities(names: Iterable[str], where: str) -> set[str]:
    found = set(names)
    if unknown := sorted(found - CAPABILITIES):
        raise ValueError(f"{where} names unknown capabilities {unknown}")
    return found


def _probe_host_capabilities(driver_caps: dict[str, Any], is_verified_local_fs: bool) -> set[str]:
    caps = {name for name in _known_capabilities(driver_caps, "the driver") if driver_caps[name]}
    if is_verified_local_fs:
        caps.add("verified_local_fs")
    with tempfile.TemporaryDirectory(prefix="xflock-cap-probe-") as tmp_str:
        tmp = Path(tmp_str)
        probe_lo = tmp / "case_probe_lo"
        probe_lo.write_text("x", encoding="utf-8")
        if (tmp / "CASE_PROBE_LO").exists():
            caps.add("case_insensitive_fs")
        sym_link = tmp / "sym_probe"
        try:
            os.symlink(probe_lo, sym_link)
        except (OSError, NotImplementedError):
            pass
        else:
            caps.add("symlink")
            sym_link.unlink(missing_ok=True)
        probe_lo.unlink()
        # On Windows the name means two levels, so this `mkdir` fails.
        with contextlib.suppress(OSError):
            (tmp / "back\\slash").mkdir()
            if os.listdir(tmp) == ["back\\slash"]:
                caps.add("backslash_in_names")
    return caps


class _Normalizer:
    """Deterministic per-scenario normalizer for tokens and PIDs."""

    def __init__(self) -> None:
        self._tokens: dict[str, str] = {}
        self._pids: dict[int, str] = {}

    def norm_token(self, tok: str) -> str:
        if tok not in self._tokens:
            self._tokens[tok] = f"<TOKEN_{len(self._tokens) + 1}>"
        return self._tokens[tok]

    def norm_message(self, msg: str) -> str:
        """
        Name the known tokens in a message, whose wording may differ between languages.

        A token that only a message names gets no number, which would shift the numbers of the
        tokens after it in the trees.
        """
        return _ANY_TOKEN_RE.sub(lambda m: self._tokens.get(m.group(0), "<TOKEN>"), msg)

    def norm_pid(self, pid: int) -> str:
        if pid not in self._pids:
            self._pids[pid] = f"<PID_{len(self._pids) + 1}>"
        return self._pids[pid]

    def norm_name(self, name: str) -> str:
        if (m := _OWNER_FILE_RE.fullmatch(name)) is not None:
            return f"owner-{self.norm_token(m.group(1))}.json"
        if (m := _STAGE_DIR_RE.fullmatch(name)) is not None:
            return f"stage-{self.norm_token(m.group(1))}"
        if (m := _CLEAN_DIR_RE.fullmatch(name)) is not None:
            return f"clean-{self.norm_token(m.group(1))}"
        if (m := _RETIRE_FILE_RE.fullmatch(name)) is not None:
            return f"retire-{self.norm_token(m.group(1))}.json"
        return name

    def norm_owner_json(self, raw: bytes) -> dict[str, Any] | str:
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return {"raw_b64": base64.b64encode(raw).decode("ascii"), "size": len(raw)}
        if not isinstance(obj, dict):
            return {"raw_json": obj}
        obj_map = cast("dict[str, Any]", obj)
        out: dict[str, Any] = {}
        for k, v in sorted(obj_map.items()):
            if k == "token" and isinstance(v, str) and _TOKEN_RE.fullmatch(v):
                out[k] = self.norm_token(v)
            elif k == "pid" and type(v) is int:
                out[k] = self.norm_pid(v)
            elif k == "start" and type(v) is int:
                out[k] = "<START>"
            else:
                out[k] = v
        return out


def leftovers(directory: Path) -> list[str]:
    """
    What is in `directory`, but for the empty lock directory that every used lock keeps.

    A directory whose name ends in `.locktmp` is no lock directory (`XF-NAM-02`): xflock 0.2
    and earlier kept their stages there, and an empty one is a leftover too.
    """

    def is_left(name: str) -> bool:
        path = directory / name
        empty_dir = stat.S_ISDIR(os.lstat(path).st_mode) and not os.listdir(path)
        return not empty_dir or name.lower().endswith(".locktmp")

    return sorted(filter(is_left, os.listdir(directory)))


def capture_normalized_tree(root: Path, normalizer: _Normalizer) -> dict[str, Any]:
    """Capture a complete deterministic normalized snapshot of `<root>`."""
    entries: dict[str, Any] = {}

    def walk(cur_dir: Path, rel_parts: tuple[str, ...]) -> None:
        try:
            names = sorted(os.listdir(cur_dir))
        except OSError:
            return
        for name in names:
            full = cur_dir / name
            try:
                st = os.lstat(full)
            except OSError:
                continue
            norm_part = normalizer.norm_name(name)
            rel_key = "/".join((*rel_parts, norm_part))
            mode = st.st_mode
            if stat.S_ISLNK(mode):
                try:
                    target = os.readlink(full)
                except OSError:
                    target = "<unreadable>"
                entries[rel_key] = {"type": "symlink", "target": target}
            elif stat.S_ISDIR(mode):
                info: dict[str, Any] = {"type": "dir"}
                if os.name == "posix":
                    info["world_writable"] = bool(mode & stat.S_IWOTH)
                entries[rel_key] = info
                walk(full, (*rel_parts, norm_part))
            elif stat.S_ISFIFO(mode):
                entries[rel_key] = {"type": "fifo"}
            elif stat.S_ISREG(mode):
                raw = full.read_bytes()
                if _OWNER_FILE_RE.fullmatch(name) or _RETIRE_FILE_RE.fullmatch(name):
                    entries[rel_key] = {
                        "type": "owner_file",
                        "content": normalizer.norm_owner_json(raw),
                    }
                else:
                    try:
                        text = raw.decode("utf-8")
                        entries[rel_key] = {"type": "file", "text": text, "size": len(raw)}
                    except UnicodeDecodeError:
                        entries[rel_key] = {
                            "type": "file",
                            "b64": base64.b64encode(raw).decode("ascii"),
                            "size": len(raw),
                        }
            else:
                entries[rel_key] = {"type": "other"}

    walk(root, ())
    return entries


@dataclass
class _ActiveHold:
    proc: subprocess.Popen[str]
    token: str
    pid: int
    lock_rel: str


class _ForeignProcess:
    """
    A process under a uid that no account on this host has.

    It ends once its stdin is closed. So it cannot outlive the runner, however the runner ends.
    """

    def __init__(self) -> None:
        if sys.platform == "win32":
            raise RuntimeError("a second uid needs POSIX")
        import pwd

        uid = 61000
        with contextlib.suppress(KeyError):
            while pwd.getpwuid(uid):
                uid += 1
        self.uid: int = uid
        self._sudo: subprocess.Popen[str] = subprocess.Popen(
            [
                *("sudo", "-n", "setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups"),
                *("sh", "-c", "echo $$; exec cat"),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )

    @functools.cached_property
    def owner_fields(self) -> dict[str, Any]:
        """What an owner record says about this process."""
        if sys.platform == "win32":
            raise RuntimeError("a second uid needs POSIX")
        pid = int(_readline_with_timeout(self._sudo, timeout=30.0))
        # `comm`, field 2, is in parentheses and may itself contain any character.
        fields = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8").rpartition(")")[2].split()
        return {"pid": pid, "start": int(fields[22 - 3])}

    def run(self, argv: Sequence[str], *, cwd: Path) -> None:
        """Run `argv` in `cwd` under the uid of this process, and fail if it fails."""
        subprocess.run(
            [
                *("sudo", "-n", "setpriv", f"--reuid={self.uid}", f"--regid={self.uid}"),
                *("--clear-groups", *argv),
            ],
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=30.0,
            check=True,
        )

    def end(self) -> None:
        # `sudo` ends after its command, whose PID is free by then.
        _close_proc_pipes(self._sudo)
        self._sudo.wait(timeout=15.0)


@dataclass
class _ScenarioContext:
    root: Path
    driver: DriverSpec
    local_owner: dict[str, Any]
    dead_pid: int
    normalizer: _Normalizer = field(default_factory=_Normalizer)
    vars: dict[str, str] = field(default_factory=dict)
    owners: dict[str, dict[str, Any]] = field(default_factory=dict)
    holds: dict[str, _ActiveHold] = field(default_factory=dict)
    foreign: dict[str, _ForeignProcess] = field(default_factory=dict)
    chmod_paths: list[Path] = field(default_factory=list)

    def subst(self, raw: str) -> str:
        def repl(m: re.Match[str]) -> str:
            key = m.group(1)
            if key in self.vars:
                return self.vars[key]
            raise KeyError(f"undefined scenario template variable: {key!r}")

        return _VAR_RE.sub(repl, raw)

    def cleanup(self) -> None:
        for hold in list(self.holds.values()):
            _terminate_proc(hold.proc, holder_pid=hold.pid)
        self.holds.clear()
        for p in reversed(self.chmod_paths):
            with contextlib.suppress(OSError):
                if p.exists():
                    os.chmod(p, 0o755)
        while self.foreign:
            self.foreign.popitem()[1].end()


def apply_fs_op(ctx: _ScenarioContext, op_spec: dict[str, Any]) -> None:
    op = str(op_spec["op"])
    if op == "mkdir":
        p = ctx.root / ctx.subst(str(op_spec["path"]))
        p.mkdir(parents=True, exist_ok=True)
        if "mode" in op_spec and os.name == "posix":
            os.chmod(p, int(str(op_spec["mode"]), 8))
            ctx.chmod_paths.append(p)
        if "age_seconds" in op_spec:
            t = time.time() - float(op_spec["age_seconds"])
            os.utime(p, (t, t))
        return

    if op == "write_file":
        p = ctx.root / ctx.subst(str(op_spec["path"]))
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(ctx.subst(str(op_spec.get("text", ""))), encoding="utf-8")
        if "age_seconds" in op_spec:
            t = time.time() - float(op_spec["age_seconds"])
            os.utime(p, (t, t))
        return

    if op == "write_owner":
        d = ctx.root / ctx.subst(str(op_spec["dir"]))
        d.mkdir(parents=True, exist_ok=True)
        tok = (
            ctx.subst(str(op_spec["token"]))
            if "token" in op_spec
            else _make_token(str(op_spec.get("token_prefix", "now")))
        )
        if "save_token_as" in op_spec:
            ctx.vars[str(op_spec["save_token_as"])] = tok
        fname = (
            ctx.subst(str(op_spec["filename"])) if "filename" in op_spec else f"owner-{tok}.json"
        )
        target = d / fname
        if "raw_json" in op_spec:
            target.write_text(ctx.subst(str(op_spec["raw_json"])), encoding="utf-8")
        else:
            preset = str(op_spec.get("owner_preset", "local_dead"))
            if preset == "local_dead":
                rec: dict[str, Any] = {
                    **ctx.local_owner,
                    "pid": ctx.dead_pid,
                    "start": 1 if ctx.local_owner["start"] is not None else None,
                }
            elif preset == "foreign_live":
                rec = {
                    **ctx.local_owner,
                    **ctx.foreign[str(op_spec["foreign_handle"])].owner_fields,
                }
            elif preset == "remote":
                rec = {
                    "xflock": "f01",
                    "host": "elsewhere.example",
                    "pid": 4242,
                    "machine_id": None,
                    "boot_id": None,
                    "pidns": None,
                    "timens": None,
                    "start": None,
                }
            elif preset == "earlier_boot":
                own_boot = str(ctx.local_owner.get("boot_id") or "").lower()
                synth_boot = (
                    _DETERMINISTIC_EARLIER_BOOT_UUIDS[0]
                    if own_boot != _DETERMINISTIC_EARLIER_BOOT_UUIDS[0]
                    else _DETERMINISTIC_EARLIER_BOOT_UUIDS[1]
                )
                rec = {
                    **ctx.local_owner,
                    "pid": os.getpid(),
                    "boot_id": synth_boot,
                    "start": None,
                }
            elif preset == "live_from_var":
                rec = dict(ctx.owners[str(op_spec["live_owner_var"])])
                if rec["start"] is not None:
                    rec["start"] = max(0, rec["start"] + int(op_spec.get("start_delta", 0)))
            else:
                raise ValueError(f"unknown owner_preset: {preset!r}")

            rec |= {"token": tok, **op_spec.get("record_overrides", {})}
            rec.pop(str(op_spec.get("omit_member")), None)
            target.write_text(json.dumps(rec), encoding="utf-8")

        if "age_seconds" in op_spec:
            t = time.time() - float(op_spec["age_seconds"])
            os.utime(target, (t, t))
            if "filename" not in op_spec:
                os.utime(d, (t, t))
        return

    if op == "symlink":
        link_path = ctx.root / ctx.subst(str(op_spec["path"]))
        link_path.parent.mkdir(parents=True, exist_ok=True)
        link_path.symlink_to(
            ctx.subst(str(op_spec["target"])),
            target_is_directory=bool(op_spec.get("target_is_directory", False)),
        )
        return

    if op == "mkfifo":
        fifo_path = ctx.root / ctx.subst(str(op_spec["path"]))
        fifo_path.parent.mkdir(parents=True, exist_ok=True)
        mkfifo_fn = getattr(os, "mkfifo", None)
        if mkfifo_fn is None:
            raise RuntimeError("mkfifo unavailable on this platform")
        mkfifo_fn(fifo_path)
        if "age_seconds" in op_spec:
            t = time.time() - float(op_spec["age_seconds"])
            os.utime(fifo_path, (t, t))
        return

    if op == "chmod":
        p = ctx.root / ctx.subst(str(op_spec["path"]))
        os.chmod(p, int(str(op_spec["mode"]), 8))
        ctx.chmod_paths.append(p)
        return

    if op == "unlink":
        p = ctx.root / ctx.subst(str(op_spec["path"]))
        p.unlink()
        return

    if op == "rmdir":
        p = ctx.root / ctx.subst(str(op_spec["path"]))
        p.rmdir()
        return

    if op == "rmtree":
        p = ctx.root / ctx.subst(str(op_spec["path"]))
        if p.exists():
            shutil.rmtree(p)
        return

    if op == "rename":
        src = ctx.root / ctx.subst(str(op_spec["src"]))
        dst = ctx.root / ctx.subst(str(op_spec["dst"]))
        os.rename(src, dst)
        return

    if op == "utime":
        p = ctx.root / ctx.subst(str(op_spec["path"]))
        t = time.time() - float(op_spec["age_seconds"])
        os.utime(p, (t, t))
        return

    raise ValueError(f"unknown fs op: {op!r}")


FS_OPS = frozenset(
    {
        "mkdir",
        "write_file",
        "write_owner",
        "symlink",
        "mkfifo",
        "chmod",
        "unlink",
        "rmdir",
        "rmtree",
        "rename",
        "utime",
    }
)


def check_step_expect(
    prefix: str,
    actual: dict[str, Any],
    expect: dict[str, Any],
    *,
    vars_map: Mapping[str, str] | None = None,
) -> None:
    if expect.get("allow_appledouble_self_heal"):
        ok_val = actual.get("ok")
        if ok_val is True:
            if actual.get("released") is not True:
                raise AssertionError(f"{prefix}: expected released=True on self-heal, got {actual}")
        elif ok_val is False:
            if actual.get("error_kind") != "foreign_entries_leftover":
                raise AssertionError(
                    f"{prefix}: expected error_kind='foreign_entries_leftover' on leftover ._* entry, "
                    f"got {actual}"
                )
        else:
            raise AssertionError(f"{prefix}: missing bool `ok` in {actual}")
        if "handle_released" in expect and (
            "handle_released" not in actual
            or not parity_classes.json_equal_strict(
                actual["handle_released"], expect["handle_released"]
            )
        ):
            raise AssertionError(
                f"{prefix}: expected handle_released={expect['handle_released']!r}, got {actual}"
            )
        return

    for key in (
        "ok",
        "error_kind",
        "status",
        "holder_state",
        "invalid_reason",
        "foreign_entries",
        "valid",
        "released",
        "handle_released",
        "lock_lost",
        "first_release",
        "second_release",
        "early_release",
    ):
        if key in expect and (
            key not in actual or not parity_classes.json_equal_strict(actual[key], expect[key])
        ):
            raise AssertionError(
                f"{prefix}: expected {key}={expect[key]!r}, got {actual.get(key)!r} "
                f"(present={key in actual}, full={actual})"
            )

    for field_name, var_key, null_key in (
        ("holder_token", "holder_token_var", "holder_token_is_null"),
        ("token", "token_var", "token_is_null"),
        ("record_token", "record_token_var", "record_token_is_null"),
    ):
        if var_key in expect:
            want_tok = (vars_map or {})[str(expect[var_key])]
            if field_name not in actual or not parity_classes.json_equal_strict(
                actual[field_name], want_tok
            ):
                raise AssertionError(
                    f"{prefix}: expected {field_name}={want_tok!r}, got {actual.get(field_name)!r}"
                )
        if expect.get(null_key):
            if field_name not in actual or actual[field_name] is not None:
                raise AssertionError(
                    f"{prefix}: expected {field_name}=None, got {actual.get(field_name)!r} "
                    f"(present={field_name in actual})"
                )

    if expect.get("owner_is_null"):
        if "owner" not in actual or actual["owner"] is not None:
            raise AssertionError(f"{prefix}: expected owner=None, got {actual.get('owner')!r}")
    if "owner_format" in expect:
        owner_obj = actual.get("owner")
        if not isinstance(owner_obj, dict):
            raise AssertionError(
                f"{prefix}: expected owner.format={expect['owner_format']!r}, got {owner_obj!r}"
            )
        owner_map = cast("dict[str, Any]", owner_obj)
        if owner_map.get("format") != expect["owner_format"]:
            raise AssertionError(
                f"{prefix}: expected owner.format={expect['owner_format']!r}, got {owner_obj!r}"
            )
    if expect.get("detail_is_null"):
        if "detail" not in actual or actual["detail"] is not None:
            raise AssertionError(f"{prefix}: expected detail=None, got {actual.get('detail')!r}")
    if expect.get("detail_nonempty"):
        detail_val = actual.get("detail")
        if not isinstance(detail_val, str) or not detail_val.strip():
            raise AssertionError(f"{prefix}: expected non-empty detail, got {detail_val!r}")

    msg = str(actual.get("message", ""))
    for needle in expect.get("message_contains", ()):
        if needle not in msg:
            raise AssertionError(f"{prefix}: expected {needle!r} in message {msg!r}")
    for forbidden in expect.get("message_not_contains", ()):
        if forbidden in msg.lower():
            raise AssertionError(f"{prefix}: forbidden {forbidden!r} found in message {msg!r}")
    if expect.get("message_printable_bounded"):
        msg.encode("utf-8")
        if not msg.isprintable() or len(msg) >= 1000:
            raise AssertionError(
                f"{prefix}: message not printable or too long (len={len(msg)}): {msg!r}"
            )


def _check_expect(
    ctx: _ScenarioContext,
    scenario_id: str,
    step_idx: int,
    actual: dict[str, Any],
    expect: dict[str, Any],
) -> None:
    prefix = f"[{ctx.driver.name}] {scenario_id}#{step_idx}"
    check_step_expect(prefix, actual, expect, vars_map=ctx.vars)
    for text_field in ("message", "detail"):
        if f"{text_field}_is" not in expect:
            continue
        # The whole text, which every language must word alike, with `<ROOT>` for the workspace.
        got = str(actual.get(text_field))
        if text_field == "message":
            # Python prints an `OSError` with its errno first, as in `[Errno 1] refusing to ...`.
            got = re.sub(r"\A\[Errno \d+\] ", "", got)
            # Rust prints the lock path after the message, as in `... again (lock /tmp/x.lock)`.
            got = re.sub(r" \(lock [^()]*\)\Z", "", got)
        for root_str in sorted({str(ctx.root), str(ctx.root.resolve())}, key=len, reverse=True):
            got = got.replace(root_str, "<ROOT>")
        if sys.platform == "win32":
            got = got.replace("\\", "/")
        want = ctx.subst(str(expect[f"{text_field}_is"]))
        if got != want:
            raise AssertionError(f"{prefix}: expected {text_field} {want!r}, got {got!r}")


def _normalize_text(ctx: _ScenarioContext, text: str) -> str:
    msg = text
    for root_str in sorted({str(ctx.root), str(ctx.root.resolve())}, key=len, reverse=True):
        msg = msg.replace(root_str, "<ROOT>")
    msg = ctx.normalizer.norm_message(msg)
    msg = _PID_IN_MSG_RE.sub("pid=<PID>", msg)
    msg = _AGE_IN_MSG_RE.sub("age=<AGE>s", msg)
    return msg


def _normalize_optional_token(ctx: _ScenarioContext, value: object) -> Any:
    return (
        ctx.normalizer.norm_token(value)
        if isinstance(value, str) and _TOKEN_RE.fullmatch(value)
        else value
    )


def _normalize_step_payload(
    ctx: _ScenarioContext,
    raw: dict[str, Any],
    exit_code: int,
    tree: dict[str, Any],
) -> dict[str, Any]:
    norm_holder_tok = _normalize_optional_token(ctx, raw.get("holder_token"))
    payload: dict[str, Any] = {
        "ok": raw.get("ok"),
        "error_kind": raw.get("error_kind"),
        "holder_state": raw.get("holder_state"),
        "holder_token": norm_holder_tok,
        "released": raw.get("released"),
        "exit_code": exit_code,
        "tree": tree,
    }
    if "lock_lost" in raw:
        payload["lock_lost"] = raw["lock_lost"]
    if "handle_released" in raw:
        payload["handle_released"] = raw["handle_released"]
    if "foreign_entries" in raw:
        payload["foreign_entries"] = raw["foreign_entries"]
    if "valid" in raw:
        payload["valid"] = raw["valid"]
    if "status" in raw:
        payload["status"] = raw["status"]
        payload["invalid_reason"] = raw.get("invalid_reason")
        payload["token"] = _normalize_optional_token(ctx, raw.get("token"))
        payload["record_token"] = _normalize_optional_token(ctx, raw.get("record_token"))
        raw_owner = raw.get("owner")
        if isinstance(raw_owner, dict):
            owner_map = cast("dict[str, Any]", raw_owner)
            norm_owner: dict[str, Any] = {}
            for k, v in sorted(owner_map.items()):
                if k == "token" and isinstance(v, str) and _TOKEN_RE.fullmatch(v):
                    norm_owner[k] = ctx.normalizer.norm_token(v)
                elif k == "pid" and type(v) is int:
                    norm_owner[k] = ctx.normalizer.norm_pid(v)
                elif k == "start" and type(v) is int:
                    norm_owner[k] = "<START>"
                else:
                    norm_owner[k] = v
            payload["owner"] = norm_owner
        else:
            payload["owner"] = raw_owner
        raw_detail = raw.get("detail")
        payload["detail"] = (
            _normalize_text(ctx, raw_detail) if isinstance(raw_detail, str) else raw_detail
        )
    if "message" in raw and isinstance(raw["message"], str):
        payload["message"] = _normalize_text(ctx, raw["message"])
    return payload


def _build_lock_cli_args(
    subcmd: str, lock_path: Path, step: dict[str, Any], *, default_timeout: float
) -> list[str]:
    args = [
        subcmd,
        "--lock",
        str(lock_path),
        "--timeout",
        str(float(step.get("timeout", default_timeout))),
        "--poll-interval",
        str(float(step.get("poll_interval", 0.05))),
        "--reclaim-dead",
        _bool_arg(bool(step.get("reclaim_dead", True))),
        "--make-parents",
        _bool_arg(bool(step.get("make_parents", False))),
        "--fsync",
        _bool_arg(bool(step.get("fsync", True))),
    ]
    if "umask" in step:
        args.extend(["--umask", str(step["umask"])])
    return args


def _assert_owner_schema(lock_path: Path, token: str) -> None:
    owner_file = lock_path / "held" / f"owner-{token}.json"
    raw = owner_file.read_bytes()
    if len(raw) > 4096:
        raise AssertionError(f"owner record exceeds 4096 bytes: {len(raw)}")
    rec: dict[str, Any] = json.loads(raw.decode("utf-8"))
    expected = "xflock token host pid machine_id boot_id pidns timens start"
    if set(rec) != set(expected.split()):
        raise AssertionError(f"unexpected members: {rec!r}")
    if rec["xflock"] != "f01":
        raise AssertionError(f"unexpected format: {rec['xflock']!r}")
    if rec["token"] != token or not _TOKEN_RE.fullmatch(token):
        raise AssertionError(f"invalid or mismatched token: {rec['token']!r}")
    if not isinstance(rec["host"], str) or not rec["host"]:
        raise AssertionError(f"invalid host: {rec['host']!r}")
    if type(rec["pid"]) is not int or rec["pid"] < 1:
        raise AssertionError(f"invalid pid: {rec['pid']!r}")


def _step_without_process_times(step: dict[str, Any], *, refused: bool) -> dict[str, Any]:
    """
    Return `step` with what a port must do for which the state of every holder is `unknown`.

    If `refused`, the step has to reclaim a lock. The port must leave that lock alone, also when it
    is asked again.
    """
    if refused:
        expect = {"ok": False, "error_kind": "timeout", "holder_state": "unknown"}
        return {**step, "expect": expect, "retry_on_failure": True}
    expect = dict(step.get("expect", {}))
    if expect.get("holder_state") in {"running", "dead"}:
        expect["holder_state"] = "unknown"
    return {**step, "expect": expect}


def run_scenario(
    driver: DriverSpec,
    scenario: dict[str, Any],
    *,
    local_owner: dict[str, Any],
    dead_pid: int,
    judges_holders: bool = True,
    declined_step: int | None = None,
) -> list[dict[str, Any]]:
    """
    Run a single scenario in an isolated temp directory and return normalized step records.

    Stop after `declined_step`, if there is one, in which the driver must not reclaim the lock.
    """
    scenario_id = str(scenario["id"])
    steps = list(scenario["steps"])
    if not judges_holders or declined_step is not None:
        steps = [
            _step_without_process_times(step, refused=idx == declined_step)
            for idx, step in enumerate(steps)
        ]
    if declined_step is not None:
        del steps[declined_step + 1 :]
    records: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(
        prefix=f"xflock-conf-{driver.name}-{scenario_id[:20]}-"
    ) as tmp:
        root = Path(tmp)
        ctx = _ScenarioContext(
            root=root,
            driver=driver,
            local_owner=local_owner,
            dead_pid=dead_pid,
        )
        try:
            for setup_op in scenario.get("setup", ()):
                apply_fs_op(ctx, setup_op)

            for idx, step in enumerate(steps):
                op = str(step["op"])
                if op in FS_OPS:
                    apply_fs_op(ctx, step)
                    continue

                if op == "foreign_process_start":
                    ctx.foreign[str(step["handle"])] = _ForeignProcess()
                    continue

                if op == "foreign_process_kill":
                    ctx.foreign.pop(str(step["handle"])).end()
                    continue

                if op == "foreign_run":
                    ctx.foreign[str(step["handle"])].run(
                        [ctx.subst(str(arg)) for arg in step["argv"]], cwd=root
                    )
                    continue

                if op == "acquire":
                    lock_path = root / ctx.subst(str(step["lock"]))
                    args = _build_lock_cli_args("acquire", lock_path, step, default_timeout=0.0)
                    args.extend(
                        ["--release-after", _bool_arg(bool(step.get("release_after", False)))]
                    )
                    hidepid = step.get("procfs") == "hidepid"
                    t0 = time.monotonic()
                    rc, res = run_driver_json(driver, args, hidepid=hidepid)
                    elapsed = time.monotonic() - t0
                    if "max_elapsed_seconds" in step and elapsed >= float(
                        step["max_elapsed_seconds"]
                    ):
                        raise AssertionError(
                            f"[{driver.name}] {scenario_id}#{idx}: took {elapsed:.2f}s >= "
                            f"{step['max_elapsed_seconds']}s"
                        )
                    if "save_token_as" in step and isinstance(res.get("token"), str):
                        ctx.vars[str(step["save_token_as"])] = res["token"]
                    _check_expect(ctx, scenario_id, idx, res, dict(step.get("expect", {})))
                    tree = capture_normalized_tree(root, ctx.normalizer)
                    if step.get("retry_on_failure") and res.get("ok") is False:
                        rc2, res2 = run_driver_json(driver, args, hidepid=hidepid)
                        tree2 = capture_normalized_tree(root, ctx.normalizer)
                        if (
                            rc2 != rc
                            or res2.get("ok") != res.get("ok")
                            or res2.get("error_kind") != res.get("error_kind")
                            or res2.get("holder_state") != res.get("holder_state")
                            or tree2 != tree
                        ):
                            raise AssertionError(
                                f"[{driver.name}] {scenario_id}#{idx}: failure retry not idempotent: "
                                f"first=({rc}, {res}, {tree}) vs second=({rc2}, {res2}, {tree2})"
                            )
                    records.append(
                        {
                            "id": f"{scenario_id}#{idx}",
                            "kind": "step",
                            "scenario_id": scenario_id,
                            "step_index": idx,
                            "step_op": "acquire",
                            "payload": _normalize_step_payload(ctx, res, rc, tree),
                        }
                    )
                    continue

                if op == "release":
                    lock_path = root / ctx.subst(str(step["lock"]))
                    tok = ctx.subst(str(step["token"]))
                    args = ["release", "--lock", str(lock_path), "--token", tok]
                    rc, res = run_driver_json(driver, args)
                    _check_expect(ctx, scenario_id, idx, res, dict(step.get("expect", {})))
                    tree = capture_normalized_tree(root, ctx.normalizer)
                    if step.get("retry_on_failure") and res.get("ok") is False:
                        rc2, res2 = run_driver_json(driver, args)
                        tree2 = capture_normalized_tree(root, ctx.normalizer)
                        if (
                            rc2 != rc
                            or res2.get("error_kind") != res.get("error_kind")
                            or tree2 != tree
                        ):
                            raise AssertionError(
                                f"[{driver.name}] {scenario_id}#{idx}: release retry not idempotent"
                            )
                    records.append(
                        {
                            "id": f"{scenario_id}#{idx}",
                            "kind": "step",
                            "scenario_id": scenario_id,
                            "step_index": idx,
                            "step_op": "release",
                            "payload": _normalize_step_payload(ctx, res, rc, tree),
                        }
                    )
                    continue

                if op == "inspect":
                    lock_path = root / ctx.subst(str(step["lock"]))
                    args = ["inspect", "--lock", str(lock_path)]
                    rc, res = run_driver_json(driver, args)
                    _check_expect(ctx, scenario_id, idx, res, dict(step.get("expect", {})))
                    tree = capture_normalized_tree(root, ctx.normalizer)
                    records.append(
                        {
                            "id": f"{scenario_id}#{idx}",
                            "kind": "step",
                            "scenario_id": scenario_id,
                            "step_index": idx,
                            "step_op": "inspect",
                            "payload": _normalize_step_payload(ctx, res, rc, tree),
                        }
                    )
                    continue

                if op == "validate_name":
                    raw_name = ctx.subst(str(step["name"]))
                    args = ["validate-name", f"--name={raw_name}"]
                    rc, res = run_driver_json(driver, args)
                    _check_expect(ctx, scenario_id, idx, res, dict(step.get("expect", {})))
                    tree = capture_normalized_tree(root, ctx.normalizer)
                    records.append(
                        {
                            "id": f"{scenario_id}#{idx}",
                            "kind": "step",
                            "scenario_id": scenario_id,
                            "step_index": idx,
                            "step_op": "validate_name",
                            "payload": _normalize_step_payload(ctx, res, rc, tree),
                        }
                    )
                    continue

                if op == "with_lock":
                    lock_path = root / ctx.subst(str(step["lock"]))
                    args = _build_lock_cli_args("with-lock", lock_path, step, default_timeout=0.5)
                    if "body" in step:
                        args.extend(["--body", ctx.subst(str(step["body"]))])
                    if "cmd" in step:
                        args.append("--")
                        args.extend(ctx.subst(str(c)) for c in step["cmd"])
                    rc, res = run_driver_json(driver, args)
                    _check_expect(ctx, scenario_id, idx, res, dict(step.get("expect", {})))
                    tree = capture_normalized_tree(root, ctx.normalizer)
                    records.append(
                        {
                            "id": f"{scenario_id}#{idx}",
                            "kind": "step",
                            "scenario_id": scenario_id,
                            "step_index": idx,
                            "step_op": "with_lock",
                            "payload": _normalize_step_payload(ctx, res, rc, tree),
                        }
                    )
                    continue

                if op == "hold_start":
                    handle_id = str(step["handle"])
                    lock_rel = ctx.subst(str(step["lock"]))
                    lock_path = root / lock_rel
                    args = _build_lock_cli_args("hold", lock_path, step, default_timeout=5.0)
                    proc = subprocess.Popen(
                        [*driver.argv, *args],
                        env=_scrubbed_env(),
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        start_new_session=(os.name == "posix"),
                    )
                    assert proc.stdout is not None
                    line = _readline_with_timeout(proc, timeout=30.0)
                    if not line:
                        stderr = proc.stderr.read() if proc.stderr else ""
                        _terminate_proc(proc)
                        raise RuntimeError(
                            f"[{driver.name}] {scenario_id}#{idx}: hold failed to acquire "
                            f"(rc={proc.poll()}, stderr={stderr!r})"
                        )
                    ev = json.loads(line)
                    if ev.get("event") != "acquired" or not isinstance(ev.get("token"), str):
                        raise AssertionError(
                            f"[{driver.name}] {scenario_id}#{idx}: expected acquired event, got {ev}"
                        )
                    tok = ev["token"]
                    pid = int(ev["pid"])
                    ctx.holds[handle_id] = _ActiveHold(
                        proc=proc, token=tok, pid=pid, lock_rel=lock_rel
                    )
                    if "save_token_as" in step:
                        ctx.vars[str(step["save_token_as"])] = tok
                    if "save_owner_as" in step:
                        rec = json.loads(
                            (lock_path / "held" / f"owner-{tok}.json").read_text(encoding="utf-8")
                        )
                        ctx.owners[str(step["save_owner_as"])] = rec
                    tree = capture_normalized_tree(root, ctx.normalizer)
                    records.append(
                        {
                            "id": f"{scenario_id}#{idx}",
                            "kind": "step",
                            "scenario_id": scenario_id,
                            "step_index": idx,
                            "step_op": "hold_start",
                            "payload": {
                                "ok": True,
                                "error_kind": None,
                                "holder_state": None,
                                "holder_token": None,
                                "released": False,
                                "exit_code": 0,
                                "tree": tree,
                            },
                        }
                    )
                    continue

                if op == "hold_cmd":
                    handle_id = str(step["handle"])
                    cmd_str = str(step["cmd"])
                    hold = ctx.holds[handle_id]
                    assert hold.proc.stdin is not None and hold.proc.stdout is not None
                    hold.proc.stdin.write(cmd_str + "\n")
                    hold.proc.stdin.flush()
                    if cmd_str == "exit":
                        hold.proc.wait(timeout=15.0)
                        _close_proc_pipes(hold.proc)
                        ctx.holds.pop(handle_id, None)
                        continue
                    reply_line = _readline_with_timeout(hold.proc, timeout=30.0)
                    if not reply_line:
                        stderr = hold.proc.stderr.read() if hold.proc.stderr else ""
                        _terminate_proc(hold.proc, holder_pid=hold.pid)
                        ctx.holds.pop(handle_id, None)
                        raise RuntimeError(
                            f"[{driver.name}] {scenario_id}#{idx}: hold_cmd {cmd_str!r} closed "
                            f"without reply (stderr={stderr!r})"
                        )
                    ev = json.loads(reply_line)
                    rc = 0
                    if cmd_str == "release":
                        rc = hold.proc.wait(timeout=15.0)
                        _close_proc_pipes(hold.proc)
                        ctx.holds.pop(handle_id, None)
                        ev.setdefault("ok", rc == 0)
                    _check_expect(ctx, scenario_id, idx, ev, dict(step.get("expect", {})))
                    tree = capture_normalized_tree(root, ctx.normalizer)
                    records.append(
                        {
                            "id": f"{scenario_id}#{idx}",
                            "kind": "step",
                            "scenario_id": scenario_id,
                            "step_index": idx,
                            "step_op": f"hold_{cmd_str}",
                            "payload": _normalize_step_payload(ctx, ev, rc, tree),
                        }
                    )
                    continue

                if op == "hold_kill":
                    handle_id = str(step["handle"])
                    hold = ctx.holds.pop(handle_id)
                    _terminate_proc(hold.proc, holder_pid=hold.pid)
                    if os.name == "posix" and hold.pid != hold.proc.pid:
                        wait_until = time.monotonic() + 2.0
                        while time.monotonic() < wait_until:
                            try:
                                os.kill(hold.pid, 0)
                            except ProcessLookupError:
                                break
                            time.sleep(0.005)
                    continue

                if op == "concurrent_release":
                    lock_path = root / ctx.subst(str(step["lock"]))
                    tok = ctx.subst(str(step["token"]))
                    count = int(step.get("count", 2))
                    args = ["release", "--lock", str(lock_path), "--token", tok]
                    with concurrent.futures.ThreadPoolExecutor(max_workers=count) as pool:
                        futs = [pool.submit(run_driver_json, driver, args) for _ in range(count)]
                        outcomes = [f.result(timeout=30.0) for f in futs]
                    if any(rc != 0 or not res.get("ok") for rc, res in outcomes):
                        raise AssertionError(
                            f"[{driver.name}] {scenario_id}#{idx}: concurrent release error: {outcomes}"
                        )
                    wins = sum(1 for _, res in outcomes if res.get("released") is True)
                    losses = sum(1 for _, res in outcomes if res.get("released") is False)
                    if wins != 1 or losses != count - 1:
                        raise AssertionError(
                            f"[{driver.name}] {scenario_id}#{idx}: expected strictly 1 win and "
                            f"{count - 1} losses, got wins={wins} losses={losses} ({outcomes})"
                        )
                    tree = capture_normalized_tree(root, ctx.normalizer)
                    records.append(
                        {
                            "id": f"{scenario_id}#{idx}",
                            "kind": "step",
                            "scenario_id": scenario_id,
                            "step_index": idx,
                            "step_op": "concurrent_release",
                            "payload": {
                                "ok": True,
                                "error_kind": None,
                                "holder_state": None,
                                "holder_token": None,
                                "released": True,
                                "wins": wins,
                                "losses": losses,
                                "exit_code": 0,
                                "tree": tree,
                            },
                        }
                    )
                    continue

                if op == "assert_owner_schema":
                    lock_path = root / ctx.subst(str(step["lock"]))
                    tok = ctx.vars[str(step["token_var"])]
                    _assert_owner_schema(lock_path, tok)
                    continue

                if op == "assert_mode":
                    target = root / ctx.subst(str(step["path"]))
                    mode = stat.S_IMODE(os.lstat(target).st_mode)
                    if step.get("not_world_writable") and (mode & stat.S_IWOTH):
                        raise AssertionError(
                            f"[{driver.name}] {scenario_id}#{idx}: {target} is world-writable "
                            f"(mode={oct(mode)})"
                        )
                    if "expected_mode" in step:
                        want = int(str(step["expected_mode"]), 8)
                        if (mode & 0o777) != want:
                            raise AssertionError(
                                f"[{driver.name}] {scenario_id}#{idx}: {target} mode={oct(mode & 0o777)} "
                                f"!= expected {oct(want)}"
                            )
                    continue

                if op == "assert_exists":
                    for rel in step.get("present", ()):
                        target = root / ctx.subst(str(rel))
                        try:
                            os.lstat(target)
                        except FileNotFoundError as exc:
                            raise AssertionError(
                                f"[{driver.name}] {scenario_id}#{idx}: expected {rel!r} to exist"
                            ) from exc
                    for rel in step.get("absent", ()):
                        target = root / ctx.subst(str(rel))
                        exists = True
                        try:
                            os.lstat(target)
                        except FileNotFoundError:
                            exists = False
                        if exists:
                            raise AssertionError(
                                f"[{driver.name}] {scenario_id}#{idx}: expected {rel!r} to be absent"
                            )
                    if "clean_dir" in step:
                        target = root / ctx.subst(str(step["clean_dir"]))
                        if left := leftovers(target):
                            raise AssertionError(
                                f"[{driver.name}] {scenario_id}#{idx}: left in {target}: {left}"
                            )
                    for rel, allowed in step.get("only", {}).items():
                        target = root / ctx.subst(str(rel))
                        allowed_names = {ctx.subst(str(a)) for a in allowed}
                        if extra := sorted(set(os.listdir(target)) - allowed_names):
                            raise AssertionError(
                                f"[{driver.name}] {scenario_id}#{idx}: unexpected in {rel!r}: {extra}"
                            )
                    # The timestamp of an entry that nothing may touch, set back with `utime`.
                    for rel, seconds in step.get("older_than", {}).items():
                        name = ctx.subst(str(rel))
                        if (age := time.time() - os.lstat(root / name).st_mtime) < float(seconds):
                            raise AssertionError(
                                f"[{driver.name}] {scenario_id}#{idx}: {name!r} was touched "
                                f"(age {age:.0f} s, expected at least {seconds} s)"
                            )
                    continue

                raise ValueError(f"unknown scenario step op: {op!r}")
        finally:
            ctx.cleanup()
    return records


def _stable_identity_fields(identity: dict[str, Any]) -> dict[str, Any]:
    owner = dict(identity.get("owner", {}))
    return {
        "host": owner.get("host"),
        "machine_id": owner.get("machine_id"),
        "boot_id": owner.get("boot_id"),
        "pidns": owner.get("pidns"),
        "timens": owner.get("timens"),
        "is_verified_local_fs": bool(identity.get("is_verified_local_fs")),
    }


def run_driver_suite(
    driver: DriverSpec,
    scenarios: list[dict[str, Any]],
    *,
    dead_pid: int,
    has_two_uids: bool,
    required_capabilities: set[str],
) -> dict[str, Any]:
    rc_meta, meta = run_driver_json(driver, ["meta"])
    if rc_meta != 0:
        raise RuntimeError(f"driver {driver.name!r} meta failed (rc={rc_meta}): {meta}")

    with tempfile.TemporaryDirectory(prefix=f"xflock-id-{driver.name}-") as id_tmp:
        rc_id, identity = run_driver_json(driver, ["identity", "--path", id_tmp])
        if rc_id != 0:
            raise RuntimeError(f"driver {driver.name!r} identity failed (rc={rc_id}): {identity}")

    surface = str(meta["surface"])
    caps = _probe_host_capabilities(
        dict(meta.get("capabilities", {})), bool(identity.get("is_verified_local_fs"))
    )
    if has_two_uids:
        caps.add(TWO_UIDS)
    if missing := required_capabilities - caps:
        raise RuntimeError(
            f"driver {driver.name!r}: this host lacks required capabilities {sorted(missing)}; "
            f"it has {sorted(caps)}"
        )
    judges_holders = parity_classes.reads_process_times(surface)
    if not judges_holders and identity["owner"]["start"] is not None:
        raise RuntimeError(
            f"driver {driver.name!r} records when its process started, so {surface}@{sys.platform} "
            "no longer belongs in `parity_classes`"
        )
    declined_steps = parity_classes.declined_scenarios_of(surface)

    records: list[dict[str, Any]] = [
        {"id": "meta", "kind": "meta", "payload": meta},
        {"id": "identity", "kind": "identity", "payload": _stable_identity_fields(identity)},
    ]
    executed: list[str] = []
    declined: dict[str, int | None] = {}
    skipped_cap: dict[str, list[str]] = {}
    failures: list[str] = []

    for scenario in scenarios:
        sid = str(scenario["id"])
        req_caps = set(str(c) for c in scenario.get("requires_capabilities", ()))
        declined_step = declined_steps.get(sid)
        if sid in declined_steps:
            declined[sid] = declined_step if req_caps <= caps else None
            if declined[sid] is None:
                continue
        elif not req_caps <= caps:
            skipped_cap[sid] = sorted(req_caps - caps)
            continue
        try:
            step_records = run_scenario(
                driver,
                scenario,
                local_owner=dict(identity["owner"]),
                dead_pid=dead_pid,
                judges_holders=judges_holders,
                declined_step=declined_step,
            )
        except AssertionError as exc:
            hint = f" ({surface} declines step {declined_step} on {sys.platform})"
            failures.append(f"{exc}{hint if sid in declined_steps else ''}")
            continue
        if sid in declined_steps:
            # The other languages reclaim the lock in the last step, so it has no parity.
            step_records.pop()
        else:
            executed.append(sid)
        records.extend(step_records)

    # Report every failure at once: some platforms can be tried only in CI.
    if failures:
        raise AssertionError("\n".join(failures))
    if not executed:
        raise RuntimeError(f"driver {driver.name!r} executed 0 scenarios (empty gate forbidden)")

    return {
        "driver": driver.raw,
        "meta": meta,
        "identity": identity,
        "capabilities": sorted(caps),
        "executed_scenarios": executed,
        "declined_scenarios": declined,
        "skipped_by_capability": skipped_cap,
        "records": records,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run Tier 2 black-box xflock conformance scenarios and cross-language parity."
    )
    parser.add_argument(
        "--driver",
        action="append",
        default=None,
        help="Explicit driver specification `<name>=<cmd>` (repeatable; no PATH fallback).",
    )
    parser.add_argument(
        "--build-python-wheel",
        action="store_true",
        help="Build Python wheel offline into an isolated venv and add it as the `python` driver.",
    )
    parser.add_argument(
        "--build-rust-crate",
        action="store_true",
        help="Package Rust .crate, unpack outside checkout, build example driver, and add `rust`.",
    )
    parser.add_argument(
        "--build-ts-package",
        action="store_true",
        help="Pack TypeScript npm tarball offline into an isolated dir and add it as the `typescript` driver.",
    )
    parser.add_argument(
        "--scenarios-file",
        type=Path,
        default=None,
        help="Run the scenarios of this JSON file instead of the ones in the repository.",
    )
    parser.add_argument(
        "--scenario",
        action="append",
        default=None,
        help="Optional scenario ID filter (repeatable).",
    )
    parser.add_argument(
        "--require-capabilities",
        default="",
        metavar="CAP,CAP",
        help="Comma-separated capabilities this host must have. Fail if one is missing, "
        f"instead of skipping the scenarios that need it. {TWO_UIDS} needs sudo, and is only "
        f"probed if it is listed here or {SUDO_SWITCH}=1 is set.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to write full normalized summary JSON.",
    )
    args = parser.parse_args(argv)

    all_scenarios = load_scenarios(
        [args.scenarios_file]
        if args.scenarios_file
        else [REPO_ROOT / rel_file for rel_file in SCENARIO_FILES]
    )
    parity_classes.validate_declined_scenarios(all_scenarios)
    for scenario in all_scenarios:
        _known_capabilities(scenario.get("requires_capabilities", ()), f"scenario {scenario['id']}")

    if args.scenario:
        wanted = set(args.scenario)
        scenarios = [s for s in all_scenarios if s["id"] in wanted]
        missing = sorted(wanted - {str(s["id"]) for s in scenarios})
        if missing:
            raise ValueError(f"unknown --scenario ID(s): {missing}")
    else:
        scenarios = all_scenarios

    if not scenarios:
        raise ValueError("scenario list is empty")

    required_capabilities = _known_capabilities(
        (c for c in str(args.require_capabilities).split(",") if c), "--require-capabilities"
    )
    may_use_sudo = TWO_UIDS in required_capabilities or os.environ.get(SUDO_SWITCH) == "1"
    has_two_uids = may_use_sudo and can_hide_a_second_uid()
    dead_pid = _spawn_guaranteed_dead_pid()

    def on_sigterm(signum: int, _frame: object) -> None:
        signal.signal(signum, signal.SIG_IGN)
        sys.exit(128 + signum)

    with contextlib.ExitStack() as stack:
        # Python ends at once on SIGTERM. Unwind instead: it removes locks, files and processes.
        stack.callback(signal.signal, signal.SIGTERM, signal.signal(signal.SIGTERM, on_sigterm))
        extra: list[DriverSpec] = []
        if args.build_python_wheel:
            extra.append(stack.enter_context(build_packaged_python_driver()))
        if args.build_rust_crate:
            extra.append(stack.enter_context(build_packaged_rust_driver()))
        if args.build_ts_package:
            extra.append(stack.enter_context(build_packaged_ts_driver()))
        drivers = resolve_drivers(args.driver, extra_drivers=extra)

        legs: list[dict[str, Any]] = []
        for drv in drivers:
            leg = run_driver_suite(
                drv,
                scenarios,
                dead_pid=dead_pid,
                has_two_uids=has_two_uids,
                required_capabilities=required_capabilities,
            )
            meta = leg["meta"]
            print(
                f"driver[{meta['surface']}]: artifact={meta['artifact']} "
                f"version={meta['version']} executed={len(leg['executed_scenarios'])} "
                f"declined={len(leg['declined_scenarios'])} "
                f"skipped_cap={len(leg['skipped_by_capability'])} "
                f"local_fs={leg['identity']['is_verified_local_fs']}",
                flush=True,
            )
            for sid, step in leg["declined_scenarios"].items():
                extent = "not run" if step is None else f"run up to step {step}, which it refuses"
                print(f"  declined {sid}: {extent}", flush=True)
            for sid, missing_caps in leg["skipped_by_capability"].items():
                reason = f"this host lacks {', '.join(missing_caps)}"
                if TWO_UIDS in missing_caps and not may_use_sudo:
                    reason = (
                        f"{TWO_UIDS} was not requested "
                        f"(set {SUDO_SWITCH}=1 to let the runner use sudo)"
                    )
                print(f"  skipped {sid}: {reason}", flush=True)
            legs.append(leg)

        parity_summaries: list[dict[str, Any]] = []
        for i in range(len(legs)):
            for j in range(i + 1, len(legs)):
                leg_a, leg_b = legs[i], legs[j]
                id_a = _stable_identity_fields(leg_a["identity"])
                id_b = _stable_identity_fields(leg_b["identity"])
                if not parity_classes.json_equal_strict(id_a, id_b):
                    raise parity_classes.ParityError(
                        f"live identity mismatch between {leg_a['meta']['surface']!r} and "
                        f"{leg_b['meta']['surface']!r}: {leg_a['identity']!r} != {leg_b['identity']!r}"
                    )
                # Activate the other classes only if they match some hunk.
                probe_report = parity_classes.classify_parity_diff(
                    leg_a,
                    leg_b,
                    active_classes=("meta-provenance-header",),
                )
                active = [
                    "meta-provenance-header",
                    *(
                        name
                        for name, cls in parity_classes.DEVIATION_CLASSES.items()
                        if any(map(cls.matcher, probe_report.unclassified_hunks))
                    ),
                ]
                report = parity_classes.classify_parity_diff(leg_a, leg_b, active_classes=active)
                parity_classes.assert_parity(report)
                parity_summaries.append(
                    {
                        "left": report.left_surface,
                        "right": report.right_surface,
                        "executed_scenarios": len(report.executed_scenarios),
                        "total_hunks": report.total_hunks,
                        "class_counts": report.class_counts,
                        "ok": report.ok,
                    }
                )
                print(
                    f"parity[{report.left_surface}<->{report.right_surface}]: PASS "
                    f"scenarios={len(report.executed_scenarios)} hunks={report.total_hunks} "
                    f"classes={report.class_counts}",
                    flush=True,
                )

        summary = {
            "total_scenarios_defined": len(all_scenarios),
            "legs": [
                {
                    "meta": leg["meta"],
                    "identity": _stable_identity_fields(leg["identity"]),
                    "executed_scenarios": leg["executed_scenarios"],
                    "declined_scenarios": leg["declined_scenarios"],
                    "skipped_by_capability": leg["skipped_by_capability"],
                }
                for leg in legs
            ],
            "parity": parity_summaries,
            "passed": True,
        }
        if args.json_out is not None:
            args.json_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
