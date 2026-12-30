"""
Verify built Python wheel and sdist artifacts before publishing.

Checks sdist hygiene (no agent/tooling files), wheel contents (`py.typed` and package files),
optional tag-to-version agreement, and a clean-environment import + lock smoke test run
outside the source checkout.
"""

import argparse
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import venv
import zipfile
from email.parser import Parser
from pathlib import Path

from packaging.version import Version

FORBIDDEN_SDIST_ENTRIES = (
    ".agents",
    ".claude",
    ".codex",
    ".tbd",
    ".github",
    ".copier-answers.yml",
    "AGENTS.md",
    "CLAUDE.md",
    "Makefile",
    "devtools",
    "attic",
    "uv.lock",
    "uv.toml",
)

FORBIDDEN_SDIST_RELPATHS = (
    "tests/test_verify_package.py",
    "tests/test_verify_release_plan.py",
    "tests/test_docs_and_workflows.py",
    "tests/test_verify_network_fs.py",
    "tests/test_properties.py",
    "tests/test_conformance_vectors.py",
    "tests/conformance_driver.py",
)


def _find_single_artifact(dist_dir: Path, suffix: str) -> Path:
    matches = sorted(dist_dir.glob(f"*{suffix}"))
    if len(matches) != 1:
        names = [p.name for p in matches]
        raise ValueError(
            f"Expected exactly 1 *{suffix} in {dist_dir}, found {len(matches)}: {names}"
        )
    return matches[0]


def verify_sdist(sdist_path: Path) -> None:
    with tarfile.open(sdist_path, "r:gz") as tf:
        members = tf.getnames()
    if not members:
        raise ValueError(f"Source distribution is empty: {sdist_path}")

    leaked: list[str] = []
    for member in members:
        # Tar entries are rooted under `<name>-<version>/...`.
        parts = Path(member).parts
        rel_parts = parts[1:] if len(parts) > 1 else parts
        rel_posix = "/".join(rel_parts)
        if rel_parts and (
            rel_parts[0] in FORBIDDEN_SDIST_ENTRIES or rel_posix in FORBIDDEN_SDIST_RELPATHS
        ):
            leaked.append(member)
    if leaked:
        raise ValueError(f"Forbidden tooling files found in {sdist_path.name}: {leaked[:10]}")


def verify_sdist_pytest(sdist_path: Path) -> None:
    """Unpack the sdist in an isolated directory and run pytest against its shipped tests."""
    with tempfile.TemporaryDirectory(prefix="xflock-sdist-pytest-") as tmp_str:
        tmp_dir = Path(tmp_str)
        with tarfile.open(sdist_path, "r:gz") as tf:
            tf.extractall(tmp_dir, filter="data")
        roots = [p for p in tmp_dir.iterdir() if p.is_dir()]
        if len(roots) != 1:
            raise ValueError(f"Expected 1 root directory in {sdist_path.name}, found {roots}")
        sdist_root = roots[0]
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["PYTHONPATH"] = str(sdist_root / "src")
        subprocess.run(
            [sys.executable, "-m", "pytest", "-q"],
            cwd=sdist_root,
            env=env,
            check=True,
        )


def verify_wheel(wheel_path: Path, expect_tag: str | None = None) -> str:
    with zipfile.ZipFile(wheel_path, "r") as zf:
        names = set(zf.namelist())
        for required in (
            "xflock/__init__.py",
            "xflock/__main__.py",
            "xflock/_cli.py",
            "xflock/locking.py",
            "xflock/_protocol.py",
            "xflock/_fs.py",
            "xflock/_liveness.py",
            "xflock/py.typed",
        ):
            if required not in names:
                raise ValueError(f"Wheel {wheel_path.name} is missing {required}")

        ep_names = [n for n in names if n.endswith(".dist-info/entry_points.txt")]
        if len(ep_names) != 1:
            raise ValueError(f"Expected 1 entry_points.txt in {wheel_path.name}, found {ep_names}")
        ep_text = zf.read(ep_names[0]).decode("utf-8")
        normalized_ep = (
            "\n".join(line.strip() for line in ep_text.splitlines() if line.strip()) + "\n"
        )
        expected_ep = "[console_scripts]\nxflock = xflock._cli:main\n"
        if normalized_ep != expected_ep:
            raise ValueError(
                f"Wheel {wheel_path.name} entry_points.txt mismatch: "
                f"expected {expected_ep!r}, got {ep_text!r}"
            )

        metadata_names = [n for n in names if n.endswith(".dist-info/METADATA")]
        if len(metadata_names) != 1:
            raise ValueError(
                f"Expected 1 METADATA file in {wheel_path.name}, found {metadata_names}"
            )
        metadata_text = zf.read(metadata_names[0]).decode("utf-8")

    parsed = Parser().parsestr(metadata_text)
    wheel_version = parsed.get("Version")
    if not wheel_version:
        raise ValueError(f"Wheel {wheel_path.name} METADATA is missing Version")

    if expect_tag:
        expected_version = str(Version(expect_tag.removeprefix("v")))
        actual_version = str(Version(wheel_version))
        if actual_version != expected_version:
            raise ValueError(
                f"Tag {expect_tag!r} expects version {expected_version!r}, "
                f"but wheel metadata has {wheel_version!r}"
            )

    return wheel_version


def _resolved_uv_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ if base_env is None else base_env)
    cfg = env.get("UV_CONFIG_FILE")
    if cfg:
        env["UV_CONFIG_FILE"] = str(Path(cfg).resolve())
    return env


def smoke_test_wheel(wheel_path: Path, expected_version: str) -> None:
    wheel_abs = wheel_path.resolve()
    install_env = _resolved_uv_env()
    with tempfile.TemporaryDirectory(prefix="xflock-pkg-smoke-") as tmp_str:
        tmp_dir = Path(tmp_str)
        venv_dir = tmp_dir / "venv"
        venv.create(venv_dir, with_pip=False, clear=True)
        venv_python = (
            venv_dir / "Scripts" / "python.exe" if os.name == "nt" else venv_dir / "bin" / "python"
        )

        # Install built wheel into the empty isolated venv with zero dependencies.
        subprocess.run(
            [
                "uv",
                "pip",
                "install",
                "--offline",
                "--python",
                str(venv_python),
                "--no-deps",
                str(wheel_abs),
            ],
            cwd=tmp_dir,
            env=install_env,
            check=True,
        )

        smoke_code = (
            "from pathlib import Path\n"
            "import xflock\n"
            f"expected = {expected_version!r}\n"
            f"venv_root = Path({str(venv_dir.resolve())!r})\n"
            "installed = Path(xflock.__file__).resolve()\n"
            "assert installed.is_relative_to(venv_root), f'Imported from outside venv: {installed}'\n"
            "assert xflock.__version__ == expected, f'{xflock.__version__!r} != {expected!r}'\n"
            "lock_path = Path('smoke.lock')\n"
            "out = Path('smoke.txt')\n"
            "with xflock.xflock(lock_path) as held:\n"
            "    assert held.lock_path.name == 'smoke.lock'\n"
            "    assert not held.released\n"
            "    out.write_text('packaged-ok', encoding='utf-8')\n"
            "assert held.released\n"
            "assert lock_path.is_dir() and not (lock_path / 'held').exists()\n"
            "assert sorted(p.name for p in lock_path.iterdir()) == ['.xflock-f02']\n"
            "assert xflock.clean_xflock(lock_path) is True\n"
            "assert not lock_path.exists()\n"
            "assert out.read_text(encoding='utf-8') == 'packaged-ok'\n"
        )
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        subprocess.run(
            [str(venv_python), "-I", "-c", smoke_code],
            cwd=tmp_dir,
            env=env,
            check=True,
        )

        # Smoke-test both installed CLI entry points (`xflock` script and `python -P -m xflock`).
        venv_cli = (
            venv_dir / "Scripts" / "xflock.exe" if os.name == "nt" else venv_dir / "bin" / "xflock"
        )
        if not venv_cli.is_file():
            raise ValueError(f"Installed wheel is missing expected console script: {venv_cli}")
        expected_ver_line = f"xflock {expected_version} (python)"
        for cli_argv in ([str(venv_cli)], [str(venv_python), "-P", "-m", "xflock"]):
            ver_res = subprocess.run(
                [*cli_argv, "--version"],
                cwd=tmp_dir,
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            if ver_res.stdout.strip() != expected_ver_line:
                raise ValueError(
                    f"CLI {cli_argv} --version returned {ver_res.stdout!r}, "
                    f"expected {expected_ver_line!r}"
                )
            run_res = subprocess.run(
                [
                    *cli_argv,
                    "run",
                    "cli-smoke.lock",
                    "--",
                    str(venv_python),
                    "-c",
                    "print('cli-ok')",
                ],
                cwd=tmp_dir,
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            if run_res.stdout.strip() != "cli-ok":
                raise ValueError(f"CLI {cli_argv} run output mismatch: {run_res.stdout!r}")
            insp_res = subprocess.run(
                [*cli_argv, "inspect", "--json", "cli-smoke.lock"],
                cwd=tmp_dir,
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            insp_data = json.loads(insp_res.stdout)
            if insp_data.get("status") != "unlocked":
                raise ValueError(f"CLI {cli_argv} inspect output mismatch: {insp_res.stdout!r}")
            clean_res = subprocess.run(
                [*cli_argv, "clean", "--json", "cli-smoke.lock"],
                cwd=tmp_dir,
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            clean_data = json.loads(clean_res.stdout)
            if clean_data.get("cleaned") is not True or (tmp_dir / "cli-smoke.lock").exists():
                raise ValueError(f"CLI {cli_argv} clean output mismatch: {clean_res.stdout!r}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate built xflock wheel and sdist.")
    parser.add_argument("--dist-dir", type=Path, default=Path("dist"))
    parser.add_argument(
        "--expect-tag",
        default=None,
        help="Optional release tag (e.g. v0.1.0) that must match wheel metadata Version.",
    )
    args = parser.parse_args()

    sdist = _find_single_artifact(args.dist_dir, ".tar.gz")
    wheel = _find_single_artifact(args.dist_dir, ".whl")

    verify_sdist(sdist)
    verify_sdist_pytest(sdist)
    wheel_version = verify_wheel(wheel, expect_tag=args.expect_tag)
    smoke_test_wheel(wheel, wheel_version)

    print(f"Verified {sdist.name} and {wheel.name} (xflock=={wheel_version})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
