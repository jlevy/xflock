#!/usr/bin/env python3
"""
Build packaged conformance drivers once and run Tier 2 parity, cross-language interop,
and the broken-lock negative probe against that exact single prepared driver set.

Avoids rebuilding the Python wheel, Rust `.crate` binary, and TypeScript `.tgz` three
separate times in `Makefile` and CI while keeping each assertion an independent process.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import shlex
import subprocess
import sys
from pathlib import Path

CONFORMANCE_DIR = Path(__file__).resolve().parent
REPO_ROOT = CONFORMANCE_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from conformance.run_conformance import (  # noqa: E402
    DriverSpec,
    build_packaged_python_driver,
    build_packaged_rust_driver,
    build_packaged_ts_driver,
    resolve_drivers,
)


def _run_step(script: Path, extra_args: list[str]) -> None:
    cmd = [sys.executable, str(script), *extra_args]
    print(f">> {' '.join(cmd)}", flush=True)
    subprocess.run(cmd, cwd=REPO_ROOT, check=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Prepare packaged drivers once and run parity, interop, and broken-lock checks."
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
        help="Build Python wheel offline once into an isolated venv.",
    )
    parser.add_argument(
        "--build-rust-crate",
        action="store_true",
        help="Package Rust `.crate` and build the conformance driver once outside checkout.",
    )
    parser.add_argument(
        "--build-ts-package",
        action="store_true",
        help="Pack TypeScript npm tarball offline once into an isolated directory.",
    )
    parser.add_argument(
        "--require-capabilities",
        default="",
        metavar="CAP,CAP",
        help="Capabilities this host must have, passed on to `run_conformance.py`.",
    )
    args = parser.parse_args(argv)

    with contextlib.ExitStack() as stack:
        extra: list[DriverSpec] = []
        if args.build_python_wheel:
            extra.append(stack.enter_context(build_packaged_python_driver()))
        if args.build_rust_crate:
            extra.append(stack.enter_context(build_packaged_rust_driver()))
        if args.build_ts_package:
            extra.append(stack.enter_context(build_packaged_ts_driver()))
        drivers = resolve_drivers(args.driver, extra_drivers=extra)

        driver_flags: list[str] = []
        for drv in drivers:
            cmd_str = subprocess.list2cmdline(drv.argv) if os.name == "nt" else shlex.join(drv.argv)
            driver_flags.extend(["--driver", f"{drv.name}={cmd_str}"])

        _run_step(
            CONFORMANCE_DIR / "run_conformance.py",
            [*driver_flags, "--require-capabilities", args.require_capabilities],
        )
        _run_step(CONFORMANCE_DIR / "interop.py", driver_flags)
        _run_step(CONFORMANCE_DIR / "interop.py", [*driver_flags, "--self-test-broken-lock"])

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
