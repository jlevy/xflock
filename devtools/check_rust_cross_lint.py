#!/usr/bin/env python3
"""
Verify Rust crate lint floor, runtime dependency floor, and cross-target Clippy cleanliness.

Two execution modes for cross-target Clippy:
- Local mode (default): checks host target plus every installed target from the target matrix,
  requiring at least one target to be verified and reporting any skipped uninstalled targets.
- Strict mode (`--strict`, used in CI): fails if any required target is not installed.

Zero third-party dependencies (Python stdlib only).
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any, cast

REPO_ROOT = Path(__file__).resolve().parent.parent
RUST_DIR = REPO_ROOT / "rust"
MANIFEST_PATH = RUST_DIR / "Cargo.toml"

DEFAULT_CROSS_TARGETS: tuple[str, ...] = (
    "aarch64-unknown-linux-gnu",
    "x86_64-unknown-linux-musl",
    "i686-unknown-linux-gnu",
    "x86_64-pc-windows-msvc",
)

# Runtime dependency floor: ONLY libc (Unix) and narrow windows-sys (+ its windows-link shim).
ALLOWED_RUNTIME_CRATES: frozenset[str] = frozenset(
    {
        "xflock",
        "libc",
        "windows-sys",
        "windows-link",
    }
)

EXPECTED_EDITION = "2024"
EXPECTED_MSRV = "1.85"


def _run_capture(cmd: list[str], cwd: Path = RUST_DIR) -> str:
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        detail = (res.stderr or res.stdout).strip()
        raise RuntimeError(f"Command failed ({res.returncode}): {' '.join(cmd)}\n{detail}")
    return res.stdout


def _lint_is_denied(entry: object) -> bool:
    if entry == "deny":
        return True
    if isinstance(entry, dict):
        entry_map = cast("dict[str, Any]", entry)
        return entry_map.get("level") == "deny"
    return False


def verify_manifest_and_metadata(manifest_path: Path = MANIFEST_PATH) -> str:
    """Verify crate metadata and `[lints]` floor in `rust/Cargo.toml`."""
    raw_toml = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    meta_out = _run_capture(
        [
            "cargo",
            "metadata",
            "--manifest-path",
            str(manifest_path),
            "--no-deps",
            "--format-version",
            "1",
        ]
    )
    meta = cast("dict[str, Any]", json.loads(meta_out))
    packages = cast("list[dict[str, Any]]", meta.get("packages", []))
    pkg = next((p for p in packages if p.get("name") == "xflock"), None)
    if pkg is None:
        raise ValueError("cargo metadata did not report package 'xflock'")

    edition = str(pkg.get("edition", ""))
    if edition != EXPECTED_EDITION:
        raise ValueError(f"Expected edition {EXPECTED_EDITION!r}, got {edition!r}")

    rust_version = str(pkg.get("rust_version", ""))
    if rust_version != EXPECTED_MSRV:
        raise ValueError(f"Expected rust-version {EXPECTED_MSRV!r}, got {rust_version!r}")

    # Verify declared normal runtime dependencies in cargo metadata.
    declared_normal = [
        str(d.get("name", ""))
        for d in cast("list[dict[str, Any]]", pkg.get("dependencies", []))
        if d.get("kind") is None
    ]
    unexpected_declared = sorted(set(declared_normal) - ALLOWED_RUNTIME_CRATES)
    if unexpected_declared:
        raise ValueError(
            f"Forbidden normal runtime dependencies in Cargo.toml: {unexpected_declared}"
        )

    lints = cast("dict[str, Any]", raw_toml.get("lints", {}))
    rust_lints = cast("dict[str, Any]", lints.get("rust", {}))
    clippy_lints = cast("dict[str, Any]", lints.get("clippy", {}))

    for required_rust_lint in ("warnings", "missing_docs", "unsafe_code"):
        if not _lint_is_denied(rust_lints.get(required_rust_lint)):
            raise ValueError(f"[lints.rust] must deny {required_rust_lint!r}")

    for required_clippy_lint in ("pedantic", "unwrap_used"):
        if not _lint_is_denied(clippy_lints.get(required_clippy_lint)):
            raise ValueError(f"[lints.clippy] must deny {required_clippy_lint!r}")

    return str(pkg.get("version", ""))


def verify_runtime_dependency_tree(manifest_path: Path = MANIFEST_PATH) -> list[str]:
    """Verify transitive normal runtime dependencies via `cargo tree` across all targets."""
    tree_out = _run_capture(
        [
            "cargo",
            "tree",
            "--manifest-path",
            str(manifest_path),
            "--locked",
            "-p",
            "xflock",
            "--edges",
            "normal",
            "--target",
            "all",
            "--prefix",
            "none",
        ]
    )
    crates: set[str] = set()
    for line in tree_out.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        crate_name = stripped.split()[0]
        crates.add(crate_name)

    if "xflock" not in crates:
        raise ValueError("cargo tree output did not include 'xflock'")

    forbidden = sorted(crates - ALLOWED_RUNTIME_CRATES)
    if forbidden:
        raise ValueError(
            f"Runtime dependency floor violated: unexpected crate(s) {forbidden} "
            f"(allowed: {sorted(ALLOWED_RUNTIME_CRATES)})"
        )
    return sorted(crates)


def list_installed_targets() -> set[str]:
    out = _run_capture(["rustup", "target", "list", "--installed"])
    return {line.strip() for line in out.splitlines() if line.strip()}


def run_clippy(target: str | None = None, manifest_path: Path = MANIFEST_PATH) -> None:
    cmd = [
        "cargo",
        "clippy",
        "--manifest-path",
        str(manifest_path),
        "--locked",
        "--all-targets",
    ]
    if target is not None:
        cmd.extend(["--target", target])
    cmd.extend(["--", "-D", "warnings"])
    label = target or "host"
    print(f">> cargo clippy ({label})", flush=True)
    res = subprocess.run(cmd, cwd=RUST_DIR, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"clippy failed for target {label!r} (exit {res.returncode})")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Rust lint floor, runtime dependency floor, and cross-target clippy."
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail if any required cross-compilation target is not installed.",
    )
    parser.add_argument(
        "--target",
        action="append",
        dest="targets",
        default=None,
        help="Cross-compilation target triple to check (repeatable; defaults to full matrix).",
    )
    parser.add_argument(
        "--skip-host",
        action="store_true",
        help="Skip the default host-target clippy pass and check only explicit cross-targets.",
    )
    args = parser.parse_args(argv)

    version = verify_manifest_and_metadata()
    runtime_crates = verify_runtime_dependency_tree()
    print(f"OK: xflock {version} lint floor + runtime deps verified: {runtime_crates}")

    installed = list_installed_targets()
    requested = tuple(args.targets) if args.targets else DEFAULT_CROSS_TARGETS
    missing = [t for t in requested if t not in installed]
    present = [t for t in requested if t in installed]

    if args.strict and missing:
        print(
            f"ERROR: --strict mode requires installed rustup targets, missing: {missing}",
            file=sys.stderr,
        )
        return 1

    checked: list[str] = []
    if not args.skip_host:
        run_clippy(target=None)
        checked.append("host")

    for target in present:
        run_clippy(target=target)
        checked.append(target)

    if not checked:
        print("ERROR: zero targets were checked by clippy.", file=sys.stderr)
        return 1

    if missing:
        print(f"NOTE: skipped uninstalled targets in local mode: {missing}")
    print(f"OK: Rust cross-target clippy passed for {len(checked)} target(s): {checked}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
