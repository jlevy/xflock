#!/usr/bin/env python3
"""
Verify the packaged Rust `.crate` archive before publishing.

Runs `cargo package --locked`, checks `.crate` archive hygiene (no repo/dev tooling files),
unpacks the `.crate` into an isolated temporary directory outside the source checkout, runs
offline tests (`cargo test --locked --offline`), builds the packaged `xflock-conformance-driver`
example against only the packaged crate, and executes an end-to-end acquire/release smoke test.

Zero third-party dependencies (Python stdlib only).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path
from typing import Any, cast

REPO_ROOT = Path(__file__).resolve().parent.parent
RUST_DIR = REPO_ROOT / "rust"
MANIFEST_PATH = RUST_DIR / "Cargo.toml"
LOCKFILE_PATH = RUST_DIR / "Cargo.lock"

FORBIDDEN_CRATE_TOP_ENTRIES: frozenset[str] = frozenset(
    {
        ".agents",
        ".claude",
        ".codex",
        ".tbd",
        ".github",
        "AGENTS.md",
        "CLAUDE.md",
        "Makefile",
        "devtools",
        "target",
        "clippy.toml",
        "deny.toml",
        "rust-toolchain.toml",
        "rustfmt.toml",
    }
)

REQUIRED_CRATE_RELPATHS: tuple[str, ...] = (
    "Cargo.toml",
    "LICENSE",
    "README.md",
    "src/lib.rs",
    "src/protocol.rs",
    "src/fs.rs",
    "src/liveness.rs",
    "src/locking.rs",
    "src/locking/fault_tests.rs",
    "tests/integration.rs",
    "examples/xflock-conformance-driver.rs",
)


def read_crate_metadata(manifest_path: Path = MANIFEST_PATH) -> tuple[str, str]:
    doc = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    pkg = cast("dict[str, Any]", doc.get("package", {}))
    name = str(pkg["name"])
    version = str(pkg["version"])
    return name, version


def package_crate(
    *,
    target_dir: Path,
    allow_dirty: bool = False,
    offline: bool = True,
) -> Path:
    name, version = read_crate_metadata()
    cmd = ["cargo", "package", "--locked"]
    if offline:
        cmd.append("--offline")
    if allow_dirty:
        cmd.append("--allow-dirty")
    env = _clean_isolated_env()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    print(f">> {' '.join(cmd)} (CARGO_TARGET_DIR={target_dir})", flush=True)
    subprocess.run(cmd, cwd=RUST_DIR, env=env, check=True)

    crate_path = target_dir / "package" / f"{name}-{version}.crate"
    if not crate_path.is_file():
        raise FileNotFoundError(f"Expected packaged crate at {crate_path}")
    return crate_path


def verify_crate_hygiene(crate_path: Path) -> None:
    with tarfile.open(crate_path, "r:gz") as tf:
        members = tf.getnames()
    if not members:
        raise ValueError(f"Crate archive is empty: {crate_path}")

    rel_paths: set[str] = set()
    leaked: list[str] = []
    for member in members:
        parts = Path(member).parts
        rel_parts = parts[1:] if len(parts) > 1 else parts
        if not rel_parts:
            continue
        rel_posix = "/".join(rel_parts)
        rel_paths.add(rel_posix)
        if rel_parts[0] in FORBIDDEN_CRATE_TOP_ENTRIES:
            leaked.append(member)

    if leaked:
        raise ValueError(f"Forbidden dev/repo files found in {crate_path.name}: {leaked[:10]}")

    missing = [req for req in REQUIRED_CRATE_RELPATHS if req not in rel_paths]
    if missing:
        raise ValueError(f"Packaged crate {crate_path.name} is missing required files: {missing}")


def _clean_isolated_env() -> dict[str, str]:
    env = dict(os.environ)
    env.pop("XFLOCK_CONFORMANCE_DIR", None)
    env.pop("CARGO_TARGET_DIR", None)
    return env


def verify_unpacked_crate(crate_path: Path, expected_version: str) -> None:
    """Unpack `.crate` outside the checkout, test offline, and smoke-test the packaged driver."""
    with tempfile.TemporaryDirectory(prefix="xflock-rust-pkg-") as tmp_str:
        tmp_dir = Path(tmp_str)
        with tarfile.open(crate_path, "r:gz") as tf:
            tf.extractall(tmp_dir, filter="data")

        roots = [p for p in tmp_dir.iterdir() if p.is_dir()]
        if len(roots) != 1:
            raise ValueError(f"Expected 1 root directory in {crate_path.name}, found {roots}")
        crate_root = roots[0]

        # Cargo omits Cargo.lock from pure library crates (no [[bin]]); copy the committed
        # workspace lockfile so offline builds resolve against the exact audited dependency set.
        unpacked_lock = crate_root / "Cargo.lock"
        if not unpacked_lock.is_file():
            shutil.copy2(LOCKFILE_PATH, unpacked_lock)

        unpacked_target = tmp_dir / "target"
        env = _clean_isolated_env()
        env["CARGO_TARGET_DIR"] = str(unpacked_target)

        # 1. Run all unit, property, fault, integration, and doc tests offline (no ../conformance).
        print(">> cargo test --locked --offline (unpacked .crate)", flush=True)
        subprocess.run(
            ["cargo", "test", "--locked", "--offline"],
            cwd=crate_root,
            env=env,
            check=True,
        )

        # 2. Build the packaged conformance driver example offline using only the public API.
        print(
            ">> cargo build --locked --offline --example xflock-conformance-driver",
            flush=True,
        )
        subprocess.run(
            ["cargo", "build", "--locked", "--offline", "--example", "xflock-conformance-driver"],
            cwd=crate_root,
            env=env,
            check=True,
        )

        exe_suffix = ".exe" if os.name == "nt" else ""
        driver_bin = (
            unpacked_target / "debug" / "examples" / f"xflock-conformance-driver{exe_suffix}"
        )
        if not driver_bin.is_file():
            raise FileNotFoundError(f"Built conformance driver missing at {driver_bin}")

        # 3. Smoke-test meta, identity, and acquire+release via the packaged driver.
        meta_res = subprocess.run(
            [str(driver_bin), "meta"],
            cwd=tmp_dir,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        meta_doc = cast("dict[str, Any]", json.loads(meta_res.stdout.strip().splitlines()[-1]))
        if meta_doc.get("surface") != "rust":
            raise ValueError(f"Unexpected driver surface: {meta_doc!r}")
        if meta_doc.get("version") != expected_version:
            raise ValueError(
                f"Driver version {meta_doc.get('version')!r} != expected {expected_version!r}"
            )

        id_res = subprocess.run(
            [str(driver_bin), "identity", "--path", str(tmp_dir)],
            cwd=tmp_dir,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        id_doc = cast("dict[str, Any]", json.loads(id_res.stdout.strip().splitlines()[-1]))
        owner = cast("dict[str, Any]", id_doc.get("owner", {}))
        if (
            not owner.get("host")
            or not isinstance(owner.get("pid"), int)
            or owner["pid"] <= 0
            or not isinstance(id_doc.get("is_verified_local_fs"), bool)
        ):
            raise ValueError(f"Invalid driver identity output: {id_doc!r}")

        smoke_lock = tmp_dir / "smoke.lock"
        acq_res = subprocess.run(
            [
                str(driver_bin),
                "acquire",
                "--lock",
                str(smoke_lock),
                "--timeout",
                "2",
                "--release-after",
                "true",
            ],
            cwd=tmp_dir,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        acq_doc = cast("dict[str, Any]", json.loads(acq_res.stdout.strip().splitlines()[-1]))
        if acq_doc.get("ok") is not True or acq_doc.get("released") is not True:
            raise ValueError(f"Packaged driver acquire smoke test failed: {acq_doc!r}")
        if (smoke_lock / "held").exists():
            raise ValueError(f"Smoke lock held dir remained after release: {smoke_lock}")
        if sorted(p.name for p in smoke_lock.iterdir()) != [".xflock-f02"]:
            raise ValueError(
                f"Unexpected idle f02 container contents: {list(smoke_lock.iterdir())}"
            )
        clean_res = subprocess.run(
            [str(driver_bin), "clean", "--lock", str(smoke_lock)],
            cwd=tmp_dir,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        clean_doc = cast("dict[str, Any]", json.loads(clean_res.stdout.strip().splitlines()[-1]))
        if clean_doc.get("ok") is not True or clean_doc.get("cleaned") is not True:
            raise ValueError(f"Packaged driver clean smoke test failed: {clean_doc!r}")
        if smoke_lock.exists():
            raise ValueError(f"Smoke lock container remained after clean: {smoke_lock}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Package and verify the Rust xflock crate.")
    parser.add_argument(
        "--allow-dirty",
        action="store_true",
        help="Pass --allow-dirty to `cargo package` (useful before committing changes).",
    )
    parser.add_argument(
        "--online",
        action="store_true",
        help="Allow network access during `cargo package` (default is --offline).",
    )
    parser.add_argument(
        "--expect-tag",
        default=None,
        help="Optional release tag (e.g. v0.1.0) that must match Cargo.toml package.version.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Optional directory to copy the verified `.crate` archive into.",
    )
    args = parser.parse_args(argv)

    name, version = read_crate_metadata()
    if args.expect_tag:
        expected = args.expect_tag.removeprefix("v")
        if version != expected:
            print(
                f"ERROR: tag {args.expect_tag!r} expects version {expected!r}, "
                f"but rust/Cargo.toml has {version!r}",
                file=sys.stderr,
            )
            return 1

    with tempfile.TemporaryDirectory(prefix="xflock-rust-package-target-") as pkg_target_str:
        crate_path = package_crate(
            target_dir=Path(pkg_target_str),
            allow_dirty=args.allow_dirty,
            offline=not args.online,
        )
        verify_crate_hygiene(crate_path)
        verify_unpacked_crate(crate_path, version)
        if args.out_dir is not None:
            args.out_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(crate_path, args.out_dir / crate_path.name)

    print(f"OK: Verified {crate_path.name} ({name}=={version})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
