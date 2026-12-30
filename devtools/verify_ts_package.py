"""
Verify built TypeScript npm tarball artifacts before publishing.

Runs `pnpm run build`, `pnpm run publint`, and `pnpm pack`, verifies tarball hygiene
(required `dist/index.mjs`, `dist/index.d.mts`, `README.md`, `LICENSE`; zero `src/`,
`tests/`, `scripts/`, or tooling leakage; zero runtime `dependencies`), installs offline
with `--ignore-scripts` into an isolated temp directory outside the checkout, runs an
isolated ESM smoke test, and verifies the packed conformance driver.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path
from typing import Any, cast

REPO_ROOT = Path(__file__).resolve().parent.parent
TS_DIR = REPO_ROOT / "typescript"

REQUIRED_TARBALL_ENTRIES = (
    "package/package.json",
    "package/dist/index.mjs",
    "package/dist/index.d.mts",
    "package/README.md",
    "package/LICENSE",
)

FORBIDDEN_TOP_ENTRIES = frozenset(
    {
        "src",
        "tests",
        "scripts",
        "coverage",
        "node_modules",
        "tsconfig.json",
        "eslint.config.mjs",
        "vitest.config.ts",
        "tsdown.config.mjs",
        "tsdown.config.ts",
        "pnpm-lock.yaml",
        "pnpm-workspace.yaml",
        ".prettierrc.json",
        ".prettierignore",
        ".agents",
        ".claude",
        ".codex",
        ".tbd",
        ".github",
    }
)


def _find_tool(name: str) -> str:
    found = shutil.which(name)
    if found is None:
        raise FileNotFoundError(f"Required executable not found on PATH: {name!r}")
    return found


def verify_tarball(tarball_path: Path, expect_tag: str | None = None) -> str:
    """Verify tarball contents, zero runtime dependencies, and optional tag match."""
    with tarfile.open(tarball_path, "r:gz") as tf:
        members = set(tf.getnames())
        if not members:
            raise ValueError(f"npm tarball is empty: {tarball_path}")

        missing = [req for req in REQUIRED_TARBALL_ENTRIES if req not in members]
        if missing:
            raise ValueError(f"Tarball {tarball_path.name} missing required files: {missing}")

        leaked: list[str] = []
        for member in sorted(members):
            parts = Path(member).parts
            rel_parts = parts[1:] if len(parts) > 1 and parts[0] == "package" else parts
            if rel_parts and rel_parts[0] in FORBIDDEN_TOP_ENTRIES:
                leaked.append(member)
        if leaked:
            raise ValueError(f"Forbidden files leaked into {tarball_path.name}: {leaked[:10]}")

        pkg_member = tf.extractfile("package/package.json")
        if pkg_member is None:
            raise ValueError(f"Could not read package/package.json from {tarball_path.name}")
        pkg = cast("dict[str, Any]", json.loads(pkg_member.read().decode("utf-8")))

    if pkg.get("name") != "xflock":
        raise ValueError(f"Expected package name 'xflock', got {pkg.get('name')!r}")
    deps = pkg.get("dependencies", {})
    if deps:
        raise ValueError(f"xflock must have zero runtime dependencies, found: {deps!r}")

    pkg_version = pkg.get("version")
    if not isinstance(pkg_version, str) or not pkg_version:
        raise ValueError(f"Tarball {tarball_path.name} package.json missing version")

    if expect_tag is not None:
        expected_version = expect_tag.removeprefix("v")
        if pkg_version != expected_version:
            raise ValueError(
                f"Tag {expect_tag!r} expects version {expected_version!r}, "
                f"but package.json has {pkg_version!r}"
            )

    return pkg_version


def smoke_test_tarball(tarball_path: Path, expected_version: str) -> None:
    """Install packed tarball offline outside the checkout and run ESM & driver smoke tests."""
    tarball_abs = tarball_path.resolve()
    npm_exe = _find_tool("npm")
    node_exe = _find_tool("node")
    driver_script = (TS_DIR / "tests" / "conformance_driver.mjs").resolve()

    with tempfile.TemporaryDirectory(prefix="xflock-ts-pkg-smoke-") as tmp_str:
        tmp_dir = Path(tmp_str).resolve()
        (tmp_dir / "package.json").write_text(
            json.dumps({"name": "xflock-smoke", "private": True, "type": "module"}) + "\n",
            encoding="utf-8",
        )

        # Install the zero-dependency packed tarball offline with scripts disabled.
        subprocess.run(
            [
                npm_exe,
                "install",
                "--offline",
                "--ignore-scripts",
                "--no-audit",
                "--no-fund",
                str(tarball_abs),
            ],
            cwd=tmp_dir,
            check=True,
        )

        installed_entry = (tmp_dir / "node_modules" / "xflock" / "dist" / "index.mjs").resolve()
        if not installed_entry.is_file():
            raise ValueError(f"Installed tarball missing {installed_entry}")

        smoke_js = (
            "import assert from 'node:assert/strict';\n"
            "import fs from 'node:fs';\n"
            "import path from 'node:path';\n"
            "import { fileURLToPath } from 'node:url';\n"
            "import {\n"
            "  LockTimeoutError,\n"
            "  LockLostError,\n"
            "  acquireXflock,\n"
            "  acquireXflockSync,\n"
            "  cleanXflock,\n"
            "  cleanXflockSync,\n"
            "  releaseXflock,\n"
            "  releaseXflockSync,\n"
            "  withXflock,\n"
            "  withXflockSync,\n"
            "} from 'xflock';\n"
            f"const expectedVersion = {expected_version!r};\n"
            f"const installRoot = {str(tmp_dir)!r};\n"
            "const resolved = fs.realpathSync(fileURLToPath(import.meta.resolve('xflock')));\n"
            "assert.ok(resolved.startsWith(fs.realpathSync(installRoot)), `Imported outside temp install: ${resolved}`);\n"
            "const installed = path.join(installRoot, 'node_modules', 'xflock', 'package.json');\n"
            "assert.equal(JSON.parse(fs.readFileSync(installed, 'utf8')).version, expectedVersion);\n"
            "const lockPath = path.join(installRoot, 'smoke.lock');\n"
            "const outFile = path.join(installRoot, 'smoke.txt');\n"
            "await withXflock(lockPath, async (held) => {\n"
            "  assert.equal(path.basename(held.lockPath), 'smoke.lock');\n"
            "  assert.equal(held.released, false);\n"
            "  const expectedState = process.platform === 'win32' ? 'unknown' : 'running';\n"
            "  await assert.rejects(\n"
            "    acquireXflock(lockPath, { timeoutMs: 0 }),\n"
            "    (e) => e instanceof LockTimeoutError && e.holderState === expectedState && e.holderToken === held.token,\n"
            "  );\n"
            "  fs.writeFileSync(outFile, 'packaged-async-ok', 'utf8');\n"
            "});\n"
            "assert.equal(fs.existsSync(path.join(lockPath, 'held')), false);\n"
            "assert.deepEqual(fs.readdirSync(lockPath), ['.xflock-f02']);\n"
            "assert.equal(await cleanXflock(lockPath), true);\n"
            "assert.equal(fs.existsSync(lockPath), false);\n"
            "assert.equal(fs.readFileSync(outFile, 'utf8'), 'packaged-async-ok');\n"
            "withXflockSync(lockPath, (held) => {\n"
            "  assert.equal(held.released, false);\n"
            "  fs.writeFileSync(outFile, 'packaged-sync-ok', 'utf8');\n"
            "});\n"
            "assert.equal(fs.existsSync(path.join(lockPath, 'held')), false);\n"
            "assert.equal(cleanXflockSync(lockPath), true);\n"
            "assert.equal(fs.existsSync(lockPath), false);\n"
            "const l1 = acquireXflockSync(lockPath, { timeoutMs: 0 });\n"
            "assert.equal(releaseXflockSync(lockPath, { token: l1.token }), true);\n"
            "assert.equal(l1.releaseSync(), false);\n"
            "const l2 = await acquireXflock(lockPath, { timeoutMs: 0 });\n"
            "assert.equal(await releaseXflock(lockPath, { token: l2.token }), true);\n"
            "assert.equal(await l2.release(), false);\n"
            "await assert.rejects(\n"
            "  withXflock(lockPath, async (lk) => {\n"
            "    assert.equal(await releaseXflock(lockPath, { token: lk.token }), true);\n"
            "  }),\n"
            "  (e) => e instanceof LockLostError,\n"
            ");\n"
        )
        env = {k: v for k, v in os.environ.items() if k != "NODE_OPTIONS"}
        subprocess.run(
            [node_exe, "--input-type=module", "-e", smoke_js],
            cwd=tmp_dir,
            env=env,
            check=True,
        )

        # Verify packed conformance driver runs cleanly against the installed tarball artifact.
        meta_proc = subprocess.run(
            [node_exe, str(driver_script), "--module", str(installed_entry), "meta"],
            cwd=tmp_dir,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        meta = cast("dict[str, Any]", json.loads(meta_proc.stdout.strip().splitlines()[-1]))
        if meta.get("surface") != "typescript":
            raise ValueError(f"Expected conformance driver surface 'typescript', got {meta!r}")
        artifact = Path(str(meta["artifact"])).resolve()
        if not artifact.is_relative_to(tmp_dir.resolve()):
            raise ValueError(
                f"Packed conformance driver imported xflock outside temp install: {artifact}"
            )

        id_dir = tmp_dir / "id-probe"
        id_dir.mkdir()
        id_proc = subprocess.run(
            [
                node_exe,
                str(driver_script),
                "--module",
                str(installed_entry),
                "identity",
                "--path",
                str(id_dir),
            ],
            cwd=tmp_dir,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        ident = cast("dict[str, Any]", json.loads(id_proc.stdout.strip().splitlines()[-1]))
        if not isinstance(ident.get("owner"), dict):
            raise ValueError(f"Packed conformance driver identity malformed: {ident!r}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate built TypeScript xflock npm tarball.")
    parser.add_argument(
        "--ts-dir",
        type=Path,
        default=TS_DIR,
        help="Path to the typescript/ package directory.",
    )
    parser.add_argument(
        "--expect-tag",
        default=None,
        help="Optional release tag (e.g. v0.1.0) that must match package.json version.",
    )
    parser.add_argument(
        "--pack-dir",
        type=Path,
        default=None,
        help="Optional output directory to retain the packed .tgz tarball.",
    )
    args = parser.parse_args(argv)

    ts_dir = args.ts_dir.resolve()
    pnpm_exe = _find_tool("pnpm")

    subprocess.run([pnpm_exe, "run", "build"], cwd=ts_dir, check=True)
    subprocess.run([pnpm_exe, "run", "publint"], cwd=ts_dir, check=True)

    with tempfile.TemporaryDirectory(prefix="xflock-ts-pack-") as pack_tmp:
        out_dir = args.pack_dir.resolve() if args.pack_dir is not None else Path(pack_tmp)
        out_dir.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [pnpm_exe, "pack", "--pack-destination", str(out_dir)],
            cwd=ts_dir,
            check=True,
        )
        tarballs = sorted(out_dir.glob("xflock-*.tgz"))
        if len(tarballs) != 1:
            raise ValueError(f"Expected 1 xflock-*.tgz in {out_dir}, found {tarballs}")
        tarball = tarballs[0]

        version = verify_tarball(tarball, expect_tag=args.expect_tag)
        smoke_test_tarball(tarball, version)
        print(f"Verified {tarball.name} (xflock@{version}, 0 runtime dependencies)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
