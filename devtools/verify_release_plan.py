#!/usr/bin/env python3
"""
Verify synchronized multi-language release identity, changelog notes, and artifacts.

Enforces root `VERSION` as the single version authority across Git tags,
`typescript/package.json` (and exported `VERSION` in `typescript/src/index.ts`),
`rust/Cargo.toml`, `python/pyproject.toml`, `CHANGELOG.md`, and optional built release
artifacts (Python wheel/sdist, npm `.tgz`, Rust `.crate`). Produces and verifies an
immutable SHA-256 artifact manifest cleanly separated from publication evidence.

Zero third-party dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile
from dataclasses import dataclass
from email.parser import Parser
from pathlib import Path
from typing import Any, cast

REPO_ROOT = Path(__file__).resolve().parent.parent

ARTIFACT_MANIFEST_SCHEMA = "xflock-artifact-manifest/v1"
ARTIFACT_MANIFEST_RECORD_KIND = "artifact_manifest"

# Artifact manifests are frozen after validation and must never be mutated with
# downstream workflow or registry publication status (`release-engineering-rules`).
FORBIDDEN_EVIDENCE_KEYS = frozenset(
    {
        "channel_results",
        "evidence",
        "publication_state",
        "publication_status",
        "published",
        "published_at",
        "registry_responses",
        "release_evidence",
        "verified_at",
    }
)

VALID_CHANNELS = frozenset({"pypi", "npm", "crates.io"})
EMPTY_CHANNELS: frozenset[str] = frozenset()
VALID_ARTIFACT_TYPES = frozenset({"python_wheel", "python_sdist", "npm_tarball", "rust_crate"})

# Strict SemVer 2.0.0 without `+build` metadata (release identifiers must be unambiguous
# across Git tags, PyPI PEP 440, npm, and crates.io).
_SEMVER_RE = re.compile(
    r"^(?P<major>0|[1-9][0-9]*)\.(?P<minor>0|[1-9][0-9]*)\.(?P<patch>0|[1-9][0-9]*)"
    r"(?:-(?P<prerelease>(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?$"
)

_PEP440_PRERELEASE_RE = re.compile(
    r"^(?P<label>alpha|a|beta|b|rc|c|pre|preview|dev)(?:\.?(?P<num>0|[1-9][0-9]*))?$"
)
_PEP440_LABEL_MAP = {
    "alpha": "a",
    "a": "a",
    "beta": "b",
    "b": "b",
    "rc": "rc",
    "c": "rc",
    "pre": "rc",
    "preview": "rc",
    "dev": ".dev",
}

_TS_VERSION_CONST_RE = re.compile(
    r'^export\s+const\s+VERSION\s*=\s*"(?P<version>[^"]+)"\s*;',
    re.MULTILINE,
)

_CHANGELOG_H2_RE = re.compile(r"^##\s+")
_CHANGELOG_RELEASE_H2_RE = re.compile(
    r"^##\s+\[(?P<label>[^\]]+)\](?:\s*(?:[-–—]\s*\S.*|\([^)]+\)))?\s*$"
)
_FENCE_RE = re.compile(r"^[ \t]*(?P<fence>`{3,}|~{3,})")
_HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

_GIT_ENV_SCRUB = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
)


class ReleasePlanError(ValueError):
    """Raised when release identity, changelog, artifact, or manifest checks fail."""


@dataclass(frozen=True, slots=True)
class ArtifactRecord:
    """Immutable identity and digest of one validated packaged release artifact."""

    filename: str
    relpath: str
    channel: str
    artifact_type: str
    package_name: str
    package_version: str
    size_bytes: int
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifact_type": self.artifact_type,
            "channel": self.channel,
            "filename": self.filename,
            "package_name": self.package_name,
            "package_version": self.package_version,
            "relpath": self.relpath,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True, slots=True)
class ArtifactManifest:
    """Frozen build-and-validation artifact manifest, separate from publication evidence."""

    schema_version: str
    record_kind: str
    release_version: str
    release_tag: str
    source_commit: str | None
    artifacts: tuple[ArtifactRecord, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifacts": [a.to_dict() for a in self.artifacts],
            "record_kind": self.record_kind,
            "release_tag": self.release_tag,
            "release_version": self.release_version,
            "schema_version": self.schema_version,
            "source_commit": self.source_commit,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"


@dataclass(frozen=True, slots=True)
class ReleasePlanResult:
    """Structured outcome of a full release-plan verification run."""

    version: str
    expected_tag: str | None
    source_commit: str | None
    checked_targets: tuple[str, ...]
    changelog_notes: str
    artifacts: tuple[ArtifactRecord, ...]
    manifest_sha256: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifacts": [a.to_dict() for a in self.artifacts],
            "checked_targets": list(self.checked_targets),
            "expected_tag": self.expected_tag,
            "manifest_sha256": self.manifest_sha256,
            "source_commit": self.source_commit,
            "version": self.version,
        }


def _as_dict(obj: object) -> dict[str, Any] | None:
    return cast("dict[str, Any]", obj) if isinstance(obj, dict) else None


def _as_list(obj: object) -> list[Any] | None:
    return cast("list[Any]", obj) if isinstance(obj, list) else None


def _normalize_archive_path(member_name: str) -> tuple[str, ...]:
    cleaned = member_name.replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return tuple(part for part in cleaned.split("/") if part and part != ".")


def _git_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k not in _GIT_ENV_SCRUB}


def validate_semver(version: str) -> str:
    """Validate strict SemVer `X.Y.Z` or `X.Y.Z-prerelease` without `+build` metadata."""
    if not _SEMVER_RE.fullmatch(version):
        raise ReleasePlanError(
            f"Invalid SemVer version {version!r}: expected strict 'X.Y.Z' or 'X.Y.Z-prerelease' "
            "(no leading 'v' and no '+build' metadata)"
        )
    return version


def semver_to_pep440(version: str) -> str:
    """Convert strict SemVer to canonical PEP 440 for Python wheel/sdist metadata matching."""
    match = _SEMVER_RE.fullmatch(validate_semver(version))
    assert match is not None
    base = f"{match.group('major')}.{match.group('minor')}.{match.group('patch')}"
    prerelease = match.group("prerelease")
    if prerelease is None:
        return base

    pre_match = _PEP440_PRERELEASE_RE.fullmatch(prerelease)
    if pre_match is None:
        raise ReleasePlanError(
            f"SemVer prerelease {version!r} cannot be mapped unambiguously to PEP 440 "
            "(expected alpha/a, beta/b, rc/c/pre/preview, or dev with optional integer)"
        )
    pep_label = _PEP440_LABEL_MAP[pre_match.group("label")]
    num = pre_match.group("num") or "0"
    return f"{base}{pep_label}{num}"


def read_version_file(version_path: Path) -> str:
    """Read and validate the root `VERSION` file as the single version authority."""
    if not version_path.is_file():
        raise ReleasePlanError(f"Missing root VERSION file: {version_path}")
    raw = version_path.read_text(encoding="utf-8")
    if not raw:
        raise ReleasePlanError(f"Root VERSION file is empty: {version_path}")
    stripped_eol = raw[:-2] if raw.endswith("\r\n") else raw[:-1] if raw.endswith("\n") else raw
    if "\n" in stripped_eol or "\r" in stripped_eol:
        raise ReleasePlanError(
            f"Root VERSION file must contain a single line, got multiple lines in {version_path}"
        )
    if stripped_eol != stripped_eol.strip():
        raise ReleasePlanError(
            f"Root VERSION file contains leading or trailing spaces: {stripped_eol!r}"
        )
    return validate_semver(stripped_eol)


def verify_expect_tag(version: str, expect_tag: str) -> str:
    """Verify that the release tag matches `v{version}` verbatim."""
    expected = f"v{validate_semver(version)}"
    if expect_tag != expected:
        raise ReleasePlanError(
            f"Release tag mismatch: --expect-tag is {expect_tag!r}, "
            f"but root VERSION {version!r} requires {expected!r}"
        )
    return expect_tag


def resolve_git_commit(repo_root: Path, commit_ref: str = "HEAD") -> str | None:
    """Resolve `commit_ref` when `repo_root` is itself a Git worktree; otherwise return None."""
    root_resolved = repo_root.resolve()
    env = _git_env()
    top = subprocess.run(
        ["git", "-C", str(root_resolved), "rev-parse", "--show-toplevel"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if top.returncode != 0:
        return None
    if Path(top.stdout.strip()).resolve() != root_resolved:
        return None

    rev = subprocess.run(
        ["git", "-C", str(root_resolved), "rev-parse", "--verify", f"{commit_ref}^{{commit}}"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if rev.returncode != 0:
        detail = rev.stderr.strip() or rev.stdout.strip() or "unknown git error"
        raise ReleasePlanError(f"Could not resolve Git commit {commit_ref!r}: {detail}")
    return rev.stdout.strip()


def verify_main_ancestry(
    repo_root: Path,
    commit_ref: str = "HEAD",
    main_ref: str = "origin/main",
) -> str:
    """Verify `git merge-base --is-ancestor <commit_ref> <main_ref>` inside `repo_root`."""
    root_resolved = repo_root.resolve()
    env = _git_env()

    commit_sha = resolve_git_commit(root_resolved, commit_ref)
    if commit_sha is None:
        raise ReleasePlanError(f"{root_resolved} is not a Git repository root")

    main_sha = resolve_git_commit(root_resolved, main_ref)
    if main_sha is None:
        raise ReleasePlanError(f"Could not resolve main ref {main_ref!r} in {root_resolved}")

    proc = subprocess.run(
        ["git", "-C", str(root_resolved), "merge-base", "--is-ancestor", commit_ref, main_ref],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0:
        return commit_sha
    if proc.returncode == 1:
        raise ReleasePlanError(
            f"Release commit {commit_ref!r} ({commit_sha}) is not an ancestor of "
            f"{main_ref!r} ({main_sha})"
        )
    detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
    raise ReleasePlanError(f"git merge-base --is-ancestor {commit_ref} {main_ref} failed: {detail}")


def verify_typescript_package(repo_root: Path, expected_version: str) -> tuple[str, ...]:
    """Verify `typescript/package.json` and, when present, `typescript/src/index.ts`."""
    pkg_path = repo_root / "typescript" / "package.json"
    if not pkg_path.is_file():
        raise ReleasePlanError(f"Missing TypeScript package manifest: {pkg_path}")
    try:
        parsed = json.loads(pkg_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ReleasePlanError(f"Invalid JSON in {pkg_path}: {exc}") from exc
    pkg_dict = _as_dict(parsed)
    if pkg_dict is None:
        raise ReleasePlanError(f"Expected JSON object in {pkg_path}")
    actual_version = pkg_dict.get("version")
    if not isinstance(actual_version, str) or actual_version != expected_version:
        raise ReleasePlanError(
            f"typescript/package.json version drift: found {actual_version!r}, "
            f"expected {expected_version!r}"
        )

    checked = ["typescript/package.json"]
    index_path = repo_root / "typescript" / "src" / "index.ts"
    if index_path.is_file():
        index_text = index_path.read_text(encoding="utf-8")
        const_match = _TS_VERSION_CONST_RE.search(index_text)
        if const_match is None:
            raise ReleasePlanError(
                f'typescript/src/index.ts is missing `export const VERSION = "{expected_version}";`'
            )
        const_version = const_match.group("version")
        if const_version != expected_version:
            raise ReleasePlanError(
                f"typescript/src/index.ts VERSION drift: found {const_version!r}, "
                f"expected {expected_version!r}"
            )
        checked.append("typescript/src/index.ts")
    return tuple(checked)


def _extract_cargo_package_version(cargo_data: dict[str, Any], source_label: str) -> str:
    pkg = _as_dict(cargo_data.get("package"))
    if pkg is None:
        raise ReleasePlanError(f"{source_label} is missing [package] table")
    raw_version = pkg.get("version")
    if isinstance(raw_version, str):
        return raw_version
    version_table = _as_dict(raw_version)
    if version_table is not None and version_table.get("workspace") is True:
        workspace = _as_dict(cargo_data.get("workspace"))
        ws_pkg = _as_dict(workspace.get("package")) if workspace is not None else None
        ws_ver = ws_pkg.get("version") if ws_pkg is not None else None
        if isinstance(ws_ver, str):
            return ws_ver
        raise ReleasePlanError(
            f"{source_label} sets package.version.workspace = true without "
            "[workspace.package].version"
        )
    raise ReleasePlanError(
        f"{source_label} [package].version must be a string, got {raw_version!r}"
    )


def verify_rust_crate_manifest(
    repo_root: Path,
    expected_version: str,
    *,
    require_rust: bool = False,
) -> str | None:
    """Verify `rust/Cargo.toml` when present, or fail if `require_rust` is set and missing."""
    cargo_path = repo_root / "rust" / "Cargo.toml"
    if not cargo_path.is_file():
        if require_rust:
            raise ReleasePlanError(f"Missing required Rust manifest (--require-rust): {cargo_path}")
        return None

    try:
        parsed = tomllib.loads(cargo_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ReleasePlanError(f"Invalid TOML in {cargo_path}: {exc}") from exc

    actual_version = _extract_cargo_package_version(parsed, "rust/Cargo.toml")
    if actual_version != expected_version:
        raise ReleasePlanError(
            f"rust/Cargo.toml version drift: found {actual_version!r}, "
            f"expected {expected_version!r}"
        )
    return "rust/Cargo.toml"


def verify_python_pyproject(repo_root: Path, expected_version: str) -> str | None:
    """Verify `python/pyproject.toml` declares matching static version or dynamic versioning."""
    pyproject_path = repo_root / "python" / "pyproject.toml"
    if not pyproject_path.is_file():
        return None

    try:
        parsed = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ReleasePlanError(f"Invalid TOML in {pyproject_path}: {exc}") from exc

    project = _as_dict(parsed.get("project"))
    if project is None:
        raise ReleasePlanError("python/pyproject.toml is missing [project] table")

    static_version = project.get("version")
    if static_version is not None:
        expected_pep440 = semver_to_pep440(expected_version)
        if not isinstance(static_version, str) or static_version != expected_pep440:
            raise ReleasePlanError(
                f"python/pyproject.toml version drift: found {static_version!r}, "
                f"expected {expected_pep440!r}"
            )
        return "python/pyproject.toml"

    dynamic = _as_list(project.get("dynamic"))
    if dynamic is None or "version" not in dynamic:
        raise ReleasePlanError(
            'python/pyproject.toml must declare static `version` or `dynamic = ["version"]`'
        )
    return "python/pyproject.toml"


def _strip_trailing_html_comments(lines: list[str]) -> list[str]:
    """Remove trailing standalone `<!-- ... -->` blocks (such as doc guideline footers)."""
    trimmed = list(lines)
    while trimmed:
        while trimmed and not trimmed[-1].strip():
            trimmed.pop()
        if not trimmed or not trimmed[-1].strip().endswith("-->"):
            break
        start_idx: int | None = None
        for idx in range(len(trimmed) - 1, -1, -1):
            stripped = trimmed[idx].strip()
            if idx < len(trimmed) - 1 and "-->" in stripped:
                # An earlier comment already closed before the final line, so the final line's
                # `-->` is an inline trailing comment rather than a standalone footer block.
                break
            if stripped.startswith("<!--"):
                start_idx = idx
                break
        if start_idx is None:
            break
        del trimmed[start_idx:]
    while trimmed and not trimmed[0].strip():
        trimmed.pop(0)
    while trimmed and not trimmed[-1].strip():
        trimmed.pop()
    return trimmed


def _has_substantive_release_content(lines: list[str]) -> bool:
    """Return True when extracted notes contain non-empty prose or list content beyond headings."""
    in_comment = False
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        if in_comment:
            if "-->" in stripped:
                in_comment = False
            continue
        if stripped.startswith("<!--"):
            if "-->" not in stripped:
                in_comment = True
            continue
        if stripped.startswith("#"):
            continue
        return True
    return False


def extract_changelog_notes(changelog_text: str, version: str) -> str:
    """Extract the exact GitHub Release body for `## [<version>]` from `CHANGELOG.md`."""
    validate_semver(version)
    lines = changelog_text.splitlines()
    matches: list[int] = []
    h2_indices: list[int] = []

    active_fence_char: str | None = None
    active_fence_len = 0

    for idx, line in enumerate(lines):
        fence_match = _FENCE_RE.match(line)
        if fence_match is not None:
            fence = fence_match.group("fence")
            if active_fence_char is None:
                active_fence_char = fence[0]
                active_fence_len = len(fence)
                continue
            if fence[0] == active_fence_char and len(fence) >= active_fence_len:
                if not line[fence_match.end() :].strip():
                    active_fence_char = None
                    active_fence_len = 0
                    continue
        if active_fence_char is not None:
            continue

        if _CHANGELOG_H2_RE.match(line):
            h2_indices.append(idx)
            release_match = _CHANGELOG_RELEASE_H2_RE.match(line)
            if release_match is not None and release_match.group("label") == version:
                matches.append(idx)

    if not matches:
        raise ReleasePlanError(f"CHANGELOG.md is missing release section '## [{version}]'")
    if len(matches) > 1:
        raise ReleasePlanError(f"CHANGELOG.md contains duplicate '## [{version}]' sections")

    start_idx = matches[0]
    next_h2 = next((i for i in h2_indices if i > start_idx), len(lines))
    body_lines = _strip_trailing_html_comments(lines[start_idx + 1 : next_h2])
    if not body_lines or not _has_substantive_release_content(body_lines):
        raise ReleasePlanError(f"CHANGELOG.md section '## [{version}]' has empty release notes")
    return "\n".join(body_lines)


def verify_changelog(repo_root: Path, expected_version: str) -> str:
    """Verify `CHANGELOG.md` contains non-empty notes for `expected_version` and return them."""
    changelog_path = repo_root / "CHANGELOG.md"
    if not changelog_path.is_file():
        raise ReleasePlanError(f"Missing CHANGELOG.md: {changelog_path}")
    return extract_changelog_notes(changelog_path.read_text(encoding="utf-8"), expected_version)


def _sha256_file(path: Path) -> tuple[int, str]:
    hasher = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            size += len(chunk)
            hasher.update(chunk)
    return size, hasher.hexdigest()


EXPECTED_PACKAGE_NAME = "xflock"


def _inspect_python_wheel(
    path: Path,
    relpath: str,
    expected_pep440: str,
    *,
    expected_package_name: str = EXPECTED_PACKAGE_NAME,
) -> ArtifactRecord:
    try:
        with zipfile.ZipFile(path, "r") as zf:
            metadata_members = [
                name
                for name in zf.namelist()
                if len(_normalize_archive_path(name)) == 2
                and _normalize_archive_path(name)[0].endswith(".dist-info")
                and _normalize_archive_path(name)[1] == "METADATA"
            ]
            if len(metadata_members) != 1:
                raise ReleasePlanError(
                    f"Wheel {relpath} must contain exactly 1 *.dist-info/METADATA, "
                    f"found {metadata_members}"
                )
            metadata_text = zf.read(metadata_members[0]).decode("utf-8")
    except (zipfile.BadZipFile, UnicodeDecodeError, OSError) as exc:
        raise ReleasePlanError(f"Failed to read Python wheel {relpath}: {exc}") from exc

    parsed = Parser().parsestr(metadata_text)
    pkg_name = parsed.get("Name")
    pkg_version = parsed.get("Version")
    if not pkg_name or not pkg_version:
        raise ReleasePlanError(f"Wheel {relpath} METADATA is missing Name or Version")
    if pkg_name != expected_package_name:
        raise ReleasePlanError(
            f"Wheel {relpath} METADATA Name mismatch: found {pkg_name!r}, "
            f"expected {expected_package_name!r}"
        )
    if pkg_version != expected_pep440:
        raise ReleasePlanError(
            f"Wheel {relpath} METADATA Version drift: found {pkg_version!r}, "
            f"expected {expected_pep440!r}"
        )

    wheel_parts = path.stem.split("-")
    if (
        len(wheel_parts) < 5
        or wheel_parts[0] != expected_package_name
        or wheel_parts[1] != expected_pep440
    ):
        raise ReleasePlanError(
            f"Wheel filename {path.name!r} does not match expected package "
            f"{expected_package_name!r} and PEP 440 version {expected_pep440!r}"
        )

    size_bytes, digest = _sha256_file(path)
    return ArtifactRecord(
        filename=path.name,
        relpath=relpath,
        channel="pypi",
        artifact_type="python_wheel",
        package_name=pkg_name,
        package_version=pkg_version,
        size_bytes=size_bytes,
        sha256=digest,
    )


def _inspect_python_sdist(
    path: Path,
    relpath: str,
    expected_pep440: str,
    *,
    expected_package_name: str = EXPECTED_PACKAGE_NAME,
) -> ArtifactRecord:
    try:
        with tarfile.open(path, "r:gz") as tf:
            pkg_info_members = [
                member
                for member in tf.getmembers()
                if member.isfile()
                and len(_normalize_archive_path(member.name)) == 2
                and _normalize_archive_path(member.name)[1] == "PKG-INFO"
            ]
            if len(pkg_info_members) != 1:
                raise ReleasePlanError(
                    f"Python sdist {relpath} must contain exactly 1 top-level PKG-INFO, "
                    f"found {[m.name for m in pkg_info_members]}"
                )
            member = pkg_info_members[0]
            root_dir = _normalize_archive_path(member.name)[0]
            extracted = tf.extractfile(member)
            if extracted is None:
                raise ReleasePlanError(f"Could not extract {member.name} from {relpath}")
            pkg_info_text = extracted.read().decode("utf-8")
    except (tarfile.TarError, UnicodeDecodeError, OSError) as exc:
        raise ReleasePlanError(f"Failed to read Python sdist {relpath}: {exc}") from exc

    parsed = Parser().parsestr(pkg_info_text)
    pkg_name = parsed.get("Name")
    pkg_version = parsed.get("Version")
    if not pkg_name or not pkg_version:
        raise ReleasePlanError(f"Python sdist {relpath} PKG-INFO is missing Name or Version")
    if pkg_name != expected_package_name:
        raise ReleasePlanError(
            f"Python sdist {relpath} PKG-INFO Name mismatch: found {pkg_name!r}, "
            f"expected {expected_package_name!r}"
        )
    if pkg_version != expected_pep440:
        raise ReleasePlanError(
            f"Python sdist {relpath} PKG-INFO Version drift: found {pkg_version!r}, "
            f"expected {expected_pep440!r}"
        )
    expected_root = f"{expected_package_name}-{expected_pep440}"
    if root_dir != expected_root:
        raise ReleasePlanError(
            f"Python sdist {relpath} root directory {root_dir!r} does not match {expected_root!r}"
        )
    expected_filename = f"{expected_root}.tar.gz"
    if path.name != expected_filename:
        raise ReleasePlanError(
            f"Python sdist filename {path.name!r} does not match expected {expected_filename!r}"
        )

    size_bytes, digest = _sha256_file(path)
    return ArtifactRecord(
        filename=path.name,
        relpath=relpath,
        channel="pypi",
        artifact_type="python_sdist",
        package_name=pkg_name,
        package_version=pkg_version,
        size_bytes=size_bytes,
        sha256=digest,
    )


def _inspect_npm_tarball(
    path: Path,
    relpath: str,
    expected_version: str,
    *,
    expected_package_name: str = EXPECTED_PACKAGE_NAME,
) -> ArtifactRecord:
    try:
        with tarfile.open(path, "r:gz") as tf:
            pkg_members = [
                member
                for member in tf.getmembers()
                if member.isfile()
                and _normalize_archive_path(member.name) == ("package", "package.json")
            ]
            if len(pkg_members) != 1:
                raise ReleasePlanError(
                    f"npm tarball {relpath} must contain exactly 1 package/package.json, "
                    f"found {[m.name for m in pkg_members]}"
                )
            extracted = tf.extractfile(pkg_members[0])
            if extracted is None:
                raise ReleasePlanError(f"Could not extract package/package.json from {relpath}")
            pkg_raw = json.loads(extracted.read().decode("utf-8"))
    except (tarfile.TarError, json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
        raise ReleasePlanError(f"Failed to read npm tarball {relpath}: {exc}") from exc

    pkg_dict = _as_dict(pkg_raw)
    if pkg_dict is None:
        raise ReleasePlanError(f"npm tarball {relpath} package/package.json is not a JSON object")
    pkg_name = pkg_dict.get("name")
    pkg_version = pkg_dict.get("version")
    if not isinstance(pkg_name, str) or not pkg_name:
        raise ReleasePlanError(f"npm tarball {relpath} package/package.json is missing name")
    if pkg_name != expected_package_name:
        raise ReleasePlanError(
            f"npm tarball {relpath} package/package.json name mismatch: found {pkg_name!r}, "
            f"expected {expected_package_name!r}"
        )
    if not isinstance(pkg_version, str) or pkg_version != expected_version:
        raise ReleasePlanError(
            f"npm tarball {relpath} package/package.json version drift: found {pkg_version!r}, "
            f"expected {expected_version!r}"
        )
    expected_filename = f"{expected_package_name}-{expected_version}.tgz"
    if path.name != expected_filename:
        raise ReleasePlanError(
            f"npm tarball filename {path.name!r} does not match expected {expected_filename!r}"
        )

    size_bytes, digest = _sha256_file(path)
    return ArtifactRecord(
        filename=path.name,
        relpath=relpath,
        channel="npm",
        artifact_type="npm_tarball",
        package_name=pkg_name,
        package_version=pkg_version,
        size_bytes=size_bytes,
        sha256=digest,
    )


def _inspect_rust_crate(
    path: Path,
    relpath: str,
    expected_version: str,
    *,
    expected_package_name: str = EXPECTED_PACKAGE_NAME,
) -> ArtifactRecord:
    try:
        with tarfile.open(path, "r:gz") as tf:
            cargo_members = [
                member
                for member in tf.getmembers()
                if member.isfile()
                and len(_normalize_archive_path(member.name)) == 2
                and _normalize_archive_path(member.name)[1] == "Cargo.toml"
            ]
            if len(cargo_members) != 1:
                raise ReleasePlanError(
                    f"Rust crate {relpath} must contain exactly 1 top-level Cargo.toml, "
                    f"found {[m.name for m in cargo_members]}"
                )
            member = cargo_members[0]
            root_dir = _normalize_archive_path(member.name)[0]
            extracted = tf.extractfile(member)
            if extracted is None:
                raise ReleasePlanError(f"Could not extract {member.name} from {relpath}")
            cargo_data = tomllib.loads(extracted.read().decode("utf-8"))
    except (tarfile.TarError, tomllib.TOMLDecodeError, UnicodeDecodeError, OSError) as exc:
        raise ReleasePlanError(f"Failed to read Rust crate {relpath}: {exc}") from exc

    pkg = _as_dict(cargo_data.get("package"))
    if pkg is None:
        raise ReleasePlanError(f"Rust crate {relpath} Cargo.toml is missing [package]")
    pkg_name = pkg.get("name")
    if not isinstance(pkg_name, str) or not pkg_name:
        raise ReleasePlanError(f"Rust crate {relpath} Cargo.toml is missing [package].name")
    if pkg_name != expected_package_name:
        raise ReleasePlanError(
            f"Rust crate {relpath} Cargo.toml [package].name mismatch: found {pkg_name!r}, "
            f"expected {expected_package_name!r}"
        )

    pkg_version = _extract_cargo_package_version(cargo_data, f"Rust crate {relpath} Cargo.toml")
    if pkg_version != expected_version:
        raise ReleasePlanError(
            f"Rust crate {relpath} Cargo.toml version drift: found {pkg_version!r}, "
            f"expected {expected_version!r}"
        )
    expected_root = f"{expected_package_name}-{expected_version}"
    if root_dir != expected_root:
        raise ReleasePlanError(
            f"Rust crate {relpath} root directory {root_dir!r} does not match {expected_root!r}"
        )
    expected_filename = f"{expected_root}.crate"
    if path.name != expected_filename:
        raise ReleasePlanError(
            f"Rust crate filename {path.name!r} does not match expected {expected_filename!r}"
        )

    size_bytes, digest = _sha256_file(path)
    return ArtifactRecord(
        filename=path.name,
        relpath=relpath,
        channel="crates.io",
        artifact_type="rust_crate",
        package_name=pkg_name,
        package_version=pkg_version,
        size_bytes=size_bytes,
        sha256=digest,
    )


def _classify_artifact(path: Path) -> str | None:
    name = path.name
    if name.endswith(".whl"):
        return "python_wheel"
    if name.endswith(".tar.gz"):
        return "python_sdist"
    if name.endswith(".tgz"):
        return "npm_tarball"
    if name.endswith(".crate"):
        return "rust_crate"
    return None


def inspect_artifacts(
    artifacts_dir: Path,
    expected_version: str,
    *,
    require_rust: bool = False,
    require_channels: frozenset[str] = EMPTY_CHANNELS,
) -> tuple[ArtifactRecord, ...]:
    """Validate all release artifacts under `artifacts_dir` against `expected_version`."""
    validate_semver(expected_version)
    unknown_channels = require_channels - VALID_CHANNELS
    if unknown_channels:
        raise ReleasePlanError(
            f"Unknown required channel(s): {sorted(unknown_channels)} "
            f"(expected subset of {sorted(VALID_CHANNELS)})"
        )
    if not artifacts_dir.is_dir():
        raise ReleasePlanError(f"Artifacts directory does not exist: {artifacts_dir}")

    expected_pep440 = semver_to_pep440(expected_version)
    records: list[ArtifactRecord] = []
    seen_filenames: dict[str, str] = {}

    for candidate in sorted(artifacts_dir.rglob("*")):
        artifact_kind = _classify_artifact(candidate)
        if artifact_kind is None:
            continue
        if candidate.is_symlink():
            raise ReleasePlanError(f"Refusing symlink artifact in {artifacts_dir}: {candidate}")
        if not candidate.is_file():
            continue

        relpath = candidate.relative_to(artifacts_dir).as_posix()
        if candidate.name in seen_filenames:
            raise ReleasePlanError(
                f"Duplicate artifact filename {candidate.name!r} at "
                f"{seen_filenames[candidate.name]!r} and {relpath!r}"
            )
        seen_filenames[candidate.name] = relpath

        if artifact_kind == "python_wheel":
            records.append(_inspect_python_wheel(candidate, relpath, expected_pep440))
        elif artifact_kind == "python_sdist":
            records.append(_inspect_python_sdist(candidate, relpath, expected_pep440))
        elif artifact_kind == "npm_tarball":
            records.append(_inspect_npm_tarball(candidate, relpath, expected_version))
        elif artifact_kind == "rust_crate":
            records.append(_inspect_rust_crate(candidate, relpath, expected_version))

    if not records:
        raise ReleasePlanError(
            f"No release artifacts (.whl, .tar.gz, .tgz, .crate) found in {artifacts_dir}"
        )

    counts_by_type: dict[str, int] = {}
    for rec in records:
        counts_by_type[rec.artifact_type] = counts_by_type.get(rec.artifact_type, 0) + 1
    duplicates = sorted(t for t, c in counts_by_type.items() if c > 1)
    if duplicates:
        raise ReleasePlanError(
            f"Duplicate release artifact type(s) found in {artifacts_dir}: {duplicates}"
        )

    if require_rust and counts_by_type.get("rust_crate", 0) != 1:
        raise ReleasePlanError(
            f"Missing required Rust .crate artifact (--require-rust) in {artifacts_dir}"
        )

    required_types_by_channel: dict[str, tuple[str, ...]] = {
        "pypi": ("python_wheel", "python_sdist"),
        "npm": ("npm_tarball",),
        "crates.io": ("rust_crate",),
    }
    for channel in sorted(require_channels):
        for required_type in required_types_by_channel[channel]:
            if counts_by_type.get(required_type, 0) != 1:
                raise ReleasePlanError(
                    f"Artifacts directory {artifacts_dir} is missing required channel "
                    f"{channel!r} artifact {required_type!r}"
                )

    records.sort(key=lambda r: r.relpath)
    return tuple(records)


def build_artifact_manifest(
    version: str,
    artifacts: tuple[ArtifactRecord, ...],
    *,
    source_commit: str | None = None,
    release_tag: str | None = None,
) -> ArtifactManifest:
    """Construct a frozen, deterministic artifact manifest with no publication state."""
    validate_semver(version)
    resolved_tag = f"v{version}" if release_tag is None else verify_expect_tag(version, release_tag)
    if not artifacts:
        raise ReleasePlanError("Cannot build an artifact manifest with zero artifacts")
    return ArtifactManifest(
        schema_version=ARTIFACT_MANIFEST_SCHEMA,
        record_kind=ARTIFACT_MANIFEST_RECORD_KIND,
        release_version=version,
        release_tag=resolved_tag,
        source_commit=source_commit,
        artifacts=tuple(sorted(artifacts, key=lambda r: r.relpath)),
    )


def write_artifact_manifest(manifest: ArtifactManifest, manifest_path: Path) -> str:
    """Atomically write `manifest` as deterministic JSON and return its SHA-256 hex digest."""
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    payload = manifest.to_json().encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{manifest_path.name}.",
        suffix=".tmp",
        dir=manifest_path.parent,
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, manifest_path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return digest


def _validate_manifest_relpath(relpath: str) -> str:
    if not relpath or relpath.startswith("/") or "\\" in relpath:
        raise ReleasePlanError(f"Invalid artifact relpath in manifest: {relpath!r}")
    parts = relpath.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ReleasePlanError(f"Unsafe artifact relpath in manifest: {relpath!r}")
    return relpath


def _parse_manifest_artifact(raw: object, index: int) -> ArtifactRecord:
    entry = _as_dict(raw)
    if entry is None:
        raise ReleasePlanError(f"Manifest artifacts[{index}] must be a JSON object")

    forbidden = FORBIDDEN_EVIDENCE_KEYS.intersection(entry.keys())
    if forbidden:
        raise ReleasePlanError(
            f"Artifact manifest entry {index} contains publication-evidence field(s) "
            f"{sorted(forbidden)}; keep artifact manifests immutable and separate from evidence"
        )

    def _req_str(key: str) -> str:
        val = entry.get(key)
        if not isinstance(val, str) or not val:
            raise ReleasePlanError(f"Manifest artifacts[{index}].{key} must be a non-empty string")
        return val

    filename = _req_str("filename")
    relpath = _validate_manifest_relpath(_req_str("relpath"))
    channel = _req_str("channel")
    if channel not in VALID_CHANNELS:
        raise ReleasePlanError(f"Manifest artifacts[{index}].channel invalid: {channel!r}")
    artifact_type = _req_str("artifact_type")
    if artifact_type not in VALID_ARTIFACT_TYPES:
        raise ReleasePlanError(
            f"Manifest artifacts[{index}].artifact_type invalid: {artifact_type!r}"
        )
    package_name = _req_str("package_name")
    package_version = _req_str("package_version")
    sha256 = _req_str("sha256")
    if not _HEX_SHA256_RE.fullmatch(sha256):
        raise ReleasePlanError(
            f"Manifest artifacts[{index}].sha256 must be 64 lowercase hex chars, got {sha256!r}"
        )
    size_bytes = entry.get("size_bytes")
    if isinstance(size_bytes, bool) or not isinstance(size_bytes, int) or size_bytes < 0:
        raise ReleasePlanError(
            f"Manifest artifacts[{index}].size_bytes must be a non-negative integer"
        )

    return ArtifactRecord(
        filename=filename,
        relpath=relpath,
        channel=channel,
        artifact_type=artifact_type,
        package_name=package_name,
        package_version=package_version,
        size_bytes=size_bytes,
        sha256=sha256,
    )


def verify_artifact_manifest(
    manifest_path: Path,
    artifacts_dir: Path,
    *,
    expected_version: str | None = None,
    expected_tag: str | None = None,
    expected_commit: str | None = None,
    require_rust: bool = False,
    require_channels: frozenset[str] = EMPTY_CHANNELS,
) -> tuple[ArtifactManifest, str]:
    """Verify an immutable SHA-256 artifact manifest against files on disk in `artifacts_dir`."""
    if not manifest_path.is_file():
        raise ReleasePlanError(f"Artifact manifest does not exist: {manifest_path}")
    raw_bytes = manifest_path.read_bytes()
    manifest_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ReleasePlanError(f"Invalid artifact manifest JSON in {manifest_path}: {exc}") from exc

    doc = _as_dict(parsed)
    if doc is None:
        raise ReleasePlanError(f"Artifact manifest {manifest_path} must be a JSON object")

    forbidden = FORBIDDEN_EVIDENCE_KEYS.intersection(doc.keys())
    if forbidden:
        raise ReleasePlanError(
            f"Artifact manifest {manifest_path} contains publication-evidence field(s) "
            f"{sorted(forbidden)}; keep artifact manifests immutable and separate from evidence"
        )

    if doc.get("schema_version") != ARTIFACT_MANIFEST_SCHEMA:
        raise ReleasePlanError(
            f"Unsupported manifest schema_version {doc.get('schema_version')!r}, "
            f"expected {ARTIFACT_MANIFEST_SCHEMA!r}"
        )
    if doc.get("record_kind") != ARTIFACT_MANIFEST_RECORD_KIND:
        raise ReleasePlanError(
            f"Manifest record_kind must be {ARTIFACT_MANIFEST_RECORD_KIND!r}, "
            f"got {doc.get('record_kind')!r}"
        )

    raw_version = doc.get("release_version")
    if not isinstance(raw_version, str):
        raise ReleasePlanError("Manifest release_version must be a string")
    release_version = validate_semver(raw_version)

    raw_tag = doc.get("release_tag")
    if not isinstance(raw_tag, str):
        raise ReleasePlanError("Manifest release_tag must be a string")
    release_tag = verify_expect_tag(release_version, raw_tag)

    raw_commit = doc.get("source_commit")
    if raw_commit is not None and (not isinstance(raw_commit, str) or not raw_commit):
        raise ReleasePlanError("Manifest source_commit must be a non-empty string or null")

    if expected_version is not None and release_version != expected_version:
        raise ReleasePlanError(
            f"Manifest release_version {release_version!r} does not match expected "
            f"{expected_version!r}"
        )
    if expected_tag is not None and release_tag != expected_tag:
        raise ReleasePlanError(
            f"Manifest release_tag {release_tag!r} does not match expected {expected_tag!r}"
        )
    if expected_commit is not None and raw_commit != expected_commit:
        raise ReleasePlanError(
            f"Manifest source_commit {raw_commit!r} does not match expected {expected_commit!r}"
        )

    raw_artifacts = _as_list(doc.get("artifacts"))
    if not raw_artifacts:
        raise ReleasePlanError("Manifest artifacts must be a non-empty list")

    manifest_records: list[ArtifactRecord] = []
    seen_relpaths: set[str] = set()
    for idx, item in enumerate(raw_artifacts):
        record = _parse_manifest_artifact(item, idx)
        if record.relpath in seen_relpaths:
            raise ReleasePlanError(f"Duplicate artifact relpath in manifest: {record.relpath!r}")
        seen_relpaths.add(record.relpath)
        manifest_records.append(record)

    if not artifacts_dir.is_dir():
        raise ReleasePlanError(f"Artifacts directory does not exist: {artifacts_dir}")

    # Compare discovered artifact relpaths against the manifest before deep archive inspection so
    # missing or unmanifested files always produce crisp manifest-drift errors.
    discovered_relpaths: set[str] = set()
    for candidate in sorted(artifacts_dir.rglob("*")):
        if _classify_artifact(candidate) is None:
            continue
        if candidate.is_symlink():
            raise ReleasePlanError(f"Refusing symlink artifact in {artifacts_dir}: {candidate}")
        if candidate.is_file():
            discovered_relpaths.add(candidate.relative_to(artifacts_dir).as_posix())

    expected_by_relpath = {r.relpath: r for r in manifest_records}
    missing_on_disk = sorted(expected_by_relpath.keys() - discovered_relpaths)
    if missing_on_disk:
        raise ReleasePlanError(
            f"Artifact(s) listed in manifest are missing from {artifacts_dir}: {missing_on_disk}"
        )
    extra_on_disk = sorted(discovered_relpaths - expected_by_relpath.keys())
    if extra_on_disk:
        raise ReleasePlanError(
            f"Unmanifested artifact(s) present in {artifacts_dir}: {extra_on_disk}"
        )

    actual_records = inspect_artifacts(
        artifacts_dir,
        release_version,
        require_rust=require_rust,
        require_channels=require_channels,
    )
    actual_by_relpath = {r.relpath: r for r in actual_records}

    for relpath, expected in sorted(expected_by_relpath.items()):
        actual = actual_by_relpath[relpath]
        if actual.sha256 != expected.sha256:
            raise ReleasePlanError(
                f"SHA-256 tamper detected for {relpath}: expected {expected.sha256}, "
                f"got {actual.sha256}"
            )
        if actual.size_bytes != expected.size_bytes:
            raise ReleasePlanError(
                f"Size mismatch for {relpath}: expected {expected.size_bytes} bytes, "
                f"got {actual.size_bytes}"
            )
        if actual != expected:
            raise ReleasePlanError(
                f"Metadata mismatch for {relpath}: manifest={expected.to_dict()!r}, "
                f"actual={actual.to_dict()!r}"
            )

    manifest = ArtifactManifest(
        schema_version=ARTIFACT_MANIFEST_SCHEMA,
        record_kind=ARTIFACT_MANIFEST_RECORD_KIND,
        release_version=release_version,
        release_tag=release_tag,
        source_commit=raw_commit,
        artifacts=tuple(sorted(manifest_records, key=lambda r: r.relpath)),
    )
    return manifest, manifest_sha256


def verify_release_plan(
    repo_root: Path = REPO_ROOT,
    *,
    expect_tag: str | None = None,
    expect_version: str | None = None,
    expect_commit: str | None = None,
    check_main_ancestry: bool = False,
    commit_ref: str = "HEAD",
    main_ref: str = "origin/main",
    require_rust: bool = False,
    require_channels: frozenset[str] = EMPTY_CHANNELS,
    extract_notes_version: str | None = None,
    artifacts_dir: Path | None = None,
    write_manifest_path: Path | None = None,
    verify_manifest_path: Path | None = None,
) -> ReleasePlanResult:
    """Run all configured release-plan checks against `repo_root` and optional artifacts."""
    if write_manifest_path is not None and artifacts_dir is None:
        raise ReleasePlanError("--write-manifest requires --artifacts-dir")
    if verify_manifest_path is not None and artifacts_dir is None:
        raise ReleasePlanError("--verify-manifest requires --artifacts-dir")
    if write_manifest_path is not None and verify_manifest_path is not None:
        raise ReleasePlanError("Pass either --write-manifest or --verify-manifest, not both")

    version = read_version_file(repo_root / "VERSION")
    checked_targets: list[str] = ["VERSION"]
    if expect_version is not None:
        validate_semver(expect_version)
        if expect_version != version:
            raise ReleasePlanError(
                f"--expect-version {expect_version!r} does not match root VERSION {version!r}"
            )

    resolved_tag: str | None = None
    if expect_tag is not None:
        resolved_tag = verify_expect_tag(version, expect_tag)

    if extract_notes_version is not None:
        validate_semver(extract_notes_version)
        if extract_notes_version != version:
            raise ReleasePlanError(
                f"--extract-notes version {extract_notes_version!r} does not match "
                f"root VERSION {version!r}"
            )

    if check_main_ancestry:
        source_commit: str | None = verify_main_ancestry(
            repo_root, commit_ref=commit_ref, main_ref=main_ref
        )
    else:
        source_commit = resolve_git_commit(repo_root, commit_ref=commit_ref)

    checked_targets.extend(verify_typescript_package(repo_root, version))

    rust_target = verify_rust_crate_manifest(repo_root, version, require_rust=require_rust)
    if rust_target is not None:
        checked_targets.append(rust_target)

    py_target = verify_python_pyproject(repo_root, version)
    if py_target is not None:
        checked_targets.append(py_target)

    changelog_notes = verify_changelog(repo_root, version)
    checked_targets.append("CHANGELOG.md")

    artifacts: tuple[ArtifactRecord, ...] = ()
    manifest_sha256: str | None = None

    if artifacts_dir is not None:
        if verify_manifest_path is not None:
            manifest, manifest_sha256 = verify_artifact_manifest(
                verify_manifest_path,
                artifacts_dir,
                expected_version=version,
                expected_tag=resolved_tag,
                expected_commit=expect_commit,
                require_rust=require_rust,
                require_channels=require_channels,
            )
            artifacts = manifest.artifacts
        else:
            artifacts = inspect_artifacts(
                artifacts_dir,
                version,
                require_rust=require_rust,
                require_channels=require_channels,
            )
            if write_manifest_path is not None:
                manifest = build_artifact_manifest(
                    version,
                    artifacts,
                    source_commit=source_commit,
                    release_tag=resolved_tag,
                )
                manifest_sha256 = write_artifact_manifest(manifest, write_manifest_path)

    return ReleasePlanResult(
        version=version,
        expected_tag=resolved_tag,
        source_commit=source_commit,
        checked_targets=tuple(checked_targets),
        changelog_notes=changelog_notes,
        artifacts=artifacts,
        manifest_sha256=manifest_sha256,
    )


def _parse_channels_arg(raw: str | None) -> frozenset[str]:
    if raw is None:
        return frozenset()
    items = frozenset(part.strip() for part in raw.split(",") if part.strip())
    if not items:
        raise ReleasePlanError("--require-channels must list at least one channel")
    return items


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verify release version agreement across VERSION, package manifests, CHANGELOG.md, "
            "and built release artifacts."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root containing VERSION, CHANGELOG.md, and language packages.",
    )
    parser.add_argument(
        "--expect-tag",
        default=None,
        help="Optional Git release tag (e.g. v0.1.0) that must equal v<VERSION>.",
    )
    parser.add_argument(
        "--expect-version",
        default=None,
        help="Optional expected SemVer release version (e.g. 0.1.0) to enforce against manifests.",
    )
    parser.add_argument(
        "--expect-commit",
        default=None,
        help="Optional expected Git source_commit SHA to enforce when verifying an artifact manifest.",
    )
    parser.add_argument(
        "--check-main-ancestry",
        action="store_true",
        help="Verify `git merge-base --is-ancestor <commit> <main-ref>`.",
    )
    parser.add_argument(
        "--commit",
        default="HEAD",
        help="Git commit ref to verify for ancestry and record in artifact manifests.",
    )
    parser.add_argument(
        "--main-ref",
        default="origin/main",
        help="Main branch ref used by --check-main-ancestry (default: origin/main).",
    )
    parser.add_argument(
        "--require-rust",
        action="store_true",
        help="Require rust/Cargo.toml (and a .crate file when --artifacts-dir is provided).",
    )
    parser.add_argument(
        "--require-channels",
        default=None,
        help="Comma-separated artifact channels required under --artifacts-dir (pypi,npm,crates.io).",
    )
    parser.add_argument(
        "--extract-notes",
        metavar="VERSION",
        default=None,
        help="Validate release plan and print the exact GitHub Release body for VERSION to stdout.",
    )
    parser.add_argument(
        "--artifacts-dir",
        type=Path,
        default=None,
        help="Optional directory of built release artifacts (.whl, .tar.gz, .tgz, .crate).",
    )
    parser.add_argument(
        "--write-manifest",
        type=Path,
        default=None,
        help="Write an immutable SHA-256 artifact manifest JSON (requires --artifacts-dir).",
    )
    parser.add_argument(
        "--verify-manifest",
        type=Path,
        default=None,
        help="Verify --artifacts-dir against an immutable SHA-256 artifact manifest JSON.",
    )
    parser.add_argument(
        "--manifest-only",
        action="store_true",
        help=(
            "Skip repository manifest checks and verify only --verify-manifest against "
            "--artifacts-dir (for checkout-free publish jobs)."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON summary to stdout (cannot be combined with --extract-notes).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        if args.json and args.extract_notes is not None:
            raise ReleasePlanError("--json cannot be combined with --extract-notes")

        require_channels = _parse_channels_arg(args.require_channels)

        if args.manifest_only:
            if args.verify_manifest is None or args.artifacts_dir is None:
                raise ReleasePlanError(
                    "--manifest-only requires both --verify-manifest and --artifacts-dir"
                )
            if args.extract_notes is not None:
                raise ReleasePlanError("--manifest-only cannot be combined with --extract-notes")
            manifest, manifest_sha256 = verify_artifact_manifest(
                args.verify_manifest,
                args.artifacts_dir,
                expected_version=args.expect_version,
                expected_tag=args.expect_tag,
                expected_commit=args.expect_commit,
                require_rust=args.require_rust,
                require_channels=require_channels,
            )
            if args.json:
                print(
                    json.dumps(
                        {
                            "artifacts": [a.to_dict() for a in manifest.artifacts],
                            "manifest_sha256": manifest_sha256,
                            "release_tag": manifest.release_tag,
                            "release_version": manifest.release_version,
                            "source_commit": manifest.source_commit,
                        },
                        indent=2,
                        sort_keys=True,
                    )
                )
            else:
                print(
                    f"Verified artifact manifest for {manifest.release_tag} "
                    f"({len(manifest.artifacts)} artifacts, manifest_sha256={manifest_sha256})"
                )
            return 0

        result = verify_release_plan(
            args.repo_root,
            expect_tag=args.expect_tag,
            expect_version=args.expect_version,
            expect_commit=args.expect_commit,
            check_main_ancestry=args.check_main_ancestry,
            commit_ref=args.commit,
            main_ref=args.main_ref,
            require_rust=args.require_rust,
            require_channels=require_channels,
            extract_notes_version=args.extract_notes,
            artifacts_dir=args.artifacts_dir,
            write_manifest_path=args.write_manifest,
            verify_manifest_path=args.verify_manifest,
        )
    except ReleasePlanError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.extract_notes is not None:
        print(result.changelog_notes)
    elif args.json:
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    else:
        parts = [f"version={result.version}"]
        if result.expected_tag is not None:
            parts.append(f"tag={result.expected_tag}")
        parts.append(f"targets={','.join(result.checked_targets)}")
        if result.artifacts:
            parts.append(f"artifacts={len(result.artifacts)}")
        if result.manifest_sha256 is not None:
            parts.append(f"manifest_sha256={result.manifest_sha256}")
        print(f"Verified release plan: {' '.join(parts)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
