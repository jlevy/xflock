#!/usr/bin/env python3
"""
Write the release version into every file that carries a copy of it.

Root `VERSION` is the only version edited by hand. `set_version.py` copies it into
`typescript/package.json`, `rust/Cargo.toml`, and `rust/Cargo.lock`; `set_version.py X.Y.Z`
first changes `VERSION`. Python has no copy: its version comes from the Git tag.
`verify_release_plan.py` is the checker that all of them agree.

Zero third-party dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from devtools import verify_release_plan as plan  # noqa: E402

# One text replacement per file, so that the rest of its formatting stays as it is.
COPIES = {
    "typescript/package.json": re.compile(r'(?m)^(  "version": ")[^"]*(",)$'),
    # The first `version` line of the [package] table.
    "rust/Cargo.toml": re.compile(
        r'(?m)^(\[package\]\n(?:(?!\[|version = ).*\n)*version = ")[^"]*(")$'
    ),
    "rust/Cargo.lock": re.compile(r'(?m)^(\[\[package\]\]\nname = "xflock"\nversion = ")[^"]*(")$'),
}


def set_version(repo_root: Path, version: str) -> list[str]:
    """Write `version` to `VERSION` and its copies, and return the files that changed."""
    new_texts = {"VERSION": f"{plan.validate_semver(version)}\n"}
    for relpath, pattern in COPIES.items():
        text = (repo_root / relpath).read_text(encoding="utf-8")
        new_texts[relpath], count = pattern.subn(rf"\g<1>{version}\g<2>", text)
        if count != 1:
            raise plan.ReleasePlanError(f"{relpath}: expected 1 version to replace, found {count}")

    changed: list[str] = []
    for relpath, new_text in new_texts.items():
        path = repo_root / relpath
        if path.read_text(encoding="utf-8") != new_text:
            path.write_text(new_text, encoding="utf-8", newline="\n")
            changed.append(relpath)

    # Parse the results: a pattern can match in a place that the format gives another meaning.
    plan.verify_typescript_package(repo_root, version)
    plan.verify_rust_crate_manifest(repo_root, version)
    plan.verify_rust_lockfile(repo_root, version)
    return changed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write the release version into every copy of it.")
    parser.add_argument(
        "version",
        nargs="?",
        help="New version, X.Y.Z or X.Y.Z-(alpha|beta|rc).N (default: the one in VERSION).",
    )
    parser.add_argument("--repo-root", type=Path, default=REPO_ROOT, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    try:
        version = args.version or plan.read_version_file(args.repo_root / "VERSION")
        changed = set_version(args.repo_root, version)
    except (plan.ReleasePlanError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(f"Version {version}: changed {', '.join(changed) if changed else 'nothing'}")
    print(f"CHANGELOG.md needs a section '## [{version}]'.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
