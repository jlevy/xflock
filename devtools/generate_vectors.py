#!/usr/bin/env python3
"""
Generate (or verify with `--check`) Tier 1 language-neutral conformance vectors.

All expected outputs are produced mechanically by executing the pinned Python reference
Layer 0 implementation (`xflock._protocol`), and serialized deterministically (pure ASCII
JSON with sorted keys where appropriate and stable provenance) so `--check` is 100%
reproducible across commits and rebases.

A bug in the reference would therefore become the expected answer. To catch it, the
generated output must reproduce `conformance/vector-goldens.json`, whose expectations were
worked out by hand from the specification.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any, Literal, cast

REPO_ROOT = Path(__file__).resolve().parent.parent
VECTORS_DIR = REPO_ROOT / "conformance" / "vectors"
GOLDENS_PATH = REPO_ROOT / "conformance" / "vector-goldens.json"

# Allow running both via `uv run --project python` and standalone `python3 devtools/...`.
if str(REPO_ROOT / "python" / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "python" / "src"))

import xflock._protocol as proto  # noqa: E402

SCHEMA_VERSION = 1
GENERATOR_PATH = "devtools/generate_vectors.py"
SOURCE_COMMIT_TAG = "xflock f01"

_SAMPLE_TOKEN = "20261219T143012Z-481920-k8f2x9q1m0v7c3b5p4n"
_SAMPLE_TOKEN_MIN = "20261219T143012Z-000000-0"
_SAMPLE_TOKEN_MAX = "20261219T143012Z-999999-zzzzzzzzzzzzzzzzzzzzzzzz"
_UUID_A = "550e8400-e29b-41d4-a716-446655440000"
_UUID_A_UPPER = "550E8400-E29B-41D4-A716-446655440000"
_UUID_B = "661f9511-f3ac-52e5-b827-557766551111"
_MACHINE_A = "d37febb2c74b26b885fd490fa98c892c"
_MACHINE_B = "06358b6c00942a1718357409d607daa1"
_INIT_PIDNS = "pid:[4026531836]"
_OTHER_PIDNS = "pid:[4026532200]"
_TIMENS_A = "time:[4026531834]"
_TIMENS_B = "time:[4026532201]"


# Limits and flags are written out here and never read from `proto`. An input computed from the
# reference would follow a wrong value there, and its expectation would still look right.
_MAX_POSIX_PID = 2_147_483_647
_MNT_LOCAL = 0x1000
_NO_TIMENS_SUPPORT = ""


def _envelope(domain: str, description: str, payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "generator": GENERATOR_PATH,
        "source_commit": SOURCE_COMMIT_TAG,
        "domain": domain,
        "description": description,
        **payload,
    }


def _match_protocol_filename(filename: str) -> tuple[str | None, str | None]:
    for kind, pattern in (
        ("owner", proto._OWNER_FILE_RE),
        ("stage", proto._STAGE_ENTRY_RE),
        ("retire", proto._RETIRE_ENTRY_RE),
        ("clean", proto._CLEAN_ENTRY_RE),
    ):
        m = pattern.fullmatch(filename)
        if m is not None:
            return kind, m.group(1)
    return None, None


def _build_tokens_vectors() -> dict[str, Any]:
    raw_token_specs: list[tuple[str, list[str], str]] = [
        ("tok-valid-typical", ["XF-TOK-01", "XF-TOK-02", "XF-TOK-03"], _SAMPLE_TOKEN),
        ("tok-valid-min-1-char-rand", ["XF-TOK-01", "XF-TOK-02"], _SAMPLE_TOKEN_MIN),
        (
            "tok-valid-max-24-char-rand-48-bytes",
            ["XF-TOK-01", "XF-TOK-02", "XF-TOK-03"],
            _SAMPLE_TOKEN_MAX,
        ),
        ("tok-valid-epoch-1970", ["XF-TOK-01", "XF-TOK-02"], "19700101T000000Z-000000-1"),
        ("tok-valid-leap-day-2024", ["XF-TOK-01", "XF-TOK-02"], "20240229T235959Z-999999-abc123"),
        ("tok-valid-leap-day-2000", ["XF-TOK-01", "XF-TOK-02"], "20000229T120000Z-500000-a"),
        ("tok-valid-post-2038", ["XF-TOK-01", "XF-TOK-02"], "20400615T083045Z-125000-xyz789"),
        (
            "tok-valid-all-base36-digits",
            ["XF-TOK-01", "XF-TOK-02"],
            "20260101T000000Z-000001-0123456789abcdefghij",
        ),
        # Regex-valid tokens with impossible UTC calendar dates (must fail closed on UTC extraction).
        ("tok-impossible-month-00", ["XF-TOK-01", "XF-TOK-02"], "20260015T120000Z-000000-abc"),
        ("tok-impossible-month-13", ["XF-TOK-01", "XF-TOK-02"], "20261301T120000Z-000000-abc"),
        ("tok-impossible-day-00", ["XF-TOK-01", "XF-TOK-02"], "20260100T120000Z-000000-abc"),
        ("tok-impossible-day-32", ["XF-TOK-01", "XF-TOK-02"], "20260132T120000Z-000000-abc"),
        ("tok-impossible-feb-29-2025", ["XF-TOK-01", "XF-TOK-02"], "20250229T120000Z-000000-abc"),
        ("tok-impossible-feb-29-1900", ["XF-TOK-01", "XF-TOK-02"], "19000229T120000Z-000000-abc"),
        ("tok-impossible-apr-31", ["XF-TOK-01", "XF-TOK-02"], "20260431T120000Z-000000-abc"),
        ("tok-impossible-hour-24", ["XF-TOK-01", "XF-TOK-02"], "20260101T240000Z-000000-abc"),
        ("tok-impossible-min-60", ["XF-TOK-01", "XF-TOK-02"], "20260101T006000Z-000000-abc"),
        ("tok-impossible-sec-60", ["XF-TOK-01", "XF-TOK-02"], "20260101T000060Z-000000-abc"),
        # Syntax rejections.
        (
            "tok-invalid-25-char-rand-49-bytes",
            ["XF-TOK-01"],
            "20261219T143012Z-481920-zzzzzzzzzzzzzzzzzzzzzzzzz",
        ),
        ("tok-invalid-empty-rand", ["XF-TOK-01"], "20261219T143012Z-481920-"),
        ("tok-invalid-uppercase-rand", ["XF-TOK-01"], "20261219T143012Z-481920-K8f2x9"),
        ("tok-invalid-lowercase-t", ["XF-TOK-01"], "20261219t143012Z-481920-abc"),
        ("tok-invalid-lowercase-z", ["XF-TOK-01"], "20261219T143012z-481920-abc"),
        ("tok-invalid-underscore-sep", ["XF-TOK-01"], "20261219T143012Z_481920_abc"),
        ("tok-invalid-short-usec-5", ["XF-TOK-01"], "20261219T143012Z-48192-abc"),
        ("tok-invalid-long-usec-7", ["XF-TOK-01"], "20261219T143012Z-4819200-abc"),
        ("tok-invalid-short-date", ["XF-TOK-01"], "2026121T143012Z-481920-abc"),
        ("tok-invalid-non-ascii-digit", ["XF-TOK-01"], "20261219T143012Z-48192\u0660-abc"),
        ("tok-invalid-hyphen-in-rand", ["XF-TOK-01"], "20261219T143012Z-481920-abc-def"),
        ("tok-invalid-trailing-newline", ["XF-TOK-01"], f"{_SAMPLE_TOKEN}\n"),
        ("tok-invalid-leading-space", ["XF-TOK-01"], f" {_SAMPLE_TOKEN}"),
        ("tok-invalid-empty", ["XF-TOK-01"], ""),
        ("tok-invalid-freeform-uuid", ["XF-TOK-01"], _UUID_A),
    ]

    token_cases: list[dict[str, Any]] = []
    for case_id, spec_ids, token in raw_token_specs:
        token_cases.append(
            {
                "id": case_id,
                "spec_ids": spec_ids,
                "input": token,
                "expected": {
                    "valid_token": proto._is_valid_token(token),
                    "timestamp_utc": proto._parse_token_timestamp_utc(token),
                },
            }
        )

    raw_filename_specs: list[tuple[str, list[str], str]] = [
        ("fn-owner-typical", ["XF-TOK-01", "XF-LAY-01"], f"owner-{_SAMPLE_TOKEN}.json"),
        ("fn-owner-min", ["XF-TOK-01"], f"owner-{_SAMPLE_TOKEN_MIN}.json"),
        ("fn-owner-max-59-bytes", ["XF-TOK-01"], f"owner-{_SAMPLE_TOKEN_MAX}.json"),
        ("fn-stage-typical", ["XF-TOK-01", "XF-LAY-02"], f"stage-{_SAMPLE_TOKEN}"),
        ("fn-stage-max-54-bytes", ["XF-TOK-01", "XF-LAY-02"], f"stage-{_SAMPLE_TOKEN_MAX}"),
        ("fn-retire-typical", ["XF-TOK-01", "XF-LAY-02"], f"retire-{_SAMPLE_TOKEN}.json"),
        ("fn-retire-max-60-bytes", ["XF-TOK-01", "XF-LAY-02"], f"retire-{_SAMPLE_TOKEN_MAX}.json"),
        ("fn-clean-typical", ["XF-TOK-01", "XF-LAY-02"], f"clean-{_SAMPLE_TOKEN}"),
        ("fn-clean-max-54-bytes", ["XF-TOK-01", "XF-LAY-02"], f"clean-{_SAMPLE_TOKEN_MAX}"),
        # Rejections & foreign entries.
        ("fn-owner-uppercase-ext", ["XF-TOK-01", "XF-PRN-04"], f"owner-{_SAMPLE_TOKEN}.JSON"),
        ("fn-owner-uppercase-prefix", ["XF-TOK-01", "XF-PRN-04"], f"OWNER-{_SAMPLE_TOKEN}.json"),
        ("fn-owner-uppercase-rand", ["XF-TOK-01"], "owner-20261219T143012Z-481920-ABC.json"),
        ("fn-owner-missing-ext", ["XF-TOK-01"], f"owner-{_SAMPLE_TOKEN}"),
        ("fn-owner-trailing-tmp", ["XF-TOK-01", "XF-PRN-04"], f"owner-{_SAMPLE_TOKEN}.json.tmp"),
        ("fn-owner-trailing-newline", ["XF-TOK-01"], f"owner-{_SAMPLE_TOKEN}.json\n"),
        ("fn-stage-with-json-ext", ["XF-TOK-01", "XF-PRN-04"], f"stage-{_SAMPLE_TOKEN}.json"),
        ("fn-retire-missing-json-ext", ["XF-TOK-01", "XF-PRN-04"], f"retire-{_SAMPLE_TOKEN}"),
        ("fn-clean-with-json-ext", ["XF-TOK-01", "XF-PRN-04"], f"clean-{_SAMPLE_TOKEN}.json"),
        ("fn-foreign-nfs-silly-rename", ["XF-LAY-03", "XF-PRN-04"], ".nfs000000000000000100000001"),
        ("fn-foreign-smb-silly-rename", ["XF-LAY-03", "XF-PRN-04"], ".__smb20001"),
        ("fn-foreign-ds-store", ["XF-LAY-03", "XF-PRN-04"], ".DS_Store"),
        ("fn-foreign-appledouble", ["XF-LAY-03", "XF-PRN-04"], f"._owner-{_SAMPLE_TOKEN}.json"),
        ("fn-foreign-unrelated-json", ["XF-LAY-03", "XF-PRN-04"], "metadata.json"),
    ]

    filename_cases: list[dict[str, Any]] = []
    for case_id, spec_ids, filename in raw_filename_specs:
        kind, tok = _match_protocol_filename(filename)
        filename_cases.append(
            {
                "id": case_id,
                "spec_ids": spec_ids,
                "filename": filename,
                "expected": {
                    "kind": kind,
                    "token": tok,
                },
            }
        )

    return _envelope(
        "tokens",
        "Strict xflock f01 token grammar, UTC timestamp extraction, and protocol filename matching.",
        {
            "token_cases": token_cases,
            "filename_cases": filename_cases,
        },
    )


# `(id, input, working directory, expected)`. `expected` is the anchored path, or None for a path
# without a lock name. Written by hand: `_win_lock_path_cases` compares each one with the reference.
_WIN_LOCK_PATH_SPECS: tuple[tuple[str, str, str, str | None], ...] = (
    # Relative.
    ("relative-in-drive-dir", "app.lock", r"C:\work", r"C:\work\app.lock"),
    ("relative-in-drive-root", "app.lock", "C:\\", r"C:\app.lock"),
    ("relative-in-share", "app.lock", r"\\server\share", r"\\server\share\app.lock"),
    ("relative-in-share-root", "app.lock", "\\\\server\\share\\", r"\\server\share\app.lock"),
    ("relative-in-unc-dir", "app.lock", r"\\server\share\dir", r"\\server\share\dir\app.lock"),
    ("relative-in-verbatim-dir", "app.lock", r"\\?\C:\work", r"\\?\C:\work\app.lock"),
    ("relative-nested", r"sub\app.lock", r"C:\work", r"C:\work\sub\app.lock"),
    ("relative-nested-slash", "sub/app.lock", r"C:\work", r"C:\work\sub\app.lock"),
    ("relative-leading-dot", r".\app.lock", r"C:\work", r"C:\work\app.lock"),
    ("relative-dotfile", ".app.lock", r"C:\work", r"C:\work\.app.lock"),
    ("relative-leading-dot-dotfile", r".\.app.lock", r"C:\work", r"C:\work\.app.lock"),
    ("relative-dotdot-is-kept", r"..\app.lock", r"C:\work\x", r"C:\work\x\..\app.lock"),
    # Absolute: the working directory plays no part.
    ("absolute-drive", r"C:\app.lock", r"D:\work", r"C:\app.lock"),
    ("absolute-drive-dotfile", r"C:\dir\.app.lock", r"D:\work", r"C:\dir\.app.lock"),
    ("absolute-drive-slash", "C:/app.lock", r"D:\work", r"C:\app.lock"),
    ("absolute-trailing-separator", "C:\\dir\\app.lock\\", r"D:\work", r"C:\dir\app.lock"),
    ("absolute-trailing-separators", "C:\\dir\\app.lock\\\\", r"D:\work", r"C:\dir\app.lock"),
    ("absolute-unc", r"\\server\share\app.lock", r"C:\work", r"\\server\share\app.lock"),
    ("absolute-unc-slash", "//server/share/app.lock", r"C:\work", r"\\server\share\app.lock"),
    ("absolute-verbatim-drive", r"\\?\C:\app.lock", r"C:\work", r"\\?\C:\app.lock"),
    (
        "absolute-verbatim-unc",
        r"\\?\UNC\server\share\app.lock",
        r"C:\work",
        r"\\?\UNC\server\share\app.lock",
    ),
    # A repeated separator is not removed at this step.
    (
        "share-after-repeated-separator",
        r"\\server\\share\app.lock",
        r"C:\work",
        r"\\server\\share\app.lock",
    ),
    (
        "server-after-repeated-separator",
        r"\\\server\share\app.lock",
        r"C:\work",
        r"\\\server\share\app.lock",
    ),
    # A share, a drive or a root names no lock.
    ("invalid-share", r"\\server\share", r"C:\work", None),
    ("invalid-share-root", "\\\\server\\share\\", r"C:\work", None),
    ("invalid-server", r"\\server", r"C:\work", None),
    ("invalid-digit-drive", "1:", r"C:\work", None),
    ("invalid-non-ascii-drive", "é:", r"C:\work", None),
    ("invalid-verbatim-drive", r"\\?\C:", r"C:\work", None),
    ("invalid-verbatim-drive-root", "\\\\?\\C:\\", r"C:\work", None),
    ("invalid-verbatim-server", r"\\?\UNC\server", r"C:\work", None),
    ("invalid-verbatim-name", r"\\?\app.lock", r"C:\work", None),
    ("invalid-verbatim-share", r"\\?\UNC\server\share", r"C:\work", None),
    ("invalid-drive", "C:", r"C:\work", None),
    ("invalid-drive-root", "C:\\", r"C:\work", None),
    ("invalid-root", "\\", r"C:\work", None),
    ("invalid-double-root", "\\\\", r"C:\work", None),
    # Final components that are not lock names.
    ("invalid-dot-tail", r"C:\dir\.", r"C:\work", None),
    ("invalid-dotdot-tail", r"C:\dir\..", r"C:\work", None),
    ("invalid-drive-relative-dot", "C:.", r"C:\work", None),
    ("invalid-drive-relative-dotdot", "C:..", r"C:\work", None),
    ("invalid-relative-drive-like-name", r"dir\c:app.lock", r"C:\work", None),
    ("invalid-dos-tail", r"C:\dir\CON.lock", r"C:\work", None),
    ("invalid-drive-relative-dos-tail", "C:nul.lock", r"C:\work", None),
    ("invalid-locktmp-tail", r"C:\dir\.app.lock.locktmp", r"C:\work", None),
    ("invalid-locktmp-mixed-tail", r"C:\dir\foo.LockTmp", r"C:\work", None),
)

# `(id, input, working directory)` of paths that have a lock name, but whose form is not supported.
_WIN_UNSUPPORTED_SPECS: tuple[tuple[str, str, str], ...] = (
    # Relative to a drive.
    ("invalid-drive-relative", "C:app.lock", r"C:\work"),
    ("invalid-drive-relative-nested", r"C:sub\app.lock", r"C:\work"),
    ("invalid-rooted", r"\app.lock", r"C:\work"),
    ("invalid-rooted-slash", "/app.lock", r"C:\work"),
    ("invalid-rooted-in-unc-dir", r"\app.lock", r"\\server\share\dir"),
    # The drive is not a letter.
    ("invalid-drive-digit", r"1:\app.lock", r"C:\work"),
    ("invalid-drive-digit-relative", "1:app.lock", r"C:\work"),
    ("invalid-drive-non-ascii", r"é:\app.lock", r"C:\work"),
    ("invalid-drive-colon", "::app.lock", r"C:\work"),
    # One character, but two units of UTF-16.
    ("invalid-drive-non-bmp", "\U0001f600:\\app.lock", r"C:\work"),
    ("invalid-drive-verbatim-digit", r"\\?\1:\app.lock", r"C:\work"),
    ("invalid-device-drive", r"\\.\C:\app.lock", r"C:\work"),
    ("relative-in-digit-drive", "app.lock", r"1:\work"),
    # A `:` that does not end the drive.
    ("invalid-colon-in-dir", r"C:\dir:x\app.lock", r"C:\work"),
    ("invalid-colon-in-relative-dir", r"dir\c:\app.lock", r"C:\work"),
    ("invalid-colon-after-dot", r".\d:\app.lock", r"C:\work"),
    ("invalid-colon-before-dotdot", r"dir\a:b\..\app.lock", r"C:\work"),
    ("invalid-colon-in-rooted-dir", r"\d:\app.lock", r"C:\work"),
    ("invalid-colon-in-drive-relative-dir", r"C:c:\app.lock", r"C:\work"),
    ("invalid-colon-in-share-dir", r"\\server\share\c:\app.lock", r"C:\work"),
    ("invalid-colon-in-share", r"\\server\c:\app.lock", r"C:\work"),
    ("invalid-colon-in-verbatim-dir", r"\\?\C:\dir:x\app.lock", r"C:\work"),
    # The namespace of devices.
    ("invalid-device-bare-share", r"\\.\UNC\server\app.lock", r"C:\work"),
    ("invalid-device-share", r"\\.\UNC\server\share\app.lock", r"C:\work"),
    ("invalid-device-after-three-separators", r"\\\.\UNC\server\app.lock", r"C:\work"),
    ("invalid-device-volume", r"//./Volume{0}/app.lock", r"C:\work"),
    ("relative-in-device-share", "app.lock", r"\\.\UNC\server\share"),
    # The working directory is not absolute.
    ("relative-in-drive-relative-dir", "app.lock", "C:work"),
    ("relative-in-rooted-dir", "app.lock", r"\work"),
    ("relative-in-relative-dir", "app.lock", "work"),
)


def _win_lock_path_cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    specs = [
        *((*spec, "no_lock_name") for spec in _WIN_LOCK_PATH_SPECS),
        *((*spec, None, "unsupported") for spec in _WIN_UNSUPPORTED_SPECS),
    ]
    for name, raw, cwd, expected, reason in specs:
        try:
            actual = proto._anchor_lock_path(raw, cwd=lambda cwd=cwd: cwd, win=True)
        except ValueError:
            actual = None
        if actual != expected:
            raise ValueError(
                f"win-path-{name}: expected {expected!r}, the reference has {actual!r}"
            )
        cases.append(
            {
                "id": f"win-path-{name}",
                "spec_ids": ["XF-NAM-04"],
                "input": raw,
                "cwd": cwd,
                # Rust leaves anchoring to Windows itself, so it can check only these.
                "cwd_independent": name.startswith(("absolute-", "invalid-")),
                "expected": {"valid": False, "reason": reason}
                if expected is None
                else {"valid": True, "anchored": expected},
            }
        )
    return cases


def _build_names_and_paths_vectors() -> dict[str, Any]:
    raw_lock_name_specs: list[tuple[str, str]] = [
        ("name-valid-typical", "index.lock"),
        ("name-valid-each-class", "My-app_2..lock"),
        ("name-valid-leading-underscore", "_"),
        ("name-valid-leading-underscore-ext", "_job.lock"),
        ("name-valid-leading-dot", ".xflock"),
        ("name-valid-leading-dot-ext", ".app.lock"),
        ("name-valid-leading-dot-cache", ".cache.lock"),
        ("name-valid-leading-dot-device-after-dot", ".NUL"),
        ("name-valid-leading-dot-device-lower", ".con.lock"),
        ("name-valid-double-leading-dot", "..a"),
        ("name-valid-double-leading-dot-ext", "..job.lock"),
        ("name-valid-leading-dot-classes", ".a-b_c"),
        ("name-valid-locktmp-no-dot", "locktmp"),
        ("name-valid-locktmp-not-suffix", ".app.locktmp.bak"),
        ("name-valid-128", "x" * 128),
        ("name-valid-com0-not-reserved", "COM0.lock"),
        ("name-valid-console-not-reserved", "console.lock"),
        ("name-invalid-empty", ""),
        ("name-invalid-129", "x" * 129),
        ("name-invalid-space", "my index.lock"),
        ("name-invalid-colon", "host:port.lock"),
        ("name-invalid-non-ascii", "\u00e9.lock"),
        ("name-invalid-final-lf", "index.lock\n"),
        ("name-invalid-slash", "a/b"),
        ("name-invalid-backslash", "a\\b"),
        ("name-invalid-dot", "."),
        ("name-invalid-dotdot", ".."),
        ("name-invalid-triple-dot", "..."),
        ("name-invalid-leading-and-trailing-dot", ".foo."),
        ("name-invalid-locktmp-bare", ".locktmp"),
        ("name-invalid-locktmp-bare-upper", ".LOCKTMP"),
        ("name-invalid-locktmp-leading-dot", ".foo.locktmp"),
        ("name-invalid-locktmp-leading-dot-upper", ".foo.LOCKTMP"),
        ("name-invalid-locktmp-suffix", "foo.locktmp"),
        ("name-invalid-locktmp-mixed-case", "foo.LockTmp"),
        ("name-invalid-leading-hyphen", "-x.lock"),
        ("name-invalid-trailing-dot", "index."),
        ("name-invalid-device", "CON"),
        ("name-invalid-device-ext", "NUL.tar.gz"),
        ("name-invalid-device-lower", "com1.lock"),
    ]

    lock_name_cases: list[dict[str, Any]] = []
    for case_id, name in raw_lock_name_specs:
        lock_name_cases.append(
            {
                "id": case_id,
                "spec_ids": ["XF-NAM-02"],
                "input": name,
                "expected": {
                    "valid": proto._is_valid_lock_name(name),
                },
            }
        )

    raw_lock_path_specs: list[tuple[str, list[str], str]] = [
        ("path-valid-relative-simple", ["XF-NAM-04"], "app.lock"),
        ("path-valid-relative-nested", ["XF-NAM-04"], "nested/app.lock"),
        ("path-valid-trailing-slash", ["XF-NAM-04"], "nested/app.lock/"),
        ("path-valid-dotfile", ["XF-NAM-02", "XF-NAM-04"], "nested/.app.lock"),
        ("path-valid-relative-dotfile", ["XF-NAM-02", "XF-NAM-04"], ".xflock"),
        ("path-invalid-empty", ["XF-NAM-04"], ""),
        ("path-invalid-root", ["XF-NAM-04"], "/"),
        ("path-invalid-multi-slash", ["XF-NAM-04"], "///"),
        ("path-invalid-dot", ["XF-NAM-04"], "."),
        ("path-invalid-dotdot", ["XF-NAM-04"], ".."),
        ("path-invalid-trailing-dot-component", ["XF-NAM-04"], "/tmp/."),
        ("path-invalid-trailing-dotdot-component", ["XF-NAM-04"], "/tmp/.."),
        ("path-invalid-trailing-dot-slash", ["XF-NAM-04"], "/tmp/./"),
        ("path-invalid-trailing-dotdot-slash", ["XF-NAM-04"], "dir/../"),
        ("path-invalid-triple-dot-tail", ["XF-NAM-02", "XF-NAM-04"], "/tmp/..."),
        ("path-invalid-locktmp-tail", ["XF-NAM-02", "XF-NAM-04"], "/tmp/.app.lock.locktmp"),
        ("path-invalid-locktmp-upper-tail", ["XF-NAM-02", "XF-NAM-04"], "/tmp/foo.LOCKTMP"),
        ("path-invalid-dos-tail", ["XF-NAM-02", "XF-NAM-04"], "/tmp/CON.lock"),
        ("path-valid-odd-parents", ["XF-NAM-04"], "srv/host, port/.\u00e9 /app.lock"),
    ]

    lock_path_cases: list[dict[str, Any]] = []
    for case_id, spec_ids, raw_path in raw_lock_path_specs:
        try:
            proto._validate_lock_path(raw_path)
            valid = True
        except ValueError:
            valid = False
        lock_path_cases.append(
            {
                "id": case_id,
                "spec_ids": spec_ids,
                "input": raw_path,
                "expected": {"valid": valid},
            }
        )

    raw_sidecar_specs: list[tuple[str, str]] = [
        ("sidecar-ordinary", "index.lock"),
        ("sidecar-leading-underscore", "_job.lock"),
        ("sidecar-dotfile", ".settings.lock"),
        ("sidecar-dotfile-short", ".xflock"),
        ("sidecar-dotfile-device", ".NUL"),
        ("sidecar-double-dot", "..job.lock"),
        ("sidecar-max-128-ordinary", "x" * 128),
        ("sidecar-max-128-dotfile", "." + "x" * 127),
    ]
    sidecar_dir_cases: list[dict[str, Any]] = [
        {
            "id": case_id,
            "spec_ids": ["XF-LAY-02"],
            "input": name,
            "expected": {"sidecar_name": proto._locktmp_dir(Path("d") / name).name},
        }
        for case_id, name in raw_sidecar_specs
    ]

    return _envelope(
        "names_and_paths",
        "Lock name rules that are the same on every system, sidecar names, and raw path validation.",
        {
            "lock_name_cases": lock_name_cases,
            "sidecar_dir_cases": sidecar_dir_cases,
            "lock_path_cases": lock_path_cases,
            "win_lock_path_cases": _win_lock_path_cases(),
        },
    )


# The example record of each format. A later version must still read every one of them, so an
# entry of this table is never changed or removed (`XF-JSN-01`).
_EXAMPLE_RECORDS: dict[str, str] = {
    "f01": (
        f'{{"xflock":"f01","token":"{_SAMPLE_TOKEN}","host":"worker-01.example","pid":12345,'
        f'"machine_id":"{_MACHINE_A}","boot_id":"{_UUID_A}","pidns":"{_INIT_PIDNS}",'
        f'"timens":"{_TIMENS_A}","start":987654}}\n'
    ),
}


def _record(**changes: object) -> str:
    """The format f01 example with some members replaced, or removed if the value is `...`."""
    rec = json.loads(_EXAMPLE_RECORDS["f01"]) | changes
    return json.dumps({k: v for k, v in rec.items() if v is not ...}, separators=(",", ":"))


def _example_with(old: str, new: str) -> str:
    """The text of the format f01 example with `old` replaced by `new`."""
    assert old in _EXAMPLE_RECORDS["f01"]
    return _EXAMPLE_RECORDS["f01"].replace(old, new)


def _member_added(text: str) -> str:
    """The text of the format f01 example with one more member, written as `text`."""
    return _example_with("}\n", f",{text}}}\n")


def _build_owner_records_vectors() -> dict[str, Any]:
    all_unknown = dict.fromkeys(("host", "machine_id", "boot_id", "pidns", "timens", "start"))
    specs: list[tuple[str, list[str], str]] = [
        *(
            (f"rec-example-{fmt}", ["XF-JSN-01", "XF-JSN-03"], raw)
            for fmt, raw in _EXAMPLE_RECORDS.items()
        ),
        ("rec-all-unknown", ["XF-JSN-03"], _record(**all_unknown)),
        (
            "rec-spaced-other-order",
            ["XF-JSN-01"],
            json.dumps(dict(reversed(json.loads(_EXAMPLE_RECORDS["f01"]).items())), indent=1),
        ),
        ("rec-max-values", ["XF-JSN-03"], _record(pid=2**32 - 1, start=2**53 - 1, host="a" * 255)),
        ("rec-newer-version", ["XF-JSN-01"], '{"xflock":"f02","token":"a newer form"}'),
        ("rec-newer-format-f09", ["XF-JSN-01"], '{"xflock":"f09"}'),
        ("rec-newer-format-f10", ["XF-JSN-01"], '{"xflock":"f10"}'),
        ("rec-newer-format-f100", ["XF-JSN-01"], '{"xflock":"f100","token":"a newer form"}'),
        ("rec-newer-format-f9999", ["XF-JSN-01"], '{"xflock":"f9999"}'),
        ("rec-empty-file", ["XF-JSN-01"], ""),
        ("rec-truncated", ["XF-JSN-01"], _EXAMPLE_RECORDS["f01"][:120]),
        ("rec-not-an-object", ["XF-JSN-01"], f"[{_EXAMPLE_RECORDS['f01'].strip()}]"),
        ("rec-no-version", ["XF-JSN-01"], _record(xflock=...)),
        ("rec-format-int-1", ["XF-JSN-01"], _record(xflock=1)),
        ("rec-format-int-2", ["XF-JSN-01"], '{"xflock":2,"token":"a newer form"}'),
        ("rec-format-f00", ["XF-JSN-01"], _record(xflock="f00")),
        ("rec-format-f1", ["XF-JSN-01"], _record(xflock="f1")),
        ("rec-format-f001", ["XF-JSN-01"], _record(xflock="f001")),
        ("rec-format-f010", ["XF-JSN-01"], _record(xflock="f010")),
        ("rec-format-uppercase", ["XF-JSN-01"], _record(xflock="F01")),
        ("rec-format-v1", ["XF-JSN-01"], _record(xflock="v1")),
        ("rec-format-prefixed", ["XF-JSN-01"], _record(xflock="xflock/f01")),
        ("rec-format-f10000", ["XF-JSN-01"], '{"xflock":"f10000"}'),
        ("rec-format-negative", ["XF-JSN-01"], _record(xflock="f-1")),
        ("rec-format-empty", ["XF-JSN-01"], _record(xflock="")),
        ("rec-format-null", ["XF-JSN-01"], _record(xflock=None)),
        ("rec-token-of-other-file", ["XF-JSN-03"], _record(token=_SAMPLE_TOKEN_MIN)),
        ("rec-token-not-a-token", ["XF-JSN-03"], _record(token="abc")),
        ("rec-host-missing", ["XF-JSN-03"], _record(host=...)),
        ("rec-host-empty", ["XF-JSN-03"], _record(host="")),
        ("rec-host-space", ["XF-JSN-03"], _record(host="worker 01")),
        ("rec-host-256", ["XF-JSN-03"], _record(host="a" * 256)),
        ("rec-host-number", ["XF-JSN-03"], _record(host=1)),
        ("rec-machine-id-uppercase", ["XF-JSN-03"], _record(machine_id=_MACHINE_A.upper())),
        ("rec-machine-id-short", ["XF-JSN-03"], _record(machine_id=_MACHINE_A[:31])),
        ("rec-boot-id-uppercase", ["XF-JSN-03"], _record(boot_id=_UUID_A_UPPER)),
        ("rec-boot-id-seconds", ["XF-JSN-03"], _record(boot_id="boot:1766150796")),
        ("rec-pidns-no-brackets", ["XF-JSN-03"], _record(pidns="pid:4026531836")),
        ("rec-timens-is-pidns", ["XF-JSN-03"], _record(timens=_INIT_PIDNS)),
        ("rec-pid-missing", ["XF-JSN-03"], _record(pid=...)),
        ("rec-pid-null", ["XF-JSN-03"], _record(pid=None)),
        ("rec-pid-zero", ["XF-JSN-03"], _record(pid=0)),
        ("rec-pid-2-pow-32", ["XF-JSN-03"], _record(pid=2**32)),
        ("rec-pid-text", ["XF-JSN-03"], _record(pid="12345")),
        ("rec-start-missing", ["XF-JSN-03"], _record(start=...)),
        ("rec-start-negative", ["XF-JSN-03"], _record(start=-1)),
        ("rec-start-2-pow-53", ["XF-JSN-03"], _record(start=2**53)),
        ("rec-start-fraction", ["XF-JSN-03"], _record(start=987654.5)),
        ("rec-start-text", ["XF-JSN-03"], _record(start="987654")),
        # The grammar that every version keeps. A JSON parser alone reads each of these
        # differently in some language.
        ("rec-size-4096", ["XF-JSN-01"], _EXAMPLE_RECORDS["f01"].ljust(4096)),
        ("rec-size-4097", ["XF-JSN-01"], _EXAMPLE_RECORDS["f01"].ljust(4097)),
        ("rec-byte-order-mark", ["XF-JSN-01"], "\u00ef\u00bb\u00bf" + _EXAMPLE_RECORDS["f01"]),
        ("rec-utf-16", ["XF-JSN-01"], _EXAMPLE_RECORDS["f01"].encode("utf-16").decode("latin-1")),
        ("rec-text-utf-8", ["XF-JSN-01"], _member_added('"note":"\u00c3\u00a9"')),
        ("rec-text-invalid-utf-8", ["XF-JSN-01"], _member_added('"note":"\u00ff"')),
        ("rec-text-control", ["XF-JSN-01"], _member_added('"note":"\t"')),
        ("rec-text-escape", ["XF-JSN-01"], _example_with("worker-01", r"worker\u002d01")),
        ("rec-name-escape", ["XF-JSN-01"], _example_with('"pid"', r'"\u0070id"')),
        ("rec-number-leading-zero", ["XF-JSN-01"], _example_with(":12345", ":012345")),
        ("rec-number-float", ["XF-JSN-01"], _example_with(":987654", ":987654.0")),
        ("rec-number-exponent", ["XF-JSN-01"], _example_with(":12345", ":1.2345e4")),
        ("rec-number-negative", ["XF-JSN-01"], _member_added('"note":-1')),
        ("rec-number-2-pow-53", ["XF-JSN-01"], _member_added('"note":9007199254740992')),
        ("rec-number-huge", ["XF-JSN-01"], _member_added('"note":' + "9" * 3700)),
        ("rec-number-nan", ["XF-JSN-01"], _member_added('"note":NaN')),
        ("rec-number-infinity", ["XF-JSN-01"], _member_added('"note":-Infinity')),
        ("rec-true", ["XF-JSN-01"], _member_added('"note":true')),
        ("rec-nested", ["XF-JSN-01"], _member_added('"note":{"a":[1,"b",null]}')),
        (
            "rec-nested-deep",
            ["XF-JSN-01"],
            _member_added('"note":' + '{"a":' * 600 + "1" + "}" * 600),
        ),
        ("rec-array-deep", ["XF-JSN-01"], "[" * 2048 + "]" * 2048),
        ("rec-trailing-comma", ["XF-JSN-01"], _example_with("}\n", ",}\n")),
        ("rec-trailing-text", ["XF-JSN-01"], _EXAMPLE_RECORDS["f01"] + "x"),
        ("rec-newer-version-not-flat", ["XF-JSN-01"], '{"xflock":"f02","fenced":true}'),
        (
            "rec-newer-version-number-2-pow-53",
            ["XF-JSN-01"],
            '{"xflock":"f02","n":9007199254740992}',
        ),
        ("rec-repeated-member", ["XF-JSN-01"], '{"xflock":"f02",' + _EXAMPLE_RECORDS["f01"][1:]),
        ("rec-repeated-member-newer", ["XF-JSN-01"], _member_added('"xflock":"f02"')),
        (
            "rec-repeated-member-2-pow-53",
            ["XF-JSN-01"],
            '{"xflock":9007199254740992,' + _EXAMPLE_RECORDS["f01"][1:],
        ),
    ]
    cases: list[dict[str, Any]] = []
    for case_id, spec_ids, raw in specs:
        info, detail = proto._parse_owner_record_with_detail(
            raw.encode("latin-1"), filename_token=_SAMPLE_TOKEN
        )
        expected: dict[str, Any] = {"valid": info is not None}
        if info is None:
            expected["unsupported_format"] = detail.startswith(proto._UNSUPPORTED_FORMAT_DETAIL)
        else:
            rec = json.loads(raw)
            expected |= {key: rec[key] for key in rec if key not in ("xflock", "token")}
        cases.append({"id": case_id, "spec_ids": spec_ids, "raw": raw, "expected": expected})
    return _envelope(
        "owner_records",
        "Owner records: the example record of each version, and records that no reader accepts. "
        "Every case is read as the file owner-<filename_token>.json, which has one byte for each "
        "character of raw.",
        {"filename_token": _SAMPLE_TOKEN, "cases": cases},
    )


def _build_hmac_machine_id_vectors() -> dict[str, Any]:
    hmac_specs: list[tuple[str, list[str], str | None, str | None]] = [
        ("hmac-spec-vector-linux", ["XF-JSN-05"], "0123456789abcdef0123456789abcdef", None),
        (
            "hmac-spec-vector-macos-uuid",
            ["XF-JSN-05"],
            "B5C3A1E2-7F4D-4E21-9A6B-3C8D2E1F0A9B",
            None,
        ),
        (
            "hmac-case-sensitive-lower-uuid",
            ["XF-JSN-05"],
            "b5c3a1e2-7f4d-4e21-9a6b-3c8d2e1f0a9b",
            None,
        ),
        (
            "hmac-windows-mixed-case-guid",
            ["XF-JSN-05"],
            "a1B2c3D4-E5f6-4708-89aB-cDeF01234567",
            None,
        ),
        ("hmac-arbitrary-binary-key", ["XF-JSN-05"], None, "00010203deadbeef"),
    ]
    hmac_cases: list[dict[str, Any]] = []
    for case_id, spec_ids, input_utf8, input_hex in hmac_specs:
        raw = (
            input_utf8.encode("utf-8") if input_utf8 is not None else bytes.fromhex(input_hex or "")
        )
        entry: dict[str, Any] = {"id": case_id, "spec_ids": spec_ids}
        if input_utf8 is not None:
            entry["input_utf8"] = input_utf8
        else:
            entry["input_hex"] = input_hex
        entry["expected"] = {"machine_id": proto._hash_machine_id(raw)}
        hmac_cases.append(entry)

    linux_specs: list[tuple[str, list[str], str]] = [
        ("linux-mid-valid-trailing-lf", ["XF-JSN-05"], "0123456789abcdef0123456789abcdef\n"),
        (
            "linux-mid-valid-surrounding-ws",
            ["XF-JSN-05"],
            "  \t0123456789abcdef0123456789abcdef\r\n",
        ),
        ("linux-mid-invalid-uppercase", ["XF-JSN-05"], "0123456789ABCDEF0123456789abcdef\n"),
        ("linux-mid-invalid-all-zeros", ["XF-JSN-05"], "00000000000000000000000000000000\n"),
        ("linux-mid-invalid-uninitialized", ["XF-JSN-05"], "uninitialized\n"),
        ("linux-mid-invalid-31-chars", ["XF-JSN-05"], "0123456789abcdef0123456789abcde\n"),
        ("linux-mid-invalid-33-chars", ["XF-JSN-05"], "0123456789abcdef0123456789abcdef0\n"),
        ("linux-mid-invalid-hyphenated", ["XF-JSN-05"], "01234567-89ab-cdef-0123-456789abcdef\n"),
        ("linux-mid-invalid-non-hex", ["XF-JSN-05"], "0123456789abcdef0123456789abcdeg\n"),
        ("linux-mid-invalid-empty", ["XF-JSN-05"], ""),
        ("linux-mid-invalid-whitespace-only", ["XF-JSN-05"], "   \n\t"),
    ]
    linux_cases: list[dict[str, Any]] = []
    for case_id, spec_ids, raw_str in linux_specs:
        norm = proto._normalize_linux_machine_id(raw_str.encode("utf-8"))
        linux_cases.append(
            {
                "id": case_id,
                "spec_ids": spec_ids,
                "raw_utf8": raw_str,
                "expected": {
                    "normalized_utf8": norm.decode("ascii") if norm is not None else None,
                    "machine_id": proto._hash_machine_id(norm) if norm is not None else None,
                },
            }
        )

    macos_specs: list[tuple[str, list[str], str]] = [
        ("macos-mid-spec-vector", ["XF-JSN-05"], "b5c3a1e27f4d4e219a6b3c8d2e1f0a9b"),
        ("macos-mid-single-nonzero-byte", ["XF-JSN-05"], "00000000000000000000000000000001"),
        ("macos-mid-all-ff", ["XF-JSN-05"], "ffffffffffffffffffffffffffffffff"),
        ("macos-mid-invalid-all-zero", ["XF-JSN-05"], "00000000000000000000000000000000"),
        ("macos-mid-invalid-15-bytes", ["XF-JSN-05"], "b5c3a1e27f4d4e219a6b3c8d2e1f0a"),
        ("macos-mid-invalid-17-bytes", ["XF-JSN-05"], "b5c3a1e27f4d4e219a6b3c8d2e1f0a9b00"),
        ("macos-mid-invalid-empty", ["XF-JSN-05"], ""),
    ]
    macos_cases: list[dict[str, Any]] = []
    for case_id, spec_ids, uuid_hex in macos_specs:
        formatted = proto._format_macos_machine_id(bytes.fromhex(uuid_hex))
        macos_cases.append(
            {
                "id": case_id,
                "spec_ids": spec_ids,
                "uuid_hex": uuid_hex,
                "expected": {
                    "formatted_utf8": formatted.decode("ascii") if formatted is not None else None,
                    "machine_id": proto._hash_machine_id(formatted)
                    if formatted is not None
                    else None,
                },
            }
        )

    windows_specs: list[tuple[str, list[str], str]] = [
        (
            "win-mid-valid-mixed-case-preserved",
            ["XF-JSN-05"],
            "b5c3A1e2-7F4d-4E21-9a6B-3C8d2e1F0A9b",
        ),
        (
            "win-mid-valid-trailing-nuls-and-ascii-ws",
            ["XF-JSN-05"],
            " \t B5C3A1E2-7F4D-4E21-9A6B-3C8D2E1F0A9B \r\n\x0b\x0c\x00\x00",
        ),
        ("win-mid-valid-non-ascii-ws-preserved", ["XF-JSN-05"], "\u00a0GUID-123\u00a0"),
        ("win-mid-invalid-empty", ["XF-JSN-05"], ""),
        ("win-mid-invalid-nuls-only", ["XF-JSN-05"], "\x00\x00\x00"),
        ("win-mid-invalid-ascii-ws-only", ["XF-JSN-05"], " \t\r\n\x0b\x0c"),
        ("win-mid-invalid-ws-then-nuls", ["XF-JSN-05"], "  \t\r\n\x00\x00"),
    ]
    windows_cases: list[dict[str, Any]] = []
    for case_id, spec_ids, raw_str in windows_specs:
        norm = proto._normalize_windows_machine_id(raw_str)
        windows_cases.append(
            {
                "id": case_id,
                "spec_ids": spec_ids,
                "raw_utf8": raw_str,
                "expected": {
                    "normalized_utf8": norm.decode("utf-8") if norm is not None else None,
                    "machine_id": proto._hash_machine_id(norm) if norm is not None else None,
                },
            }
        )

    return _envelope(
        "hmac_machine_id",
        "Normative HMAC-SHA256 machine_id derivation and Linux/macOS/Windows platform identifier normalization.",
        {
            "hmac_message": proto._MACHINE_ID_HMAC_MESSAGE.decode("ascii"),
            "hex_chars": proto._MACHINE_ID_HEX_CHARS,
            "hmac_cases": hmac_cases,
            "linux_cases": linux_cases,
            "macos_cases": macos_cases,
            "windows_cases": windows_cases,
        },
    )


def _make_proc_stat(
    pid: int,
    comm: str,
    state: str,
    num_threads: str,
    start_ticks: str,
) -> str:
    # Fields after `) `:
    # [0]=state, [1..16]=16 ints, [17]=num_threads (field 20), [18]=itrealvalue, [19]=starttime (field 22).
    mid = " ".join(["0"] * 16)
    return f"{pid} ({comm}) {state} {mid} {num_threads} 0 {start_ticks} 0 0\n"


def _build_proc_and_mountinfo_vectors() -> dict[str, Any]:
    nstgid_specs: list[tuple[str, list[str], str, int]] = [
        (
            "nstgid-single-match",
            ["XF-JSN-09", "XF-LIV-01"],
            "Name:\tpython\nPid:\t42\nNStgid:\t42\n",
            42,
        ),
        ("nstgid-single-mismatch", ["XF-JSN-09", "XF-LIV-01"], "Name:\tpython\nNStgid:\t99\n", 42),
        (
            "nstgid-container-multi-pid",
            ["XF-JSN-09", "XF-LIV-01"],
            "Name:\tpython\nNStgid:\t12345\t1\n",
            1,
        ),
        (
            "nstgid-cr-spoof-ignored",
            ["XF-JSN-09", "XF-LIV-03"],
            "Name:\tevil\rNStgid:\t42\nNStgid:\t9999\t42\n",
            42,
        ),
        (
            "nstgid-u2028-spoof-ignored",
            ["XF-JSN-09", "XF-LIV-03"],
            "Name:\tevil\u2028NStgid:\t42\nNStgid:\t9999\t42\n",
            42,
        ),
        (
            "nstgid-nel-spoof-ignored",
            ["XF-JSN-09", "XF-LIV-03"],
            "Name:\tevil\u0085NStgid:\t42\nNStgid:\t9999\t42\n",
            42,
        ),
        # Only space and tab separate the fields of a line.
        ("nstgid-space-and-tab-separators", ["XF-LIV-01"], "NStgid: \t42 \t\n", 42),
        ("nstgid-cr-in-value", ["XF-LIV-01"], "NStgid:\t42\r\n", 42),
        ("nstgid-file-separator-in-value", ["XF-LIV-01"], "NStgid:\t42\x1c\n", 42),
        ("nstgid-nbsp-before-value", ["XF-LIV-01"], "NStgid:\u00a042\n", 42),
        ("nstgid-text-after-key", ["XF-LIV-01"], "NStgid:x\t42\n", 42),
        ("nstgid-leading-zero", ["XF-LIV-01"], "NStgid:\t042\n", 42),
        ("nstgid-missing", ["XF-JSN-09"], "Name:\tpython\nPid:\t42\n", 42),
    ]
    nstgid_cases = [
        {
            "id": cid,
            "spec_ids": sids,
            "status": status,
            "pid": pid,
            "expected": proto._nstgid_names_only(status, pid),
        }
        for cid, sids, status, pid in nstgid_specs
    ]

    btime_specs: list[tuple[str, list[str], str]] = [
        (
            "btime-normal",
            ["XF-LIV-02", "XF-LIV-03"],
            "cpu 1 2 3\nbtime 1700000000\nprocesses 123\n",
        ),
        (
            "btime-cr-spoof-ignored",
            ["XF-LIV-03"],
            "intr 0\rbtime 999\nbtime 1700000123\n",
        ),
        ("btime-space-and-tab-separators", ["XF-LIV-01"], "btime \t1700000000 \t\n"),
        ("btime-largest", ["XF-LIV-01"], "btime 9007199254740991\n"),
        ("btime-2-pow-53", ["XF-LIV-01"], "btime 9007199254740992\n"),
        # A clock that was before 1970 at boot, as an unsigned 64-bit number.
        ("btime-before-1970", ["XF-LIV-01"], "btime 18446744073709551000\n"),
        ("btime-zero", ["XF-LIV-01"], "btime 0\n"),
        ("btime-plus-sign", ["XF-LIV-01"], "btime +1700000000\n"),
        ("btime-minus-sign", ["XF-LIV-01"], "btime -1\n"),
        ("btime-leading-zero", ["XF-LIV-01"], "btime 01700000000\n"),
        ("btime-underscore", ["XF-LIV-01"], "btime 1_700_000_000\n"),
        ("btime-arabic-indic-digits", ["XF-LIV-01"], "btime \u0661\u0667\n"),
        ("btime-nbsp-after-value", ["XF-LIV-01"], "btime 1700000000\u00a0\n"),
        ("btime-cr-after-value", ["XF-LIV-01"], "btime 1700000000\r\n"),
        ("btime-missing", ["XF-LIV-03"], "cpu 1 2 3\nprocesses 123\n"),
        ("btime-malformed-non-int", ["XF-LIV-03"], "btime notanumber\n"),
    ]
    btime_cases = [
        {
            "id": cid,
            "spec_ids": sids,
            "proc_stat": text,
            "expected": proto._parse_linux_btime(text),
        }
        for cid, sids, text in btime_specs
    ]

    proc_stat_specs: list[tuple[str, list[str], str]] = [
        (
            "stat-running-normal",
            ["XF-LIV-04", "XF-LIV-06"],
            _make_proc_stat(1234, "python3", "S", "1", "12345"),
        ),
        (
            "stat-comm-spaces-and-nested-parens",
            ["XF-LIV-04", "XF-LIV-06"],
            _make_proc_stat(42, "my (app) v2) final", "R", "4", "500"),
        ),
        (
            "stat-comm-with-cr",
            ["XF-LIV-06"],
            _make_proc_stat(42, "evil\rname", "S", "1", "250"),
        ),
        (
            "stat-dead-state-X",
            ["XF-LIV-06"],
            _make_proc_stat(42, "proc", "X", "1", "100"),
        ),
        (
            "stat-dead-state-x",
            ["XF-LIV-06"],
            _make_proc_stat(42, "proc", "x", "1", "100"),
        ),
        (
            "stat-zombie-single-thread-dead",
            ["XF-LIV-04", "XF-LIV-06"],
            _make_proc_stat(42, "proc", "Z", "1", "100"),
        ),
        (
            "stat-zombie-zero-threads-dead",
            ["XF-LIV-04", "XF-LIV-06"],
            _make_proc_stat(42, "proc", "Z", "0", "100"),
        ),
        (
            "stat-zombie-multi-thread-alive",
            ["XF-LIV-04", "XF-LIV-06"],
            _make_proc_stat(42, "proc", "Z", "2", "100"),
        ),
        (
            "stat-zombie-malformed-threads",
            ["XF-LIV-04", "XF-LIV-05"],
            _make_proc_stat(42, "proc", "Z", "bad", "100"),
        ),
        (
            "stat-ticks-largest",
            ["XF-JSN-03", "XF-LIV-04"],
            _make_proc_stat(42, "proc", "S", "1", "9007199254740991"),
        ),
        (
            "stat-ticks-2-pow-53",
            ["XF-JSN-03", "XF-LIV-04"],
            _make_proc_stat(42, "proc", "S", "1", "9007199254740992"),
        ),
        *(
            (
                f"stat-ticks-{cid}",
                ["XF-LIV-04"],
                _make_proc_stat(42, "proc", "S", "1", ticks),
            )
            for cid, ticks in (
                ("400-digits", "9" * 400),
                ("plus-sign", "+500"),
                ("minus-sign", "-1"),
                ("leading-zero", "0500"),
                ("underscore", "5_00"),
                ("arabic-indic-digits", "\u0665\u0660\u0660"),
            )
        ),
        *(
            (
                f"stat-zombie-threads-{cid}",
                ["XF-LIV-04", "XF-LIV-06"],
                _make_proc_stat(42, "proc", "Z", threads, "100"),
            )
            for cid, threads in (
                ("plus-sign", "+1"),
                ("minus-sign", "-1"),
                ("leading-zero", "01"),
                ("400-digits", "9" * 400),
            )
        ),
        (
            "stat-tab-and-repeated-separators",
            ["XF-LIV-04"],
            _make_proc_stat(42, "proc", "S", "1", "500").replace(") S 0 0", ") \t S\t0  0"),
        ),
        (
            "stat-no-separator-after-comm",
            ["XF-LIV-04"],
            _make_proc_stat(42, "proc", "S", "1", "500").replace(") S", ")S"),
        ),
        *(
            (
                f"stat-{cid}-is-not-a-separator",
                ["XF-LIV-05"],
                # 20 fields if `other` separates two of them, else 19.
                f"42 (proc) S {'0 ' * 17}1{other}500",
            )
            for cid, other in (
                ("cr", "\r"),
                ("vertical-tab", "\x0b"),
                ("file-separator", "\x1c"),
                ("nel", "\x85"),
                ("nbsp", "\u00a0"),
                ("bom", "\ufeff"),
            )
        ),
        ("stat-missing-rparen", ["XF-LIV-05"], "42 (broken S 1 2 3"),
        ("stat-too-few-fields", ["XF-LIV-05"], "42 (proc) S 1 2 3\n"),
        (
            "stat-malformed-ticks",
            ["XF-LIV-05"],
            _make_proc_stat(42, "proc", "S", "1", "notint"),
        ),
    ]
    proc_stat_cases: list[dict[str, Any]] = []
    for cid, sids, raw in proc_stat_specs:
        parsed = proto._parse_linux_proc_stat(raw)
        exp = None if parsed is None else {"alive": parsed[0], "start": parsed[1]}
        proc_stat_cases.append({"id": cid, "spec_ids": sids, "raw": raw, "expected": exp})

    unescape_specs: list[tuple[str, list[str], str]] = [
        ("unescape-plain", ["XF-LIV-03"], "/proc/sys/kernel/random/boot_id"),
        ("unescape-space-040", ["XF-LIV-03"], "/mnt/my\\040drive/lock"),
        ("unescape-tab-lf-bslash", ["XF-LIV-03"], "/a\\011b\\012c\\134d"),
        ("unescape-invalid-octal-literal", ["XF-LIV-03"], "/mnt/a\\999b"),
    ]
    mountinfo_unescape_cases = [
        {
            "id": cid,
            "spec_ids": sids,
            "raw": raw,
            "expected": proto._unescape_mountinfo_path(raw),
        }
        for cid, sids, raw in unescape_specs
    ]

    sample_mountinfo = (
        "28 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
        "35 28 0:21 / /proc rw,nosuid,nodev,noexec - proc proc rw\n"
        "91 35 8:1 /fake/boot_id /proc/sys/kernel/random/boot_id ro - ext4 /dev/sda1 rw\n"
        "92 28 8:2 / /mnt/my\\040drive rw - btrfs /dev/sdb1 rw\n"
        "93 28 0:44 / /mnt/bad\r99 28 0:1 / /proc/forged rw - ext4 /dev/sda1 rw\n"
    )
    covers_specs: list[tuple[str, list[str], str, str]] = [
        (
            "covers-exact-boot-id-bind-mount",
            ["XF-LIV-03"],
            sample_mountinfo,
            "/proc/sys/kernel/random/boot_id",
        ),
        ("covers-escaped-space-mount", ["XF-LIV-03"], sample_mountinfo, "/mnt/my drive"),
        ("covers-unmounted-subpath-false", ["XF-LIV-03"], sample_mountinfo, "/proc/sys"),
        ("covers-cr-forged-line-false", ["XF-LIV-03"], sample_mountinfo, "/proc/forged"),
        ("covers-short-malformed-line-ignored", ["XF-LIV-03"], "bad line\n", "/bad"),
    ]
    mountinfo_covers_cases = [
        {
            "id": cid,
            "spec_ids": sids,
            "mountinfo": mi,
            "target_posix": target,
            "expected": proto._mountinfo_covers_path(mi, target),
        }
        for cid, sids, mi, target in covers_specs
    ]

    fdinfo_specs: list[tuple[str, list[str], str]] = [
        (
            "fdinfo-normal",
            ["XF-LIV-02", "XF-LIV-03"],
            "pos:\t0\nflags:\t010000000\nmnt_id:\t42\nino:\t12\n",
        ),
        ("fdinfo-missing-mnt-id", ["XF-LIV-02", "XF-LIV-03"], "pos:\t0\nflags:\t010000000\n"),
        ("fdinfo-empty-mnt-id", ["XF-LIV-02", "XF-LIV-03"], "mnt_id:\t   \n"),
        ("fdinfo-space-and-tab-around-value", ["XF-LIV-02"], "mnt_id: \t42\t \n"),
        ("fdinfo-name-without-colon", ["XF-LIV-02"], "mnt_id\nmnt_id:\t42\n"),
        ("fdinfo-cr-in-value", ["XF-LIV-02"], "mnt_id:\t42\r\n"),
        ("fdinfo-nbsp-in-value", ["XF-LIV-02"], "mnt_id:\t42\u00a0\n"),
        ("fdinfo-cr-spoof-ignored", ["XF-LIV-03"], "pos:\t0\rmnt_id:\t99\nmnt_id:\t42\n"),
    ]
    fdinfo_mnt_id_cases = [
        {
            "id": cid,
            "spec_ids": sids,
            "fdinfo": text,
            "expected": proto._parse_linux_fdinfo_mnt_id(text),
        }
        for cid, sids, text in fdinfo_specs
    ]

    fstype_mi = (
        "28 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
        "44 28 0:31 / /mnt/btrfs rw shared:2 master:1 - btrfs /dev/sdb1 rw\n"
        "55 28 0:45 / /mnt/spoof\r66 28 0:1 / /fake rw - ext4 /dev/sda1 rw\n"
        "77 28 0:50 / /mnt/nfs rw - nfs4 server:/export rw\n"
        "88 28 0:51 / /mnt/no-sep rw ext4 /dev/sdc1 rw\n"
    )
    fstype_specs: list[tuple[str, list[str], str, str]] = [
        ("fstype-ext4", ["XF-LIV-02", "XF-LIV-03"], fstype_mi, "28"),
        ("fstype-btrfs-with-tags", ["XF-LIV-02", "XF-LIV-03"], fstype_mi, "44"),
        ("fstype-nfs4", ["XF-LIV-02", "XF-LIV-03"], fstype_mi, "77"),
        ("fstype-cr-forged-mount-id-ignored", ["XF-LIV-03"], fstype_mi, "66"),
        # The first line with the mount ID decides, also if that line is malformed.
        (
            "fstype-first-line-of-mount-decides",
            ["XF-LIV-02", "XF-LIV-03"],
            fstype_mi + "88 28 8:1 / /mnt/later rw - ext4 /dev/sda1 rw\n",
            "88",
        ),
        (
            "fstype-first-line-is-only-the-mount-id",
            ["XF-LIV-02", "XF-LIV-03"],
            "28\n" + fstype_mi,
            "28",
        ),
        ("fstype-unknown-mount-id", ["XF-LIV-02", "XF-LIV-03"], fstype_mi, "999"),
        ("fstype-missing-separator", ["XF-LIV-03"], fstype_mi, "88"),
    ]
    mountinfo_fstype_cases = [
        {
            "id": cid,
            "spec_ids": sids,
            "mountinfo": mi,
            "mount_id": mid,
            "expected": proto._parse_linux_mountinfo_fstype(mi, mid),
        }
        for cid, sids, mi, mid in fstype_specs
    ]

    linux_local_specs: list[tuple[str, list[str], int | None, str | None]] = [
        ("linux-fs-ext4-local", ["XF-LIV-02", "XF-LIV-03"], 0xEF53, "ext4"),
        ("linux-fs-xfs-local", ["XF-LIV-02", "XF-LIV-03"], 0x58465342, "xfs"),
        ("linux-fs-btrfs-local", ["XF-LIV-02", "XF-LIV-03"], 0x9123683E, "btrfs"),
        ("linux-fs-tmpfs-local", ["XF-LIV-02", "XF-LIV-03"], 0x01021994, "tmpfs"),
        ("linux-fs-zfs-local", ["XF-LIV-02", "XF-LIV-03"], 0x2FC12FC1, "zfs"),
        ("linux-fs-f2fs-local", ["XF-LIV-02", "XF-LIV-03"], 0xF2F52010, "f2fs"),
        ("linux-fs-9p-spoofing-ext4-rejected", ["XF-LIV-02", "XF-LIV-03"], 0xEF53, "9p"),
        (
            "linux-fs-virtiofs-spoofing-ext4-rejected",
            ["XF-LIV-02", "XF-LIV-03"],
            0xEF53,
            "virtiofs",
        ),
        ("linux-fs-nfs4-rejected", ["XF-LIV-02", "XF-LIV-03"], 0x6969, "nfs4"),
        ("linux-fs-cifs-rejected", ["XF-LIV-02", "XF-LIV-03"], 0xFF534D42, "cifs"),
        ("linux-fs-smb3-rejected", ["XF-LIV-02", "XF-LIV-03"], 0xFE534D42, "smb3"),
        ("linux-fs-fuse-rejected", ["XF-LIV-02", "XF-LIV-03"], 0x65735546, "fuse.sshfs"),
        ("linux-fs-overlay-rejected", ["XF-LIV-02", "XF-LIV-03"], 0x794C7630, "overlay"),
        ("linux-fs-none-fstype-rejected", ["XF-LIV-02", "XF-LIV-03"], 0xEF53, None),
        ("linux-fs-none-magic-rejected", ["XF-LIV-02", "XF-LIV-03"], None, "ext4"),
    ]
    linux_local_fs_cases = [
        {
            "id": cid,
            "spec_ids": sids,
            "fs_magic": magic,
            "fstype": fstype,
            "expected": proto._is_linux_local_fs(magic, fstype),
        }
        for cid, sids, magic, fstype in linux_local_specs
    ]

    macos_local_specs: list[tuple[str, list[str], int, str]] = [
        ("macos-fs-apfs-local", ["XF-LIV-02"], _MNT_LOCAL, "apfs"),
        ("macos-fs-hfs-local", ["XF-LIV-02"], _MNT_LOCAL, "hfs"),
        (
            "macos-fs-apfs-upper-nul-padded",
            ["XF-LIV-02"],
            _MNT_LOCAL | 0x2000,
            "APFS\x00junk",
        ),
        ("macos-fs-tmpfs-local", ["XF-LIV-02"], _MNT_LOCAL, "tmpfs"),
        ("macos-fs-smbfs-rejected", ["XF-LIV-02"], _MNT_LOCAL, "smbfs"),
        ("macos-fs-nfs-rejected", ["XF-LIV-02"], _MNT_LOCAL, "nfs"),
        ("macos-fs-virtiofs-rejected", ["XF-LIV-02"], _MNT_LOCAL, "virtiofs"),
        ("macos-fs-apfs-without-mnt-local-flag", ["XF-LIV-02"], 0, "apfs"),
    ]
    macos_local_fs_cases = [
        {
            "id": cid,
            "spec_ids": sids,
            "f_flags": flags,
            "raw_fstype_utf8": raw_fs,
            "expected": proto._is_macos_local_fs(flags, raw_fs.encode("ascii")),
        }
        for cid, sids, flags, raw_fs in macos_local_specs
    ]

    return _envelope(
        "proc_and_mountinfo",
        "Linux /proc status/stat/fdinfo/mountinfo strict LF-only parsers and local-only filesystem classification.",
        {
            "nstgid_cases": nstgid_cases,
            "btime_cases": btime_cases,
            "proc_stat_cases": proc_stat_cases,
            "mountinfo_unescape_cases": mountinfo_unescape_cases,
            "mountinfo_covers_cases": mountinfo_covers_cases,
            "fdinfo_mnt_id_cases": fdinfo_mnt_id_cases,
            "mountinfo_fstype_cases": mountinfo_fstype_cases,
            "linux_local_fs_cases": linux_local_fs_cases,
            "macos_local_fs_cases": macos_local_fs_cases,
        },
    )


_LINUX_OWNER: dict[str, object] = {
    "host": "worker-01",
    "pid": 1234,
    "machine_id": _MACHINE_A,
    "boot_id": _UUID_A,
    "pidns": _INIT_PIDNS,
    "timens": _TIMENS_A,
    "start": 5000,
}
_MAC_OWNER = _LINUX_OWNER | {
    "host": "mac-01",
    "machine_id": _MACHINE_B,
    "pidns": None,
    "timens": None,
    "start": 1_700_000_000_000,
}
_WIN_OWNER = _MAC_OWNER | {"host": "win-01", "boot_id": None}


def _build_liveness_rule6_vectors() -> dict[str, Any]:
    local_boot_specs = [
        ("local-boot-linux", f"{_UUID_A}\n"),
        ("local-boot-macos-uppercase", _UUID_A_UPPER),
        ("local-boot-empty", ""),
        ("local-boot-not-a-uuid", "not-a-uuid"),
        ("local-boot-seconds", "boot:1700000000"),
    ]
    local_boot_id_cases = [
        {
            "id": cid,
            "spec_ids": ["XF-LIV-01", "XF-LIV-02"],
            "raw": raw,
            "expected": proto._normalize_boot_id(raw),
        }
        for cid, raw in local_boot_specs
    ]

    linux_local = proto._LocalLivenessScope(
        platform="linux",
        host="worker-01",
        machine_id=_MACHINE_A,
        pidns=_INIT_PIDNS,
        boot_id=_UUID_A,
        timens=_TIMENS_A,
    )
    mac_local = proto._LocalLivenessScope("darwin", "mac-01", _MACHINE_B, boot_id=_UUID_A)
    win_local = proto._LocalLivenessScope("win32", "win-01", _MACHINE_B)
    now, before = 1700000000.0, 1699990000.0

    # `(id, spec IDs, changes of the owner, changes of the local scope, token time)`.
    linux_specs: list[tuple[str, list[str], dict[str, object], dict[str, Any], float | None]] = [
        ("s1-linux-same-boot", ["XF-LIV-01", "XF-LIV-04"], {}, {}, now),
        ("s1-linux-same-boot-no-start", ["XF-LIV-01"], {"start": None}, {}, now),
        (
            "s1-linux-non-init-pidns-same-boot-probes",
            ["XF-LIV-01"],
            {"pidns": _OTHER_PIDNS},
            {"pidns": _OTHER_PIDNS},
            now,
        ),
        # Linux timens handling: unsupported ("") vs unreadable (None) vs mismatch.
        (
            "s1-linux-timens-unsupported-matches-null",
            ["XF-LIV-01", "XF-JSN-09"],
            {"timens": None},
            {"timens": _NO_TIMENS_SUPPORT},
            now,
        ),
        (
            "s1-linux-timens-unsupported-rejects-non-null",
            ["XF-LIV-01", "XF-JSN-09"],
            {},
            {"timens": _NO_TIMENS_SUPPORT},
            now,
        ),
        (
            "s1-linux-timens-eacces-none-fails-closed",
            ["XF-LIV-01", "XF-LIV-05", "XF-JSN-09"],
            {"timens": None},
            {"timens": None},
            now,
        ),
        (
            "s1-linux-timens-mismatch-fails-closed",
            ["XF-LIV-01", "XF-LIV-05"],
            {"timens": _TIMENS_B},
            {},
            now,
        ),
        # Linux pidns & scope rejections.
        (
            "s1-linux-both-pidns-none-fails-closed",
            ["XF-LIV-01", "XF-LIV-05"],
            {"pidns": None},
            {"pidns": None},
            now,
        ),
        (
            "s1-linux-pidns-mismatch-fails-closed",
            ["XF-LIV-01", "XF-LIV-05"],
            {"pidns": _OTHER_PIDNS},
            {},
            now,
        ),
        *(
            (
                f"s1-linux-both-{name.replace('_', '-')}-none-fails-closed",
                ["XF-LIV-01", "XF-LIV-05"],
                {name: None},
                {name: None},
                now,
            )
            for name in ("host", "boot_id")
        ),
        (
            "s1-host-mismatch-unknown",
            ["XF-LIV-01", "XF-LIV-05"],
            {"host": "worker-02"},
            {},
            now,
        ),
        ("s1-local-host-empty-unknown", ["XF-LIV-01", "XF-LIV-05"], {}, {"host": ""}, now),
        (
            "s1-machine-id-mismatch-unknown",
            ["XF-LIV-01", "XF-LIV-05"],
            {"machine_id": _MACHINE_B},
            {},
            now,
        ),
        (
            "s1-posix-pid-out-of-range-unknown",
            ["XF-LIV-01", "XF-LIV-05"],
            {"pid": _MAX_POSIX_PID + 1},
            {},
            now,
        ),
        # Earlier-boot check routing (Rule 6.2).
        ("s1-linux-earlier-boot-eligible", ["XF-LIV-02"], {"boot_id": _UUID_B}, {}, before),
        (
            "s1-linux-earlier-boot-rejected-non-init-pidns",
            ["XF-LIV-02", "XF-LIV-05"],
            {"boot_id": _UUID_B, "pidns": _OTHER_PIDNS},
            {"pidns": _OTHER_PIDNS},
            before,
        ),
        *(
            (
                f"s1-earlier-boot-rejected-generic-{name}",
                ["XF-LIV-02"],
                {"host": host, "boot_id": _UUID_B},
                {"host": host},
                before,
            )
            for name, host in (
                ("localhost", "localhost"),
                ("LOCALHOST-upper", "LOCALHOST"),
                ("localhost-localdomain", "localhost.localdomain"),
                ("localhost6", "localhost6"),
                ("localhost6-localdomain6", "localhost6.localdomain6"),
            )
        ),
        (
            "s1-earlier-boot-rejected-null-machine-id",
            ["XF-LIV-02", "XF-LIV-05"],
            {"machine_id": None, "boot_id": _UUID_B},
            {"machine_id": None},
            before,
        ),
        (
            "s1-earlier-boot-rejected-null-token-utc",
            ["XF-TOK-02", "XF-LIV-02", "XF-LIV-05"],
            {"boot_id": _UUID_B},
            {},
            None,
        ),
    ]
    stage1_specs: list[
        tuple[str, list[str], dict[str, object], proto._LocalLivenessScope, float | None]
    ] = [
        *(
            (cid, sids, _LINUX_OWNER | owner, replace(linux_local, **local), token_utc)
            for cid, sids, owner, local, token_utc in linux_specs
        ),
        # macOS & Windows Stage 1 cases.
        ("s1-darwin-same-boot-probes", ["XF-LIV-01", "XF-LIV-07"], _MAC_OWNER, mac_local, now),
        (
            "s1-darwin-earlier-boot-eligible",
            ["XF-LIV-02"],
            _MAC_OWNER | {"boot_id": _UUID_B},
            mac_local,
            before,
        ),
        (
            "s1-darwin-non-null-pidns-unknown",
            ["XF-LIV-01", "XF-LIV-05"],
            _MAC_OWNER | {"pidns": _INIT_PIDNS},
            mac_local,
            now,
        ),
        (
            "s1-win32-same-machine-probes-without-a-boot-id",
            ["XF-LIV-01", "XF-LIV-07"],
            _WIN_OWNER | {"pid": 3_000_000_000},
            win_local,
            now,
        ),
        (
            "s1-win32-null-machine-id-fails-closed",
            ["XF-LIV-01", "XF-LIV-05"],
            _WIN_OWNER | {"machine_id": None},
            replace(win_local, machine_id=None),
            now,
        ),
    ]
    stage1_scope_cases = [
        {
            "id": cid,
            "spec_ids": sids,
            "owner": owner,
            "local": asdict(local),
            "token_utc": token_utc,
            "expected": proto._evaluate_liveness_scope(owner, local, token_utc=token_utc),
        }
        for cid, sids, owner, local, token_utc in stage1_specs
    ]

    boot_t = 1700000000.0
    stage2a_specs: list[tuple[str, list[str], bool, float | None, float | None]] = [
        ("s2a-local-fs-before-60s-margin-dead", ["XF-LIV-02"], True, boot_t, boot_t - 60.001),
        (
            "s2a-local-fs-exact-60s-boundary-unknown",
            ["XF-LIV-02", "XF-LIV-05"],
            True,
            boot_t,
            boot_t - 60.0,
        ),
        (
            "s2a-local-fs-inside-60s-margin-unknown",
            ["XF-LIV-02", "XF-LIV-05"],
            True,
            boot_t,
            boot_t - 59.999,
        ),
        (
            "s2a-local-fs-token-after-boot-unknown",
            ["XF-LIV-02", "XF-LIV-05"],
            True,
            boot_t,
            boot_t + 10.0,
        ),
        (
            "s2a-non-local-fs-fails-closed-unknown",
            ["XF-LIV-02", "XF-LIV-05"],
            False,
            boot_t,
            boot_t - 3600.0,
        ),
        ("s2a-null-boot-time-unknown", ["XF-LIV-02", "XF-LIV-05"], True, None, boot_t - 3600.0),
        ("s2a-null-token-utc-unknown", ["XF-TOK-02", "XF-LIV-02", "XF-LIV-05"], True, boot_t, None),
    ]
    stage2a_earlier_boot_cases = [
        {
            "id": cid,
            "spec_ids": sids,
            "is_verified_local_fs": local_fs,
            "boot_time_utc": btime,
            "token_utc": tutc,
            "expected": proto._evaluate_earlier_boot(
                is_verified_local_fs=local_fs,
                boot_time_utc=btime,
                token_utc=tutc,
            ),
        }
        for cid, sids, local_fs, btime, tutc in stage2a_specs
    ]

    linux, mac, win = ["XF-LIV-04"], ["XF-LIV-07"], ["XF-LIV-07"]
    no_proof = ["XF-LIV-05", "XF-LIV-06"]
    # `(id, spec IDs, platform, state of the PID, its start time, recorded start time)`.
    stage2b_specs: list[
        tuple[
            str,
            list[str],
            proto._PlatformOS,
            Literal["alive", "dead", "unknown"],
            int | None,
            int | None,
        ]
    ] = [
        # Dead / unknown probe states.
        ("s2b-linux-probe-dead", ["XF-LIV-06"], "linux", "dead", None, 500),
        ("s2b-darwin-probe-dead", ["XF-LIV-06"], "darwin", "dead", None, 1_000_000),
        ("s2b-win32-probe-dead", ["XF-LIV-06"], "win32", "dead", None, 1_000_000),
        ("s2b-linux-probe-unknown", no_proof, "linux", "unknown", None, 500),
        # Linux counts exact clock ticks.
        ("s2b-linux-equal-verified", linux, "linux", "alive", 500, 500),
        ("s2b-linux-zero-equal-verified", linux, "linux", "alive", 0, 0),
        ("s2b-linux-older-recycled-dead", linux, "linux", "alive", 501, 500),
        ("s2b-linux-newer-future-unknown", [*linux, "XF-LIV-05"], "linux", "alive", 499, 500),
        ("s2b-linux-largest-recycled-dead", linux, "linux", "alive", 2**53 - 1, 2**53 - 2),
        # macOS and Windows compare milliseconds with a tolerance of 1 s.
        ("s2b-darwin-equal-verified", mac, "darwin", "alive", 1_000_000, 1_000_000),
        ("s2b-darwin-1000ms-earlier-verified", mac, "darwin", "alive", 1_000_000, 999_000),
        ("s2b-darwin-1000ms-later-verified", mac, "darwin", "alive", 1_000_000, 1_001_000),
        ("s2b-darwin-1001ms-earlier-dead", mac, "darwin", "alive", 1_000_000, 998_999),
        (
            "s2b-darwin-1001ms-later-unknown",
            [*mac, "XF-LIV-05"],
            "darwin",
            "alive",
            1_000_000,
            1_001_001,
        ),
        ("s2b-win32-1000ms-earlier-verified", win, "win32", "alive", 1_000_000, 999_000),
        ("s2b-win32-1001ms-earlier-dead", win, "win32", "alive", 1_000_000, 998_999),
        (
            "s2b-win32-1001ms-later-unknown",
            [*win, "XF-LIV-05"],
            "win32",
            "alive",
            1_000_000,
            1_001_001,
        ),
        # Alive but uninspectable (EPERM / hidepid=2 / ERROR_ACCESS_DENIED) -> unverified.
        ("s2b-linux-eperm-alive-unverified", no_proof, "linux", "alive", None, 500),
        ("s2b-darwin-eperm-alive-unverified", no_proof, "darwin", "alive", None, 1_000_000),
        ("s2b-win32-access-denied-unverified", no_proof, "win32", "alive", None, 1_000_000),
        ("s2b-linux-record-lacks-start-unverified", no_proof, "linux", "alive", 500, None),
        ("s2b-darwin-record-lacks-start-unverified", no_proof, "darwin", "alive", 500, None),
    ]
    stage2b_pid_probe_cases = [
        {
            "id": cid,
            "spec_ids": sids,
            "platform": plat,
            "state": state,
            "actual_start": actual,
            "expected_start": expected,
            "expected_verdict": proto._evaluate_pid_probe(
                plat, state, actual_start=actual, expected_start=expected
            ),
        }
        for cid, sids, plat, state, actual, expected in stage2b_specs
    ]

    return _envelope(
        "liveness_rule6",
        "Two-stage lazy pure Rule 6 liveness truth table: the local boot ID, Stage 1 scope/routing, Stage 2a earlier-boot 60s margin, and Stage 2b PID-reuse verdicts.",
        {
            "local_boot_id_cases": local_boot_id_cases,
            "stage1_scope_cases": stage1_scope_cases,
            "stage2a_earlier_boot_cases": stage2a_earlier_boot_cases,
            "stage2b_pid_probe_cases": stage2b_pid_probe_cases,
        },
    )


def build_all_vectors() -> dict[str, dict[str, Any]]:
    return {
        "tokens.json": _build_tokens_vectors(),
        "names_and_paths.json": _build_names_and_paths_vectors(),
        "owner_records.json": _build_owner_records_vectors(),
        "hmac_machine_id.json": _build_hmac_machine_id_vectors(),
        "proc_and_mountinfo.json": _build_proc_and_mountinfo_vectors(),
        "liveness_rule6.json": _build_liveness_rule6_vectors(),
    }


def _serialize(payload: dict[str, Any]) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=True) + "\n"


def input_sha256(case: dict[str, Any]) -> str:
    """Digest of everything in a case but its expectation and the requirements it cites."""
    given = {
        key: val
        for key, val in case.items()
        if key not in ("expected", "expected_verdict", "spec_ids")
    }
    return hashlib.sha256(json.dumps(given, sort_keys=True).encode("ascii")).hexdigest()


def check_goldens(vectors: dict[str, dict[str, Any]], goldens: list[dict[str, Any]]) -> list[str]:
    """
    Compare generated vectors with the hand-worked goldens. Every golden case must exist with
    exactly its input and expectation, and every spec ID that a vector cites needs at least one
    golden.
    """
    cases: dict[tuple[str, str], dict[str, Any]] = {}
    for filename, payload in vectors.items():
        for value in payload.values():
            if isinstance(value, list):
                for case in cast("list[dict[str, Any]]", value):
                    cases[filename, case["id"]] = case

    errors: list[str] = []
    golden_spec_ids: set[str] = set()
    for golden in goldens:
        key = (golden["file"], golden["case"])
        case = cases.get(key)
        if case is None:
            errors.append(f"GOLDEN: {key[0]} has no case {key[1]!r}")
            continue
        golden_spec_ids.update(case["spec_ids"])
        if (digest := input_sha256(case)) != golden["input_sha256"]:
            errors.append(
                f"GOLDEN: {key[1]}: the input is not the one that the expectation was worked out "
                f"for (input_sha256 is now {digest})"
            )
        generated = case["expected"] if "expected" in case else case["expected_verdict"]
        # Compare as JSON text: in Python, `True == 1 == 1.0`.
        want, got = (json.dumps(val, sort_keys=True) for val in (golden["expected"], generated))
        if want != got:
            errors.append(f"GOLDEN: {key[1]}: expected {want} ({golden['why']}), generated {got}")

    vector_spec_ids = {sid for case in cases.values() for sid in case["spec_ids"]}
    errors.extend(
        f"GOLDEN: no golden case for {sid}" for sid in sorted(vector_spec_ids - golden_spec_ids)
    )
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate or verify Tier 1 conformance JSON vectors from xflock._protocol."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify that committed vector files match generated output, without writing files.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=VECTORS_DIR,
        help="Directory for conformance vector JSON files.",
    )
    args = parser.parse_args(argv)

    vectors = build_all_vectors()
    out_dir: Path = args.output_dir

    goldens = json.loads(GOLDENS_PATH.read_text(encoding="utf-8"))["goldens"]
    golden_errors = check_goldens(vectors, goldens)
    if golden_errors:
        print("\n".join(golden_errors), file=sys.stderr)
        print(
            f"xflock._protocol disagrees with {GOLDENS_PATH.relative_to(REPO_ROOT).as_posix()}. "
            "Check both against docs/xflock-spec.md; no vector was written.",
            file=sys.stderr,
        )
        return 1

    if args.check:
        drifts: list[str] = []
        for filename, payload in sorted(vectors.items()):
            target = out_dir / filename
            expected_text = _serialize(payload)
            if not target.is_file():
                drifts.append(f"MISSING: {target}")
                continue
            actual_text = target.read_text(encoding="utf-8")
            if actual_text != expected_text:
                drifts.append(f"DRIFT: {target}")
        if out_dir.is_dir():
            expected_names = set(vectors)
            for extra in sorted(out_dir.glob("*.json")):
                if extra.name not in expected_names:
                    drifts.append(f"UNEXPECTED: {extra}")
        if drifts:
            for item in drifts:
                print(item, file=sys.stderr)
            print(
                "Run `python devtools/generate_vectors.py` to regenerate drifted Tier 1 vectors.",
                file=sys.stderr,
            )
            return 1
        print(
            f"OK: {len(vectors)} Tier 1 conformance vector files match xflock._protocol "
            f"and {len(goldens)} hand-worked goldens."
        )
        return 0

    out_dir.mkdir(parents=True, exist_ok=True)
    for filename, payload in sorted(vectors.items()):
        target = out_dir / filename
        target.write_text(_serialize(payload), encoding="utf-8")
        print(f"Wrote {target.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
