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
SOURCE_COMMIT_TAG = "xflock/v1.0"

_SAMPLE_TOKEN = "20261219T143012Z-481920-k8f2x9q1m0v7c3b5p4n"
_SAMPLE_TOKEN_MIN = "20261219T143012Z-000000-0"
_SAMPLE_TOKEN_MAX = "20261219T143012Z-999999-zzzzzzzzzzzzzzzzzzzzzzzz"
_UUID_A = "550e8400-e29b-41d4-a716-446655440000"
_UUID_A_UPPER = "550E8400-E29B-41D4-A716-446655440000"
_UUID_B = "661f9511-f3ac-52e5-b827-557766551111"
_MACHINE_A = "37c7ebc6409b69a8a2a7a1d716905d57"
_MACHINE_B = "187a414fec730e88463cc477533e4a54"
_INIT_PIDNS = "pid:[4026531836]"
_OTHER_PIDNS = "pid:[4026532200]"
_TIMENS_A = "time:[4026531834]"
_TIMENS_B = "time:[4026532201]"


# Limits and flags are written out here and never read from `proto`. An input computed from the
# reference would follow a wrong value there, and its expectation would still look right.
_MAX_OWNER_BYTES = 65_536
_MAX_POSIX_PID = 2_147_483_647
_MNT_LOCAL = 0x1000
_DRIVE_FIXED = 3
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
        "Strict xflock/v1.0 token grammar, UTC timestamp extraction, and protocol filename matching.",
        {
            "token_cases": token_cases,
            "filename_cases": filename_cases,
        },
    )


# `(id, input, working directory, expected)`. `expected` is the anchored path, or None for a path
# without a lock name. Written by hand: `_win_lock_path_cases` compares each one with the reference.
_WIN_LOCK_PATH_SPECS: tuple[tuple[str, str, str, str | None], ...] = (
    # Rooted: only the drive or share comes from the working directory.
    ("rooted-in-unc-dir", r"\app.lock", r"\\server\share\dir", r"\\server\share\app.lock"),
    ("rooted-nested-in-share", r"\sub\app.lock", r"\\server\share", r"\\server\share\sub\app.lock"),
    ("rooted-in-drive", r"\app.lock", r"C:\work", r"C:\app.lock"),
    ("rooted-slash-in-drive", "/app.lock", r"C:\work", r"C:\app.lock"),
    # A separator is not a drive, although `:` follows it.
    ("rooted-colon-dir", r"\:\app.lock", r"C:\work", r"C:\:\app.lock"),
    ("rooted-drive-like-dir", r"\d:\app.lock", r"C:\work", r"C:\d:\app.lock"),
    ("rooted-in-verbatim-drive", r"\app.lock", r"\\?\C:\work", r"\\?\C:\app.lock"),
    (
        "rooted-in-verbatim-unc-dir",
        r"\app.lock",
        r"\\?\UNC\server\share\dir",
        r"\\?\UNC\server\share\app.lock",
    ),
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
    # Only the start of a path can be a drive.
    ("relative-drive-like-dir", r"dir\c:\app.lock", r"C:\work", r"C:\work\dir\c:\app.lock"),
    ("relative-other-drive-like-dir", r".\d:\app.lock", r"C:\work", r"C:\work\d:\app.lock"),
    ("relative-dotdot-is-kept", r"..\app.lock", r"C:\work\x", r"C:\work\x\..\app.lock"),
    # Relative to the working directory of the same drive.
    ("drive-relative", "C:app.lock", r"C:\work", r"C:\work\app.lock"),
    ("drive-relative-nested", r"C:sub\app.lock", r"C:\work", r"C:\work\sub\app.lock"),
    ("drive-relative-drive-like-dir", r"C:c:\app.lock", r"C:\work", r"C:\work\c:\app.lock"),
    ("drive-relative-other-case", "c:app.lock", r"C:\work", r"C:\work\app.lock"),
    # Absolute: the working directory plays no part.
    ("absolute-drive", r"C:\app.lock", r"D:\work", r"C:\app.lock"),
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
    ("absolute-device-drive", r"\\.\C:\app.lock", r"C:\work", r"\\.\C:\app.lock"),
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
    ("invalid-dos-tail", r"C:\dir\CON.lock", r"C:\work", None),
    ("invalid-rooted-colon-name", r"\:app.lock", r"C:\work", None),
    ("invalid-rooted-slash-colon-name", "/:app.lock", r"C:\work", None),
    ("invalid-rooted-drive-like-name", r"\d:app.lock", r"C:\work", None),
    ("invalid-relative-drive-like-name", r"dir\c:app.lock", r"C:\work", None),
    ("invalid-relative-other-drive-like-name", r".\d:app.lock", r"C:\work", None),
    ("invalid-drive-relative-drive-like-name", "C:c:app.lock", r"C:\work", None),
    ("invalid-stream-name", r"C:\dir\x.lock::$INDEX_ALLOCATION", r"C:\work", None),
    ("invalid-device-name", r"C:\dir\NUL:", r"C:\work", None),
    ("invalid-drive-relative-dos-tail", "C:nul.lock", r"C:\work", None),
)

# `(id, input, working directory)` of paths that have a lock name, but on a drive that is not a letter.
_WIN_UNUSABLE_DRIVE_SPECS: tuple[tuple[str, str, str], ...] = (
    ("invalid-drive-digit", r"1:\app.lock", r"C:\work"),
    ("invalid-drive-digit-relative", "1:app.lock", r"C:\work"),
    ("invalid-drive-non-ascii", r"é:\app.lock", r"C:\work"),
    ("invalid-drive-colon", "::app.lock", r"C:\work"),
    ("relative-in-digit-drive", "app.lock", r"1:\work"),
    ("rooted-in-digit-drive", r"\app.lock", r"1:\work"),
)


# Ends of the case IDs in which XF-NAM-02 refuses the final name.
_WIN_NAM_02_SUFFIXES = ("dos-tail", "colon-name", "like-name", "stream-name", "device-name")


def _win_lock_path_cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    specs = [
        *((*spec, "no_lock_name") for spec in _WIN_LOCK_PATH_SPECS),
        *((*spec, None, "unusable_drive") for spec in _WIN_UNUSABLE_DRIVE_SPECS),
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
                "spec_ids": ["XF-NAM-02", "XF-NAM-04"]
                if name.endswith(_WIN_NAM_02_SUFFIXES)
                else ["XF-NAM-04"],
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
    raw_text_specs: list[tuple[str, list[str], str]] = [
        ("text-empty", ["XF-NAM-01"], ""),
        ("text-typical-ascii", ["XF-NAM-01"], "worker-01.example"),
        ("text-single-space", ["XF-NAM-01"], " "),
        ("text-255-ascii-max", ["XF-NAM-01"], "a" * 255),
        ("text-256-ascii-too-long", ["XF-NAM-01"], "a" * 256),
        ("text-255-2byte-utf8", ["XF-NAM-01"], "\u00e9" * 255),
        ("text-256-2byte-utf8-too-long", ["XF-NAM-01"], "\u00e9" * 256),
        # Non-BMP emoji: 255 code points = 1020 UTF-8 bytes = 510 UTF-16 code units -> VALID!
        ("text-255-nonbmp-emoji-valid", ["XF-NAM-01"], "\U0001f512" * 255),
        ("text-256-nonbmp-emoji-too-long", ["XF-NAM-01"], "\U0001f512" * 256),
        # C0 controls (U+0000..U+001F) and adjacent allowed U+0020.
        ("text-forbid-c0-nul", ["XF-NAM-01"], "a\x00b"),
        ("text-forbid-c0-soh", ["XF-NAM-01"], "a\x01b"),
        ("text-forbid-c0-tab", ["XF-NAM-01"], "a\tb"),
        ("text-forbid-c0-lf", ["XF-NAM-01"], "a\nb"),
        ("text-forbid-c0-cr", ["XF-NAM-01"], "a\rb"),
        ("text-forbid-c0-esc", ["XF-NAM-01"], "a\x1bb"),
        ("text-forbid-c0-us", ["XF-NAM-01"], "a\x1fb"),
        ("text-allow-tilde-007e", ["XF-NAM-01"], "a~b"),
        # DEL & C1 controls (U+007F..U+009F) and adjacent allowed U+00A0.
        ("text-forbid-del-007f", ["XF-NAM-01"], "a\x7fb"),
        ("text-forbid-c1-0080", ["XF-NAM-01"], "a\u0080b"),
        ("text-forbid-c1-nel-0085", ["XF-NAM-01"], "a\u0085b"),
        ("text-forbid-c1-009f", ["XF-NAM-01"], "a\u009fb"),
        ("text-allow-nbsp-00a0", ["XF-NAM-01"], "a\u00a0b"),
        # Bidi and line/paragraph separators.
        ("text-forbid-alm-061c", ["XF-NAM-01"], "a\u061cb"),
        ("text-forbid-lrm-200e", ["XF-NAM-01"], "a\u200eb"),
        ("text-forbid-rlm-200f", ["XF-NAM-01"], "a\u200fb"),
        ("text-forbid-ls-2028", ["XF-NAM-01"], "a\u2028b"),
        ("text-forbid-ps-2029", ["XF-NAM-01"], "a\u2029b"),
        ("text-forbid-lre-202a", ["XF-NAM-01"], "a\u202ab"),
        ("text-forbid-rle-202b", ["XF-NAM-01"], "a\u202bb"),
        ("text-forbid-pdf-202c", ["XF-NAM-01"], "a\u202cb"),
        ("text-forbid-lro-202d", ["XF-NAM-01"], "a\u202db"),
        ("text-forbid-rlo-202e", ["XF-NAM-01"], "a\u202eb"),
        ("text-forbid-lri-2066", ["XF-NAM-01"], "a\u2066b"),
        ("text-forbid-rli-2067", ["XF-NAM-01"], "a\u2067b"),
        ("text-forbid-fsi-2068", ["XF-NAM-01"], "a\u2068b"),
        ("text-forbid-pdi-2069", ["XF-NAM-01"], "a\u2069b"),
        # Adjacent non-banned characters proving exact fixed codepoint set (not Unicode Cf).
        ("text-allow-zwj-200d", ["XF-NAM-01"], "a\u200db"),
        ("text-allow-2027", ["XF-NAM-01"], "a\u2027b"),
        ("text-allow-nnbsp-202f", ["XF-NAM-01"], "a\u202fb"),
        ("text-allow-2065", ["XF-NAM-01"], "a\u2065b"),
        ("text-allow-206a", ["XF-NAM-01"], "a\u206ab"),
    ]

    text_field_cases: list[dict[str, Any]] = []
    for case_id, spec_ids, value in raw_text_specs:
        text_field_cases.append(
            {
                "id": case_id,
                "spec_ids": spec_ids,
                "input": value,
                "expected": {
                    "valid_non_empty": proto._is_text_field(value, allow_empty=False),
                    "valid_allow_empty": proto._is_text_field(value, allow_empty=True),
                },
            }
        )

    surrogate_codepoint_cases: list[dict[str, Any]] = []
    for case_id, cp in (
        ("surrogate-high-start-d800", 0xD800),
        ("surrogate-high-end-dbff", 0xDBFF),
        ("surrogate-low-start-dc00", 0xDC00),
        ("surrogate-low-end-dfff", 0xDFFF),
    ):
        s = f"a{chr(cp)}b"
        surrogate_codepoint_cases.append(
            {
                "id": case_id,
                "spec_ids": ["XF-NAM-01"],
                "codepoint": cp,
                "expected": {
                    "valid_non_empty": proto._is_text_field(s, allow_empty=False),
                    "valid_allow_empty": proto._is_text_field(s, allow_empty=True),
                    "valid_lock_name": proto._is_valid_lock_name(s),
                },
            }
        )

    raw_lock_name_specs: list[tuple[str, list[str], str]] = [
        # Valid names.
        ("name-valid-typical", ["XF-NAM-01"], "index.lock"),
        ("name-valid-leading-dot", ["XF-NAM-01"], ".hidden.lock"),
        ("name-valid-locktmp-without-leading-dot", ["XF-NAM-03"], "foo.locktmp"),
        ("name-valid-kelvin-without-leading-dot", ["XF-NAM-03"], "foo.loc\u212atmp"),
        ("name-valid-locktmp-prefix-extra-suffix", ["XF-NAM-03"], ".foo.locktmp.bak"),
        ("name-valid-double-dot-prefix", ["XF-NAM-01"], "..lock"),
        ("name-valid-internal-dots", ["XF-NAM-01"], "a..b"),
        ("name-valid-leading-space", ["XF-NAM-02"], " leading.lock"),
        ("name-valid-internal-space", ["XF-NAM-02"], "my index.lock"),
        ("name-valid-255-ascii", ["XF-NAM-01"], "x" * 255),
        ("name-valid-255-emoji", ["XF-NAM-01"], "\U0001f512" * 255),
        ("name-valid-com0-not-reserved", ["XF-NAM-02"], "COM0.lock"),
        ("name-valid-lpt0-not-reserved", ["XF-NAM-02"], "LPT0.lock"),
        ("name-valid-com10-not-reserved", ["XF-NAM-02"], "COM10.lock"),
        ("name-valid-lpt10-not-reserved", ["XF-NAM-02"], "LPT10.lock"),
        ("name-valid-console-not-reserved", ["XF-NAM-02"], "console.lock"),
        ("name-valid-nullable-not-reserved", ["XF-NAM-02"], "nullable.lock"),
        ("name-valid-con-hyphen-not-reserved", ["XF-NAM-02"], "con-1.lock"),
        # Dot / separator / forbidden text rejections.
        ("name-invalid-empty", ["XF-NAM-01"], ""),
        ("name-invalid-dot", ["XF-NAM-01"], "."),
        ("name-invalid-dotdot", ["XF-NAM-01"], ".."),
        ("name-invalid-slash", ["XF-NAM-01"], "a/b"),
        ("name-invalid-backslash", ["XF-NAM-01"], "a\\b"),
        ("name-invalid-256-ascii", ["XF-NAM-01"], "x" * 256),
        ("name-invalid-256-emoji", ["XF-NAM-01"], "\U0001f512" * 256),
        ("name-invalid-nul", ["XF-NAM-01"], "foo\x00.lock"),
        ("name-invalid-lf", ["XF-NAM-01"], "foo\n.lock"),
        ("name-invalid-rlo-bidi", ["XF-NAM-01"], "foo\u202e.lock"),
        ("name-invalid-ls-2028", ["XF-NAM-01"], "foo\u2028.lock"),
        # Trailing dot and space rejections.
        ("name-invalid-trailing-dot", ["XF-NAM-02"], "index."),
        ("name-invalid-trailing-double-dot", ["XF-NAM-02"], "index.."),
        ("name-invalid-trailing-space", ["XF-NAM-02"], "index "),
        ("name-invalid-trailing-dot-space", ["XF-NAM-02"], "index. "),
        ("name-invalid-trailing-space-dot", ["XF-NAM-02"], "index ."),
        # Characters reserved in Windows file names, alone and in the spellings of NTFS streams.
        ("name-valid-fullwidth-colon", ["XF-NAM-02"], "a\uff1ab.lock"),
        ("name-invalid-colon", ["XF-NAM-02"], "host:port.lock"),
        ("name-invalid-colon-first", ["XF-NAM-02"], ":x.lock"),
        ("name-invalid-colon-last", ["XF-NAM-02"], "x.lock:"),
        ("name-invalid-drive-like", ["XF-NAM-02"], "c:app.lock"),
        ("name-invalid-less-than", ["XF-NAM-02"], "a<b.lock"),
        ("name-invalid-greater-than", ["XF-NAM-02"], "a>b.lock"),
        ("name-invalid-quote", ["XF-NAM-02"], 'a"b.lock'),
        ("name-invalid-pipe", ["XF-NAM-02"], "a|b.lock"),
        ("name-invalid-question-mark", ["XF-NAM-02"], "a?b.lock"),
        ("name-invalid-asterisk", ["XF-NAM-02"], "a*b.lock"),
        ("name-invalid-stream", ["XF-NAM-02"], "x.lock:s"),
        ("name-invalid-stream-data", ["XF-NAM-02"], "x.lock::$DATA"),
        ("name-invalid-stream-directory", ["XF-NAM-02"], "x.lock::$INDEX_ALLOCATION"),
        ("name-invalid-stream-i30", ["XF-NAM-02"], "x.lock:$I30:$INDEX_ALLOCATION"),
        (
            "name-invalid-stream-of-locktmp",
            ["XF-NAM-02", "XF-NAM-03"],
            ".x.lock.locktmp::$INDEX_ALLOCATION",
        ),
        ("name-invalid-dos-nul-colon", ["XF-NAM-02"], "NUL:"),
        ("name-invalid-dos-con-stream", ["XF-NAM-02"], "CON:s"),
        ("name-invalid-dos-com1-colon", ["XF-NAM-02"], "COM1:x.lock"),
        # Windows DOS reserved names (all 22 bare + case/extension/spaced variants).
        ("name-invalid-dos-CON", ["XF-NAM-02"], "CON"),
        ("name-invalid-dos-PRN", ["XF-NAM-02"], "PRN"),
        ("name-invalid-dos-AUX", ["XF-NAM-02"], "AUX"),
        ("name-invalid-dos-NUL", ["XF-NAM-02"], "NUL"),
        *[(f"name-invalid-dos-COM{i}", ["XF-NAM-02"], f"COM{i}") for i in range(1, 10)],
        *[(f"name-invalid-dos-LPT{i}", ["XF-NAM-02"], f"LPT{i}") for i in range(1, 10)],
        ("name-invalid-dos-lower-nul", ["XF-NAM-02"], "nul"),
        ("name-invalid-dos-mixed-CoN", ["XF-NAM-02"], "CoN"),
        ("name-invalid-dos-nul-ext", ["XF-NAM-02"], "nul.lock"),
        ("name-invalid-dos-con-ext", ["XF-NAM-02"], "CON.txt"),
        ("name-invalid-dos-com5-ext", ["XF-NAM-02"], "com5.lock"),
        ("name-invalid-dos-lpt3-multi-ext", ["XF-NAM-02"], "lpt3.tar.gz"),
        ("name-invalid-dos-con-space-ext", ["XF-NAM-02"], "CON .lock"),
        ("name-invalid-dos-nul-multi-space-ext", ["XF-NAM-02"], "nul   .lock"),
        ("name-invalid-dos-aux-space-ext", ["XF-NAM-02"], "AUX  .lock"),
        ("name-invalid-dos-com9-space-ext", ["XF-NAM-02"], "com9 .lock"),
        # Reserved .<name>.locktmp pattern (ASCII case-fold + U+212A KELVIN SIGN).
        ("name-invalid-locktmp-lower", ["XF-NAM-03"], ".foo.locktmp"),
        ("name-invalid-locktmp-upper", ["XF-NAM-03"], ".foo.LOCKTMP"),
        ("name-invalid-locktmp-mixed", ["XF-NAM-03"], ".foo.LockTmp"),
        ("name-invalid-locktmp-bare", ["XF-NAM-03"], ".locktmp"),
        ("name-invalid-locktmp-bare-upper", ["XF-NAM-03"], ".LOCKTMP"),
        ("name-invalid-locktmp-kelvin-lower", ["XF-NAM-03"], ".foo.loc\u212atmp"),
        ("name-invalid-locktmp-kelvin-upper", ["XF-NAM-03"], ".foo.LOC\u212aTMP"),
        ("name-invalid-locktmp-bare-kelvin", ["XF-NAM-03"], ".loc\u212atmp"),
        ("name-invalid-locktmp-kelvin-name-and-suffix", ["XF-NAM-03"], ".\u212a.loc\u212atmp"),
    ]

    lock_name_cases: list[dict[str, Any]] = []
    for case_id, spec_ids, name in raw_lock_name_specs:
        lock_name_cases.append(
            {
                "id": case_id,
                "spec_ids": spec_ids,
                "input": name,
                "expected": {
                    "valid": proto._is_valid_lock_name(name),
                },
            }
        )

    raw_lock_path_specs: list[tuple[str, list[str], str]] = [
        ("path-valid-abs", ["XF-NAM-04"], "/tmp/app.lock"),
        ("path-valid-abs-trailing-slash", ["XF-NAM-04"], "/tmp/nested/app.lock/"),
        ("path-valid-relative-simple", ["XF-NAM-04"], "app.lock"),
        ("path-valid-relative-nested", ["XF-NAM-04"], "nested/app.lock"),
        ("path-invalid-empty", ["XF-NAM-04"], ""),
        ("path-invalid-root", ["XF-NAM-04"], "/"),
        ("path-invalid-multi-slash", ["XF-NAM-04"], "///"),
        ("path-invalid-dot", ["XF-NAM-04"], "."),
        ("path-invalid-dotdot", ["XF-NAM-04"], ".."),
        ("path-invalid-trailing-dot-component", ["XF-NAM-04"], "/tmp/."),
        ("path-invalid-trailing-dotdot-component", ["XF-NAM-04"], "/tmp/.."),
        ("path-invalid-trailing-dot-slash", ["XF-NAM-04"], "/tmp/./"),
        ("path-invalid-trailing-dotdot-slash", ["XF-NAM-04"], "dir/../"),
        ("path-invalid-dos-tail", ["XF-NAM-02", "XF-NAM-04"], "/tmp/CON.lock"),
        ("path-invalid-colon-tail", ["XF-NAM-02", "XF-NAM-04"], "/srv/host:port.lock"),
        ("path-valid-colon-in-parent", ["XF-NAM-02", "XF-NAM-04"], "/srv/host:port/app.lock"),
        ("path-invalid-locktmp-tail", ["XF-NAM-03", "XF-NAM-04"], "/tmp/.x.locktmp"),
        ("path-invalid-trailing-dot-name", ["XF-NAM-02", "XF-NAM-04"], "/tmp/foo."),
        ("path-invalid-trailing-space-name", ["XF-NAM-02", "XF-NAM-04"], "/tmp/foo "),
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

    return _envelope(
        "names_and_paths",
        "Bounded text grammar (255 code points, fixed forbidden codepoint set), cross-platform lock name rules, and raw path validation.",
        {
            "text_field_cases": text_field_cases,
            "surrogate_codepoint_cases": surrogate_codepoint_cases,
            "lock_name_cases": lock_name_cases,
            "lock_path_cases": lock_path_cases,
            "win_lock_path_cases": _win_lock_path_cases(),
        },
    )


def _eval_owner_record_bytes(raw: bytes, *, filename_token: str | None) -> dict[str, Any]:
    info, detail = proto._parse_owner_record_with_detail(raw, filename_token=filename_token)
    if info is None:
        return {
            "valid": False,
            "unsupported_format": detail.startswith(proto._UNSUPPORTED_FORMAT_DETAIL),
        }
    owner = cast("dict[str, object]", info["owner"])
    raw_ticks = owner["start_ticks"]
    assert raw_ticks is None or isinstance(raw_ticks, int)
    return {
        "valid": True,
        "format": info["format"],
        "token": info["token"],
        "owner": {
            "host": owner["host"],
            "pid": owner["pid"],
            "machine_id": owner["machine_id"],
            "boot_id": owner["boot_id"],
            "pidns": owner["pidns"],
            "timens": owner["timens"],
            "start_ticks_str": str(raw_ticks) if raw_ticks is not None else None,
            "create_time": owner["create_time"],
        },
    }


def _make_record_json(
    *,
    fmt: str = '"xflock/v1.0"',
    token: str = f'"{_SAMPLE_TOKEN}"',
    owner_body: str = (
        f'"host":"worker-01.example","pid":12345,'
        f'"machine_id":"{_MACHINE_A}","boot_id":"{_UUID_A}",'
        f'"pidns":"{_INIT_PIDNS}","timens":"{_TIMENS_A}",'
        f'"start_ticks":987654,"create_time":1766154600.125'
    ),
    extra_top: str = ',"lock_name":"index.lock"',
) -> str:
    return f'{{"format":{fmt},"token":{token}{extra_top},"owner":{{{owner_body}}}}}'


def _make_ext_record_json(ext: str) -> str:
    """A valid record with the JSON text `ext` under an unknown key."""
    return _make_record_json(fmt='"xflock/v1.1"', extra_top=f',"ext":{ext}')


def _duplicate_name_specs() -> list[tuple[str, list[str], str]]:
    """`(case_id, spec_ids, raw_utf8)`. An escape such as `\\ud800` is part of the JSON text."""
    owner = '"host":"worker-01","pid":42'
    jsn, ext = ["XF-JSN-01"], ["XF-JSN-01", "XF-JSN-02"]
    return [
        (
            "rec-invalid-dup-top-level-key",
            jsn,
            _make_record_json(extra_top=f',"token":"{_SAMPLE_TOKEN}"'),
        ),
        (
            "rec-invalid-dup-format-v2-then-v1",
            jsn,
            _make_record_json(fmt='"xflock/v2.0","format":"xflock/v1.0"'),
        ),
        (
            "rec-invalid-dup-key-in-owner",
            jsn,
            _make_record_json(owner_body=f'{owner},"pid":43'),
        ),
        (
            "rec-invalid-dup-key-escaped-equal",
            jsn,
            _make_record_json(owner_body=owner + r',"p\u0069d":43'),
        ),
        ("rec-invalid-dup-key-in-unknown-object", ext, _make_ext_record_json('{"a":1,"a":2}')),
        ("rec-invalid-dup-key-in-array-element", ext, _make_ext_record_json('[{"a":1,"a":2}]')),
        (
            "rec-invalid-dup-key-unpaired-surrogate",
            ext,
            _make_ext_record_json(r'{"\ud800":1,"\ud800":2}'),
        ),
        (
            "rec-invalid-dup-key-escaped-surrogate-pair",
            ext,
            _make_ext_record_json('{"\U0001f600":1,' + r'"\ud83d\ude00":2}'),
        ),
        (
            "rec-invalid-dup-key-hides-depth-129",
            ext,
            _make_ext_record_json("[" * 128 + "]" * 128 + ',"ext":0'),
        ),
        (
            "rec-valid-distinct-unpaired-surrogate-keys",
            ext,
            _make_ext_record_json(r'{"\ud800":1,"\ud801":2}'),
        ),
        (
            "rec-valid-keys-differ-only-by-normalization",
            ext,
            _make_ext_record_json(r'{"\u00e9":1,"e\u0301":2}'),
        ),
    ]


def _build_owner_records_vectors() -> dict[str, Any]:
    # Each spec: (id, spec_ids, filename_token, raw_utf8_or_none, raw_hex_or_none, pad_trailing_spaces)
    # Note: start_ticks in expected output is serialized as `start_ticks_str` (decimal string or null)
    # so JavaScript JSON.parse loading this vector file never corrupts u64 integers > 2^53 - 1.
    size_base_json = _make_record_json()
    exact_max_pad = _MAX_OWNER_BYTES - len(size_base_json.encode("utf-8"))

    raw_specs: list[tuple[str, list[str], str | None, str | None, str | None, int]] = [
        # Valid v1.0 / v1.x records.
        (
            "rec-valid-v1.0-full",
            ["XF-JSN-01", "XF-JSN-02", "XF-JSN-03", "XF-JSN-06"],
            _SAMPLE_TOKEN,
            _make_record_json(),
            None,
            0,
        ),
        (
            "rec-valid-v1.1-unknown-keys",
            ["XF-JSN-02", "XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(
                fmt='"xflock/v1.1"',
                extra_top=',"lock_name":"index.lock","future_top":{"nested":[1,true,null,"ok"]}',
                owner_body=(
                    f'"host":"worker-01.example","pid":42,"machine_id":"{_MACHINE_A}",'
                    f'"future_owner_key":[1,2,3],"future_owner_obj":{{"a":"b"}}'
                ),
            ),
            None,
            0,
        ),
        (
            "rec-valid-v1.999999999-max-minor",
            ["XF-JSN-02"],
            _SAMPLE_TOKEN,
            _make_record_json(fmt='"xflock/v1.999999999"'),
            None,
            0,
        ),
        (
            "rec-valid-minimal-omitted-optionals",
            ["XF-JSN-03", "XF-JSN-06"],
            _SAMPLE_TOKEN,
            _make_record_json(extra_top="", owner_body='"host":"worker-01","pid":1'),
            None,
            0,
        ),
        (
            "rec-valid-macos-win-null-ticks-with-create-time",
            ["XF-JSN-03", "XF-JSN-04"],
            _SAMPLE_TOKEN,
            _make_record_json(
                owner_body=(
                    f'"host":"mac-mini","pid":501,"machine_id":"{_MACHINE_B}",'
                    f'"boot_id":"{_UUID_A}","pidns":null,"timens":null,'
                    f'"start_ticks":null,"create_time":1766154600.5'
                )
            ),
            None,
            0,
        ),
        (
            "rec-valid-informational-lock-name-mismatched",
            ["XF-JSN-06"],
            _SAMPLE_TOKEN,
            _make_record_json(extra_top=',"lock_name":"COMPLETELY-DIFFERENT.LOCK"'),
            None,
            0,
        ),
        (
            "rec-valid-informational-lock-name-non-string",
            ["XF-JSN-06"],
            _SAMPLE_TOKEN,
            _make_record_json(extra_top=',"lock_name":12345'),
            None,
            0,
        ),
        (
            "rec-valid-no-filename-token-check",
            ["XF-JSN-06"],
            None,
            _make_record_json(),
            None,
            0,
        ),
        # Exact 64 KiB boundary vs 64 KiB + 1 byte.
        (
            "rec-valid-exact-65536-bytes",
            ["XF-JSN-01"],
            _SAMPLE_TOKEN,
            size_base_json,
            None,
            exact_max_pad,
        ),
        (
            "rec-invalid-65537-bytes-oversized",
            ["XF-JSN-01"],
            _SAMPLE_TOKEN,
            size_base_json,
            None,
            exact_max_pad + 1,
        ),
        # Strict RFC 8259: NaN / Infinity / -Infinity rejected everywhere including unknown v1.1 keys.
        (
            "rec-invalid-rfc8259-nan-create-time",
            ["XF-JSN-01", "XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1,"create_time":NaN'),
            None,
            0,
        ),
        (
            "rec-invalid-rfc8259-inf-create-time",
            ["XF-JSN-01", "XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1,"create_time":Infinity'),
            None,
            0,
        ),
        (
            "rec-invalid-rfc8259-neginf-create-time",
            ["XF-JSN-01", "XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1,"create_time":-Infinity'),
            None,
            0,
        ),
        (
            "rec-invalid-rfc8259-nan-in-v1.1-unknown-top",
            ["XF-JSN-01", "XF-JSN-02"],
            _SAMPLE_TOKEN,
            _make_record_json(fmt='"xflock/v1.1"', extra_top=',"unknown_ext":NaN'),
            None,
            0,
        ),
        (
            "rec-invalid-rfc8259-inf-in-v1.1-unknown-owner",
            ["XF-JSN-01", "XF-JSN-02"],
            _SAMPLE_TOKEN,
            _make_record_json(
                fmt='"xflock/v1.1"',
                owner_body='"host":"h","pid":1,"unknown_owner_ext":Infinity',
            ),
            None,
            0,
        ),
        (
            "rec-invalid-rfc8259-neginf-in-v1.1-nested",
            ["XF-JSN-01", "XF-JSN-02"],
            _SAMPLE_TOKEN,
            _make_record_json(fmt='"xflock/v1.1"', extra_top=',"nested":[1,{"x":-Infinity}]'),
            None,
            0,
        ),
        # Invalid UTF-8 / BOM / malformed JSON / non-object JSON.
        ("rec-invalid-utf8-ff-fe", ["XF-JSN-01"], _SAMPLE_TOKEN, None, "7b22fffe227d", 0),
        (
            "rec-invalid-utf8-truncated-seq",
            ["XF-JSN-01"],
            _SAMPLE_TOKEN,
            None,
            "7b2261223a22c3227d",
            0,
        ),
        # Otherwise valid: a decoder that replaces or skips bad bytes would accept it.
        (
            "rec-invalid-utf8-in-lock-name",
            ["XF-JSN-01"],
            _SAMPLE_TOKEN,
            None,
            _make_record_json().encode("utf-8").replace(b"index.lock", b"index\xff.lock").hex(),
            0,
        ),
        (
            "rec-invalid-utf8-bom-prefix",
            ["XF-JSN-01"],
            _SAMPLE_TOKEN,
            None,
            ("efbbbf" + _make_record_json().encode("utf-8").hex()),
            0,
        ),
        ("rec-invalid-empty-bytes", ["XF-JSN-01"], _SAMPLE_TOKEN, "", None, 0),
        (
            "rec-invalid-malformed-json",
            ["XF-JSN-01"],
            _SAMPLE_TOKEN,
            '{"format": "xflock/v1.0",',
            None,
            0,
        ),
        ("rec-invalid-non-object-array", ["XF-JSN-01"], _SAMPLE_TOKEN, "[]", None, 0),
        ("rec-invalid-non-object-string", ["XF-JSN-01"], _SAMPLE_TOKEN, '"xflock/v1.0"', None, 0),
        ("rec-invalid-non-object-number", ["XF-JSN-01"], _SAMPLE_TOKEN, "123", None, 0),
        ("rec-invalid-non-object-null", ["XF-JSN-01"], _SAMPLE_TOKEN, "null", None, 0),
        ("rec-invalid-non-object-bool", ["XF-JSN-01"], _SAMPLE_TOKEN, "true", None, 0),
        # Duplicate member names, at any depth and after resolving escapes. A reader that keeps
        # one of the two values would accept each invalid record here.
        *(
            (case_id, spec_ids, _SAMPLE_TOKEN, raw, None, 0)
            for case_id, spec_ids, raw in _duplicate_name_specs()
        ),
        # Portable XF-JSN-01 reader budget: depth <= 128 accepted, depth 129 rejected,
        # and arbitrary-length RFC 8259 integers in ignored unknown fields accepted.
        (
            "rec-valid-v1.1-depth-128-arrays",
            ["XF-JSN-01", "XF-JSN-02"],
            _SAMPLE_TOKEN,
            _make_record_json(
                fmt='"xflock/v1.1"',
                extra_top=',"ext":' + ("[" * 127) + "1" + ("]" * 127),
            ),
            None,
            0,
        ),
        (
            "rec-invalid-v1.1-depth-129-arrays",
            ["XF-JSN-01", "XF-JSN-02"],
            _SAMPLE_TOKEN,
            _make_record_json(
                fmt='"xflock/v1.1"',
                extra_top=',"ext":' + ("[" * 128) + "1" + ("]" * 128),
            ),
            None,
            0,
        ),
        (
            "rec-valid-depth-128-objects",
            ["XF-JSN-01", "XF-JSN-02"],
            _SAMPLE_TOKEN,
            _make_ext_record_json(('{"a":' * 127) + "1" + ("}" * 127)),
            None,
            0,
        ),
        (
            "rec-invalid-depth-129-objects",
            ["XF-JSN-01", "XF-JSN-02"],
            _SAMPLE_TOKEN,
            _make_ext_record_json(('{"a":' * 128) + "1" + ("}" * 128)),
            None,
            0,
        ),
        (
            "rec-valid-v1.1-unknown-4301-digit-int",
            ["XF-JSN-01", "XF-JSN-02"],
            _SAMPLE_TOKEN,
            _make_record_json(
                fmt='"xflock/v1.1"',
                extra_top=',"big":' + ("9" * 4301),
            ),
            None,
            0,
        ),
        # Format version rejections.
        (
            "rec-invalid-format-v2.0",
            ["XF-JSN-02"],
            _SAMPLE_TOKEN,
            _make_record_json(fmt='"xflock/v2.0"'),
            None,
            0,
        ),
        (
            "rec-invalid-format-v0.1",
            ["XF-JSN-02"],
            _SAMPLE_TOKEN,
            _make_record_json(fmt='"xflock/v0.1"'),
            None,
            0,
        ),
        (
            "rec-invalid-format-v01.0-leading-zero",
            ["XF-JSN-02"],
            _SAMPLE_TOKEN,
            _make_record_json(fmt='"xflock/v01.0"'),
            None,
            0,
        ),
        (
            "rec-invalid-format-three-parts",
            ["XF-JSN-02"],
            _SAMPLE_TOKEN,
            _make_record_json(fmt='"xflock/v1.0.0"'),
            None,
            0,
        ),
        (
            "rec-invalid-format-5000-digit-major",
            ["XF-JSN-02"],
            _SAMPLE_TOKEN,
            _make_record_json(fmt=f'"xflock/v{"9" * 5000}.0"'),
            None,
            0,
        ),
        (
            "rec-invalid-format-5000-digit-minor",
            ["XF-JSN-02"],
            _SAMPLE_TOKEN,
            _make_record_json(fmt=f'"xflock/v1.{"9" * 5000}"'),
            None,
            0,
        ),
        (
            "rec-invalid-format-empty",
            ["XF-JSN-02"],
            _SAMPLE_TOKEN,
            _make_record_json(fmt='""'),
            None,
            0,
        ),
        (
            "rec-invalid-format-null",
            ["XF-JSN-02"],
            _SAMPLE_TOKEN,
            _make_record_json(fmt="null"),
            None,
            0,
        ),
        (
            "rec-invalid-format-missing",
            ["XF-JSN-02"],
            _SAMPLE_TOKEN,
            f'{{"token":"{_SAMPLE_TOKEN}","owner":{{"host":"h","pid":1}}}}',
            None,
            0,
        ),
        # Token validation & filename mismatch.
        (
            "rec-invalid-token-mismatch",
            ["XF-JSN-06"],
            _SAMPLE_TOKEN_MIN,
            _make_record_json(),
            None,
            0,
        ),
        (
            "rec-invalid-token-bad-grammar",
            ["XF-TOK-01", "XF-JSN-06"],
            None,
            _make_record_json(token='"not-a-valid-token"'),
            None,
            0,
        ),
        (
            "rec-invalid-token-non-string",
            ["XF-JSN-06"],
            None,
            _make_record_json(token="12345"),
            None,
            0,
        ),
        # pid bounds & strict integer typing.
        (
            "rec-valid-pid-min-1",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1'),
            None,
            0,
        ),
        (
            "rec-valid-pid-posix-max",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":2147483647'),
            None,
            0,
        ),
        (
            "rec-valid-pid-u32-max",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":4294967295'),
            None,
            0,
        ),
        (
            "rec-invalid-pid-0",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":0'),
            None,
            0,
        ),
        (
            "rec-invalid-pid-neg1",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":-1'),
            None,
            0,
        ),
        (
            "rec-invalid-pid-u32-overflow",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":4294967296'),
            None,
            0,
        ),
        (
            "rec-invalid-pid-bool-true",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":true'),
            None,
            0,
        ),
        (
            "rec-invalid-pid-bool-false",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":false'),
            None,
            0,
        ),
        (
            "rec-invalid-pid-float-1.0",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1.0'),
            None,
            0,
        ),
        (
            "rec-invalid-pid-exp-1e2",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1e2'),
            None,
            0,
        ),
        (
            "rec-invalid-pid-string",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":"1"'),
            None,
            0,
        ),
        # start_ticks bounds (including >2^53 - 1 and exact u64::MAX!) & strict integer typing.
        (
            "rec-valid-ticks-0",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1,"start_ticks":0'),
            None,
            0,
        ),
        (
            "rec-valid-ticks-2pow53-plus-1",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1,"start_ticks":9007199254740993'),
            None,
            0,
        ),
        (
            "rec-valid-ticks-u64-max",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1,"start_ticks":18446744073709551615'),
            None,
            0,
        ),
        (
            "rec-invalid-ticks-neg1",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1,"start_ticks":-1'),
            None,
            0,
        ),
        (
            "rec-invalid-ticks-u64-overflow",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1,"start_ticks":18446744073709551616'),
            None,
            0,
        ),
        (
            "rec-invalid-ticks-bool-true",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1,"start_ticks":true'),
            None,
            0,
        ),
        (
            "rec-invalid-ticks-bool-false",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1,"start_ticks":false'),
            None,
            0,
        ),
        (
            "rec-invalid-ticks-float-1.0",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1,"start_ticks":1.0'),
            None,
            0,
        ),
        (
            "rec-invalid-ticks-exp-1e5",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1,"start_ticks":1e5'),
            None,
            0,
        ),
        (
            "rec-invalid-ticks-string",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1,"start_ticks":"42"'),
            None,
            0,
        ),
        # create_time bounds & strict numeric typing.
        (
            "rec-valid-create-time-small-pos",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1,"create_time":0.001'),
            None,
            0,
        ),
        (
            "rec-valid-create-time-int",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1,"create_time":1700000000'),
            None,
            0,
        ),
        (
            "rec-valid-create-time-null",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1,"create_time":null'),
            None,
            0,
        ),
        (
            "rec-invalid-create-time-0",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1,"create_time":0'),
            None,
            0,
        ),
        (
            "rec-invalid-create-time-neg1",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1,"create_time":-1'),
            None,
            0,
        ),
        (
            "rec-invalid-create-time-bool-true",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1,"create_time":true'),
            None,
            0,
        ),
        (
            "rec-invalid-create-time-huge-overflow",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body=f'"host":"h","pid":1,"create_time":1{"0" * 400}'),
            None,
            0,
        ),
        (
            "rec-invalid-create-time-string",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1,"create_time":"1700000000"'),
            None,
            0,
        ),
        # host and optional text field checks.
        (
            "rec-invalid-owner-missing",
            ["XF-JSN-06"],
            _SAMPLE_TOKEN,
            f'{{"format":"xflock/v1.0","token":"{_SAMPLE_TOKEN}"}}',
            None,
            0,
        ),
        (
            "rec-invalid-owner-non-object",
            ["XF-JSN-06"],
            _SAMPLE_TOKEN,
            f'{{"format":"xflock/v1.0","token":"{_SAMPLE_TOKEN}","owner":[]}}',
            None,
            0,
        ),
        (
            "rec-invalid-host-missing",
            ["XF-JSN-03", "XF-JSN-07"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"pid":1'),
            None,
            0,
        ),
        (
            "rec-invalid-host-empty",
            ["XF-JSN-03", "XF-JSN-07"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"","pid":1'),
            None,
            0,
        ),
        (
            "rec-invalid-host-control-char",
            ["XF-NAM-01", "XF-JSN-07"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"bad\\nhost","pid":1'),
            None,
            0,
        ),
        (
            "rec-invalid-host-bidi-rlo",
            ["XF-NAM-01", "XF-JSN-07"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"bad\\u202ehost","pid":1'),
            None,
            0,
        ),
        (
            "rec-invalid-host-lone-surrogate",
            ["XF-NAM-01", "XF-JSN-07"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"bad\\ud800host","pid":1'),
            None,
            0,
        ),
        (
            "rec-invalid-host-256-chars",
            ["XF-NAM-01", "XF-JSN-07"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body=f'"host":"{"h" * 256}","pid":1'),
            None,
            0,
        ),
        (
            "rec-invalid-optional-machine-id-empty",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1,"machine_id":""'),
            None,
            0,
        ),
        (
            "rec-invalid-optional-boot-id-int",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1,"boot_id":123'),
            None,
            0,
        ),
        (
            "rec-invalid-optional-pidns-control",
            ["XF-JSN-03", "XF-NAM-01"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1,"pidns":"pid:[1]\\u0000"'),
            None,
            0,
        ),
        (
            "rec-invalid-optional-timens-empty",
            ["XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1,"timens":""'),
            None,
            0,
        ),
        (
            "rec-invalid-create-time-overflow-1e400",
            ["XF-JSN-01", "XF-JSN-03"],
            _SAMPLE_TOKEN,
            _make_record_json(owner_body='"host":"h","pid":1,"create_time":1e400'),
            None,
            0,
        ),
        (
            "rec-invalid-format-trailing-newline",
            ["XF-JSN-02"],
            _SAMPLE_TOKEN,
            _make_record_json(fmt="xflock/v1.0\\n"),
            None,
            0,
        ),
    ]

    cases: list[dict[str, Any]] = []
    for case_id, spec_ids, filename_token, raw_utf8, raw_hex, pad_spaces in raw_specs:
        if raw_utf8 is not None:
            raw_bytes = raw_utf8.encode("utf-8") + (b" " * pad_spaces)
        else:
            assert raw_hex is not None
            raw_bytes = bytes.fromhex(raw_hex)
        entry: dict[str, Any] = {
            "id": case_id,
            "spec_ids": spec_ids,
            "filename_token": filename_token,
        }
        if raw_utf8 is not None:
            entry["raw_utf8"] = raw_utf8
            if pad_spaces:
                entry["pad_trailing_spaces"] = pad_spaces
        else:
            entry["raw_hex"] = raw_hex
        entry["expected"] = _eval_owner_record_bytes(raw_bytes, filename_token=filename_token)
        cases.append(entry)

    return _envelope(
        "owner_records",
        "Strict RFC 8259 UTF-8 JSON owner record parsing, 64 KiB cap, v1.x/v2.x versioning, exact integer bounds (>2^53-1 and u64), and schema validation.",
        {
            "max_owner_bytes": _MAX_OWNER_BYTES,
            "cases": cases,
        },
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
        # The grammar of `<seconds>` in a `boot:<seconds>` value: `0|[1-9][0-9]{0,14}`.
        ("btime-space-and-tab-separators", ["XF-LIV-01"], "btime \t1700000000 \t\n"),
        ("btime-15-digits", ["XF-LIV-01"], "btime 999999999999999\n"),
        ("btime-16-digits", ["XF-LIV-01"], "btime 1000000000000000\n"),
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

    proc_stat_specs: list[tuple[str, list[str], str, int, int | None]] = [
        (
            "stat-running-normal",
            ["XF-LIV-04", "XF-LIV-06"],
            _make_proc_stat(1234, "python3", "S", "1", "12345"),
            100,
            1700000000,
        ),
        (
            "stat-comm-spaces-and-nested-parens",
            ["XF-LIV-04", "XF-LIV-06"],
            _make_proc_stat(42, "my (app) v2) final", "R", "4", "500"),
            100,
            1700000000,
        ),
        (
            "stat-comm-with-cr",
            ["XF-LIV-06"],
            _make_proc_stat(42, "evil\rname", "S", "1", "250"),
            100,
            1700000000,
        ),
        (
            "stat-dead-state-X",
            ["XF-LIV-06"],
            _make_proc_stat(42, "proc", "X", "1", "100"),
            100,
            1700000000,
        ),
        (
            "stat-dead-state-x",
            ["XF-LIV-06"],
            _make_proc_stat(42, "proc", "x", "1", "100"),
            100,
            1700000000,
        ),
        (
            "stat-zombie-single-thread-dead",
            ["XF-LIV-04", "XF-LIV-06"],
            _make_proc_stat(42, "proc", "Z", "1", "100"),
            100,
            1700000000,
        ),
        (
            "stat-zombie-zero-threads-dead",
            ["XF-LIV-04", "XF-LIV-06"],
            _make_proc_stat(42, "proc", "Z", "0", "100"),
            100,
            1700000000,
        ),
        (
            "stat-zombie-multi-thread-alive",
            ["XF-LIV-04", "XF-LIV-06"],
            _make_proc_stat(42, "proc", "Z", "2", "100"),
            100,
            1700000000,
        ),
        (
            "stat-zombie-malformed-threads",
            ["XF-LIV-04", "XF-LIV-05"],
            _make_proc_stat(42, "proc", "Z", "bad", "100"),
            100,
            1700000000,
        ),
        (
            "stat-clk-tck-zero-no-create-time",
            ["XF-LIV-04"],
            _make_proc_stat(42, "proc", "S", "1", "12345"),
            0,
            1700000000,
        ),
        (
            "stat-btime-none-no-create-time",
            ["XF-LIV-04"],
            _make_proc_stat(42, "proc", "S", "1", "12345"),
            100,
            None,
        ),
        (
            "stat-ticks-above-2pow53",
            ["XF-JSN-03", "XF-LIV-04"],
            _make_proc_stat(42, "proc", "S", "1", "9007199254740993"),
            100,
            None,
        ),
        (
            "stat-ticks-above-2pow53-with-create-time",
            ["XF-LIV-04"],
            _make_proc_stat(42, "proc", "S", "1", "9007199254740993"),
            100,
            1700000000,
        ),
        (
            "stat-ticks-u64-max",
            ["XF-JSN-03", "XF-LIV-04"],
            _make_proc_stat(42, "proc", "S", "1", "18446744073709551615"),
            100,
            None,
        ),
        (
            "stat-ticks-above-u64-max",
            ["XF-JSN-03", "XF-LIV-04"],
            _make_proc_stat(42, "proc", "S", "1", "18446744073709551616"),
            100,
            None,
        ),
        *(
            (
                f"stat-ticks-{cid}",
                ["XF-LIV-04"],
                _make_proc_stat(42, "proc", "S", "1", ticks),
                100,
                1700000000,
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
                100,
                1700000000,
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
            100,
            1700000000,
        ),
        (
            "stat-no-separator-after-comm",
            ["XF-LIV-04"],
            _make_proc_stat(42, "proc", "S", "1", "500").replace(") S", ")S"),
            100,
            1700000000,
        ),
        *(
            (
                f"stat-{cid}-is-not-a-separator",
                ["XF-LIV-05"],
                # 20 fields if `other` separates two of them, else 19.
                f"42 (proc) S {'0 ' * 17}1{other}500",
                100,
                1700000000,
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
        ("stat-missing-rparen", ["XF-LIV-05"], "42 (broken S 1 2 3", 100, 1700000000),
        ("stat-too-few-fields", ["XF-LIV-05"], "42 (proc) S 1 2 3\n", 100, 1700000000),
        (
            "stat-malformed-ticks",
            ["XF-LIV-05"],
            _make_proc_stat(42, "proc", "S", "1", "notint"),
            100,
            1700000000,
        ),
    ]
    proc_stat_cases: list[dict[str, Any]] = []
    for cid, sids, raw, clk_tck, btime in proc_stat_specs:
        parsed = proto._parse_linux_proc_stat(raw, clk_tck=clk_tck, boot_time_s=btime)
        exp: dict[str, Any] | None
        if parsed is None:
            exp = None
        else:
            alive, ct, ticks = parsed
            exp = {
                "alive": alive,
                "create_time": ct,
                "start_ticks_str": str(ticks) if ticks is not None else None,
            }
        proc_stat_cases.append(
            {
                "id": cid,
                "spec_ids": sids,
                "raw": raw,
                "clk_tck": clk_tck,
                "boot_time_s": btime,
                "expected": exp,
            }
        )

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

    win_drive_specs: list[tuple[str, list[str], str]] = [
        ("win-drive-standard-bslash", ["XF-LIV-02"], "C:\\foo\\bar.lock"),
        ("win-drive-lower-fslash", ["XF-LIV-02"], "c:/foo/bar.lock"),
        ("win-drive-bare", ["XF-LIV-02"], "D:"),
        ("win-drive-verbatim", ["XF-LIV-02"], "\\\\?\\C:\\foo\\bar.lock"),
        ("win-drive-device-prefix", ["XF-LIV-02"], "\\\\.\\d:\\foo.lock"),
        ("win-drive-fslash-verbatim", ["XF-LIV-02"], "//?/e:/foo.lock"),
        ("win-drive-unc-bslash-rejected", ["XF-LIV-02"], "\\\\server\\share\\x.lock"),
        ("win-drive-unc-fslash-rejected", ["XF-LIV-02"], "//server/share/x.lock"),
        ("win-drive-verbatim-unc-rejected", ["XF-LIV-02"], "\\\\?\\UNC\\server\\share\\x.lock"),
        ("win-drive-device-unc-lower-rejected", ["XF-LIV-02"], "\\\\.\\unc\\server\\share\\x.lock"),
        ("win-drive-relative-rejected", ["XF-LIV-02"], "relative\\path.lock"),
        ("win-drive-drive-relative-rejected", ["XF-LIV-02"], "C:relative.lock"),
        ("win-drive-posix-path-rejected", ["XF-LIV-02"], "/tmp/x.lock"),
    ]
    win_drive_root_cases = [
        {
            "id": cid,
            "spec_ids": sids,
            "path": p,
            "expected": proto._win_drive_root(p),
        }
        for cid, sids, p in win_drive_specs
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

    win_local_specs: list[tuple[str, list[str], str | None, int | None]] = [
        ("win-fs-fixed-local", ["XF-LIV-02"], "C:\\", _DRIVE_FIXED),
        ("win-fs-remote-rejected", ["XF-LIV-02"], "Z:\\", 4),
        ("win-fs-removable-rejected", ["XF-LIV-02"], "E:\\", 2),
        ("win-fs-none-root-rejected", ["XF-LIV-02"], None, _DRIVE_FIXED),
        ("win-fs-none-type-rejected", ["XF-LIV-02"], "C:\\", None),
    ]
    windows_local_fs_cases = [
        {
            "id": cid,
            "spec_ids": sids,
            "drive_root": root,
            "drive_type": dtype,
            "expected": proto._is_windows_local_fs(root, dtype),
        }
        for cid, sids, root, dtype in win_local_specs
    ]

    return _envelope(
        "proc_and_mountinfo",
        "Linux /proc status/stat/fdinfo/mountinfo strict LF-only parsers, Windows drive roots, and local-only filesystem classification.",
        {
            "nstgid_cases": nstgid_cases,
            "btime_cases": btime_cases,
            "proc_stat_cases": proc_stat_cases,
            "mountinfo_unescape_cases": mountinfo_unescape_cases,
            "mountinfo_covers_cases": mountinfo_covers_cases,
            "fdinfo_mnt_id_cases": fdinfo_mnt_id_cases,
            "mountinfo_fstype_cases": mountinfo_fstype_cases,
            "win_drive_root_cases": win_drive_root_cases,
            "linux_local_fs_cases": linux_local_fs_cases,
            "macos_local_fs_cases": macos_local_fs_cases,
            "windows_local_fs_cases": windows_local_fs_cases,
        },
    )


def _owner_dict(
    *,
    host: str = "worker-01",
    pid: object = 1234,
    machine_id: str | None = _MACHINE_A,
    boot_id: str | None = _UUID_A,
    pidns: str | None = _INIT_PIDNS,
    timens: str | None = _TIMENS_A,
    start_ticks: int | None = 5000,
    create_time: float | None = 1700000000.0,
) -> dict[str, object]:
    return {
        "host": host,
        "pid": pid,
        "machine_id": machine_id,
        "boot_id": boot_id,
        "pidns": pidns,
        "timens": timens,
        "start_ticks": start_ticks,
        "create_time": create_time,
    }


def _serialize_owner_for_vector(owner: dict[str, object]) -> dict[str, Any]:
    out = dict(owner)
    raw_ticks = out.pop("start_ticks", None)
    assert raw_ticks is None or isinstance(raw_ticks, int)
    out["start_ticks_str"] = str(raw_ticks) if raw_ticks is not None else None
    return out


def _build_liveness_rule6_vectors() -> dict[str, Any]:
    boot_match_specs: list[tuple[str, list[str], str | None, str | None]] = [
        ("boot-match-exact-same-case", ["XF-JSN-08", "XF-LIV-01"], _UUID_A, _UUID_A),
        ("boot-match-exact-mixed-case", ["XF-JSN-08", "XF-LIV-01"], _UUID_A, _UUID_A_UPPER),
        ("boot-match-different-uuid", ["XF-JSN-08", "XF-LIV-01"], _UUID_A, _UUID_B),
        (
            "boot-match-fallback-exact",
            ["XF-JSN-08", "XF-LIV-01"],
            "boot:1700000000",
            "boot:1700000000",
        ),
        (
            "boot-match-fallback-plus-5s",
            ["XF-JSN-08", "XF-LIV-01"],
            "boot:1700000000",
            "boot:1700000005",
        ),
        (
            "boot-match-fallback-minus-5s",
            ["XF-JSN-08", "XF-LIV-01"],
            "boot:1700000000",
            "boot:1699999995",
        ),
        (
            "boot-match-fallback-plus-6s-false",
            ["XF-JSN-08", "XF-LIV-01"],
            "boot:1700000000",
            "boot:1700000006",
        ),
        (
            "boot-match-fallback-minus-6s-false",
            ["XF-JSN-08", "XF-LIV-01"],
            "boot:1700000000",
            "boot:1699999994",
        ),
        ("boot-match-fallback-invalid-int", ["XF-JSN-08"], "boot:abc", "boot:1700000000"),
        ("boot-match-uuid-vs-fallback", ["XF-JSN-08"], _UUID_A, "boot:1700000000"),
        # `<seconds>` is `0|[1-9][0-9]{0,14}`. Lenient integer parsers accept several of these.
        *(
            (f"boot-match-seconds-{name}", ["XF-JSN-08", "XF-LIV-01"], recorded, current)
            for name, recorded, current in (
                ("minus-5", "boot:95", "boot:100"),
                ("minus-6-false", "boot:94", "boot:100"),
                ("plus-sign-false", "boot:+100", "boot:100"),
                ("leading-space-false", "boot: 100", "boot:100"),
                ("underscore-false", "boot:1_00", "boot:100"),
                ("leading-zero-false", "boot:0100", "boot:100"),
                ("arabic-indic-digits-false", "boot:\u0661\u0660\u0660", "boot:100"),
                ("trailing-newline-false", "boot:100\n", "boot:100"),
                ("15-digits-plus-5", "boot:999999999999994", "boot:999999999999999"),
                ("16-digits-false", "boot:1000000000000000", "boot:999999999999999"),
                ("outside-grammar-identical", "boot:+100", "boot:+100"),
            )
        ),
        ("boot-match-none-left", ["XF-JSN-08"], None, _UUID_A),
        ("boot-match-none-both", ["XF-JSN-08"], None, None),
    ]
    boot_id_cases = [
        {
            "id": cid,
            "spec_ids": sids,
            "recorded": rec,
            "current": cur,
            "expected": proto._boot_ids_match(rec, cur),
        }
        for cid, sids, rec, cur in boot_match_specs
    ]

    exact_boot_specs: list[tuple[str, list[str], str, proto._PlatformOS]] = [
        ("exact-boot-linux-lower-uuid", ["XF-JSN-08", "XF-LIV-02"], _UUID_A, "linux"),
        ("exact-boot-linux-upper-uuid", ["XF-JSN-08", "XF-LIV-02"], _UUID_A_UPPER, "linux"),
        ("exact-boot-darwin-uuid", ["XF-JSN-08", "XF-LIV-02"], _UUID_A, "darwin"),
        ("exact-boot-win32-uuid-false", ["XF-JSN-08", "XF-LIV-02"], _UUID_A, "win32"),
        ("exact-boot-other-uuid-false", ["XF-JSN-08", "XF-LIV-02"], _UUID_A, "other"),
        ("exact-boot-linux-fallback-false", ["XF-JSN-08", "XF-LIV-02"], "boot:1700000000", "linux"),
        ("exact-boot-linux-non-uuid-false", ["XF-JSN-08", "XF-LIV-02"], "not-a-uuid", "linux"),
    ]
    exact_boot_id_cases = [
        {
            "id": cid,
            "spec_ids": sids,
            "value": val,
            "platform": plat,
            "expected": proto._is_exact_boot_id_for_os(val, plat),
        }
        for cid, sids, val, plat in exact_boot_specs
    ]

    linux_local = proto._LocalLivenessScope(
        platform="linux",
        host="worker-01",
        machine_id=_MACHINE_A,
        pidns=_INIT_PIDNS,
        boot_id=_UUID_A,
        timens=_TIMENS_A,
    )
    darwin_local = proto._LocalLivenessScope(
        platform="darwin",
        host="mac-01",
        machine_id=_MACHINE_B,
        pidns=None,
        boot_id=_UUID_A,
        timens=None,
    )
    win_local = proto._LocalLivenessScope(
        platform="win32",
        host="win-01",
        machine_id=_MACHINE_B,
        pidns=None,
        boot_id="boot:1700000000",
        timens=None,
    )

    stage1_specs: list[
        tuple[str, list[str], dict[str, object], proto._LocalLivenessScope, float | None]
    ] = [
        # Linux happy paths + lazy need_create_time flag.
        (
            "s1-linux-same-boot-with-ticks-lazy-ct-false",
            ["XF-LIV-01", "XF-LIV-04"],
            _owner_dict(),
            linux_local,
            1700000000.0,
        ),
        (
            "s1-linux-same-boot-uuid-case-insensitive",
            ["XF-JSN-08", "XF-LIV-01"],
            _owner_dict(boot_id=_UUID_A_UPPER),
            linux_local,
            1700000000.0,
        ),
        (
            "s1-linux-same-boot-no-ticks-with-ct-needs-ct",
            ["XF-LIV-01", "XF-LIV-04"],
            _owner_dict(start_ticks=None, create_time=1700000000.0),
            linux_local,
            1700000000.0,
        ),
        (
            "s1-linux-same-boot-no-ticks-no-ct-lazy-false",
            ["XF-LIV-01"],
            _owner_dict(start_ticks=None, create_time=None),
            linux_local,
            1700000000.0,
        ),
        (
            "s1-linux-non-init-pidns-same-boot-probes",
            ["XF-LIV-01"],
            _owner_dict(pidns=_OTHER_PIDNS),
            proto._LocalLivenessScope(
                "linux", "worker-01", _MACHINE_A, _OTHER_PIDNS, _UUID_A, _TIMENS_A
            ),
            1700000000.0,
        ),
        # Linux timens handling: unsupported ("") vs unreadable (None) vs mismatch.
        (
            "s1-linux-timens-unsupported-matches-null",
            ["XF-LIV-01", "XF-JSN-09"],
            _owner_dict(timens=None),
            proto._LocalLivenessScope(
                "linux", "worker-01", _MACHINE_A, _INIT_PIDNS, _UUID_A, _NO_TIMENS_SUPPORT
            ),
            1700000000.0,
        ),
        (
            "s1-linux-timens-unsupported-rejects-non-null",
            ["XF-LIV-01", "XF-JSN-09"],
            _owner_dict(timens=_TIMENS_A),
            proto._LocalLivenessScope(
                "linux", "worker-01", _MACHINE_A, _INIT_PIDNS, _UUID_A, _NO_TIMENS_SUPPORT
            ),
            1700000000.0,
        ),
        (
            "s1-linux-timens-eacces-none-fails-closed",
            ["XF-LIV-01", "XF-LIV-05", "XF-JSN-09"],
            _owner_dict(timens=None),
            proto._LocalLivenessScope("linux", "worker-01", _MACHINE_A, _INIT_PIDNS, _UUID_A, None),
            1700000000.0,
        ),
        (
            "s1-linux-timens-mismatch-fails-closed",
            ["XF-LIV-01", "XF-LIV-05"],
            _owner_dict(timens=_TIMENS_B),
            linux_local,
            1700000000.0,
        ),
        # Linux pidns & scope rejections.
        (
            "s1-linux-both-pidns-none-fails-closed",
            ["XF-LIV-01", "XF-LIV-05"],
            _owner_dict(pidns=None),
            proto._LocalLivenessScope("linux", "worker-01", _MACHINE_A, None, _UUID_A, _TIMENS_A),
            1700000000.0,
        ),
        (
            "s1-linux-pidns-mismatch-fails-closed",
            ["XF-LIV-01", "XF-LIV-05"],
            _owner_dict(pidns=_OTHER_PIDNS),
            linux_local,
            1700000000.0,
        ),
        (
            "s1-host-mismatch-unknown",
            ["XF-LIV-01", "XF-LIV-05"],
            _owner_dict(host="worker-02"),
            linux_local,
            1700000000.0,
        ),
        (
            "s1-local-host-invalid-unknown",
            ["XF-JSN-07", "XF-LIV-01", "XF-LIV-05"],
            _owner_dict(host="worker-01"),
            proto._LocalLivenessScope("linux", "", _MACHINE_A, _INIT_PIDNS, _UUID_A, _TIMENS_A),
            1700000000.0,
        ),
        (
            "s1-machine-id-mismatch-unknown",
            ["XF-LIV-01", "XF-LIV-05"],
            _owner_dict(machine_id=_MACHINE_B),
            linux_local,
            1700000000.0,
        ),
        (
            "s1-posix-pid-out-of-range-unknown",
            ["XF-LIV-01", "XF-LIV-05"],
            _owner_dict(pid=_MAX_POSIX_PID + 1),
            linux_local,
            1700000000.0,
        ),
        # Earlier-boot check routing (Rule 6.2).
        (
            "s1-linux-earlier-boot-eligible",
            ["XF-LIV-02", "XF-JSN-08"],
            _owner_dict(boot_id=_UUID_B),
            linux_local,
            1699990000.0,
        ),
        (
            "s1-darwin-earlier-boot-eligible",
            ["XF-LIV-02", "XF-JSN-08"],
            _owner_dict(
                host="mac-01",
                machine_id=_MACHINE_B,
                boot_id=_UUID_B,
                pidns=None,
                timens=None,
                start_ticks=None,
            ),
            darwin_local,
            1699990000.0,
        ),
        (
            "s1-linux-earlier-boot-rejected-non-init-pidns",
            ["XF-LIV-02", "XF-LIV-05"],
            _owner_dict(boot_id=_UUID_B, pidns=_OTHER_PIDNS),
            proto._LocalLivenessScope(
                "linux", "worker-01", _MACHINE_A, _OTHER_PIDNS, _UUID_A, _TIMENS_A
            ),
            1699990000.0,
        ),
        (
            "s1-earlier-boot-rejected-generic-localhost",
            ["XF-LIV-02", "XF-JSN-07"],
            _owner_dict(host="localhost", boot_id=_UUID_B),
            proto._LocalLivenessScope(
                "linux", "localhost", _MACHINE_A, _INIT_PIDNS, _UUID_A, _TIMENS_A
            ),
            1699990000.0,
        ),
        (
            "s1-earlier-boot-rejected-generic-LOCALHOST-upper",
            ["XF-LIV-02", "XF-JSN-07"],
            _owner_dict(host="LOCALHOST", boot_id=_UUID_B),
            proto._LocalLivenessScope(
                "linux", "LOCALHOST", _MACHINE_A, _INIT_PIDNS, _UUID_A, _TIMENS_A
            ),
            1699990000.0,
        ),
        *[
            (
                f"s1-earlier-boot-rejected-generic-{host.replace('.', '-')}",
                ["XF-LIV-02", "XF-JSN-07"],
                _owner_dict(host=host, boot_id=_UUID_B),
                proto._LocalLivenessScope(
                    "linux", host, _MACHINE_A, _INIT_PIDNS, _UUID_A, _TIMENS_A
                ),
                1699990000.0,
            )
            for host in ("localhost.localdomain", "localhost6", "localhost6.localdomain6")
        ],
        (
            "s1-earlier-boot-rejected-generic-none-fallback",
            ["XF-LIV-02", "XF-JSN-07"],
            _owner_dict(host="(none)", boot_id=_UUID_B),
            proto._LocalLivenessScope(
                "linux", "(none)", _MACHINE_A, _INIT_PIDNS, _UUID_A, _TIMENS_A
            ),
            1699990000.0,
        ),
        (
            "s1-earlier-boot-rejected-null-machine-id",
            ["XF-LIV-02", "XF-LIV-05"],
            _owner_dict(machine_id=None, boot_id=_UUID_B),
            proto._LocalLivenessScope("linux", "worker-01", None, _INIT_PIDNS, _UUID_A, _TIMENS_A),
            1699990000.0,
        ),
        (
            "s1-earlier-boot-rejected-non-uuid-boot-fallback",
            ["XF-LIV-02", "XF-JSN-08"],
            _owner_dict(boot_id="boot:1600000000"),
            linux_local,
            1699990000.0,
        ),
        (
            "s1-earlier-boot-rejected-null-token-utc",
            ["XF-TOK-02", "XF-LIV-02", "XF-LIV-05"],
            _owner_dict(boot_id=_UUID_B),
            linux_local,
            None,
        ),
        # macOS & Windows Stage 1 cases.
        (
            "s1-darwin-same-boot-probes-needs-ct",
            ["XF-LIV-01", "XF-LIV-07"],
            _owner_dict(
                host="mac-01",
                machine_id=_MACHINE_B,
                boot_id=_UUID_A,
                pidns=None,
                timens=None,
                start_ticks=None,
            ),
            darwin_local,
            1700000000.0,
        ),
        (
            "s1-darwin-non-null-pidns-unknown",
            ["XF-LIV-01", "XF-LIV-05"],
            _owner_dict(
                host="mac-01",
                machine_id=_MACHINE_B,
                boot_id=_UUID_A,
                pidns=_INIT_PIDNS,
                timens=None,
                start_ticks=None,
            ),
            darwin_local,
            1700000000.0,
        ),
        (
            "s1-win32-same-machine-different-boot-probes",
            ["XF-LIV-01", "XF-LIV-07"],
            _owner_dict(
                host="win-01",
                pid=3_000_000_000,
                machine_id=_MACHINE_B,
                boot_id="boot:1600000000",
                pidns=None,
                timens=None,
                start_ticks=None,
            ),
            win_local,
            1700000000.0,
        ),
        (
            "s1-win32-null-machine-id-fails-closed",
            ["XF-LIV-01", "XF-LIV-05"],
            _owner_dict(
                host="win-01",
                machine_id=None,
                boot_id="boot:1700000000",
                pidns=None,
                timens=None,
                start_ticks=None,
            ),
            proto._LocalLivenessScope("win32", "win-01", None, None, "boot:1700000000", None),
            1700000000.0,
        ),
    ]

    stage1_scope_cases: list[dict[str, Any]] = []
    for cid, sids, owner, local, token_utc in stage1_specs:
        decision = proto._evaluate_liveness_scope(owner, local, token_utc=token_utc)
        stage1_scope_cases.append(
            {
                "id": cid,
                "spec_ids": sids,
                "owner": _serialize_owner_for_vector(owner),
                "local": {
                    "platform": local.platform,
                    "host": local.host,
                    "machine_id": local.machine_id,
                    "pidns": local.pidns,
                    "boot_id": local.boot_id,
                    "timens": local.timens,
                },
                "token_utc": token_utc,
                "expected": {
                    "action": decision.action,
                    "need_create_time": decision.need_create_time,
                },
            }
        )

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

    stage2b_specs: list[
        tuple[
            str,
            list[str],
            proto._PlatformOS,
            Literal["alive", "dead", "unknown"],
            float | None,
            int | None,
            float | None,
            int | None,
        ]
    ] = [
        # Dead / unknown probe states.
        ("s2b-linux-probe-dead", ["XF-LIV-06"], "linux", "dead", None, None, 1000.0, 500),
        ("s2b-darwin-probe-dead", ["XF-LIV-06"], "darwin", "dead", None, None, 1000.0, None),
        ("s2b-win32-probe-dead", ["XF-LIV-06"], "win32", "dead", None, None, 1000.0, None),
        (
            "s2b-linux-probe-unknown",
            ["XF-LIV-05", "XF-LIV-06"],
            "linux",
            "unknown",
            None,
            None,
            1000.0,
            500,
        ),
        # Linux start_ticks exact comparison (including 0 and u64 > 2^53).
        ("s2b-linux-ticks-equal-verified", ["XF-LIV-04"], "linux", "alive", None, 500, None, 500),
        ("s2b-linux-ticks-zero-equal-verified", ["XF-LIV-04"], "linux", "alive", None, 0, None, 0),
        (
            "s2b-linux-ticks-older-recycled-dead",
            ["XF-LIV-04"],
            "linux",
            "alive",
            None,
            501,
            None,
            500,
        ),
        (
            "s2b-linux-ticks-newer-future-unknown",
            ["XF-LIV-04", "XF-LIV-05"],
            "linux",
            "alive",
            None,
            499,
            None,
            500,
        ),
        (
            "s2b-linux-ticks-u64-max-equal-verified",
            ["XF-JSN-03", "XF-LIV-04"],
            "linux",
            "alive",
            None,
            18446744073709551615,
            None,
            18446744073709551615,
        ),
        (
            "s2b-linux-ticks-u64-max-recycled-dead",
            ["XF-JSN-03", "XF-LIV-04"],
            "linux",
            "alive",
            None,
            18446744073709551615,
            None,
            18446744073709551614,
        ),
        # Linux reader rule: start_ticks=None + create_time NEVER returns "dead"!
        (
            "s2b-linux-ct-only-within-1s-verified",
            ["XF-LIV-04"],
            "linux",
            "alive",
            1000.0,
            500,
            1000.5,
            None,
        ),
        (
            "s2b-linux-ct-only-exact-1s-verified",
            ["XF-LIV-04"],
            "linux",
            "alive",
            1000.0,
            500,
            999.0,
            None,
        ),
        (
            "s2b-linux-ct-only-older-never-dead",
            ["XF-LIV-04", "XF-LIV-05"],
            "linux",
            "alive",
            2000.0,
            500,
            1000.0,
            None,
        ),
        (
            "s2b-linux-ct-only-newer-unknown",
            ["XF-LIV-04", "XF-LIV-05"],
            "linux",
            "alive",
            1000.0,
            500,
            2000.0,
            None,
        ),
        # macOS create_time ±1.0s boundary.
        (
            "s2b-darwin-ct-exact-verified",
            ["XF-LIV-07"],
            "darwin",
            "alive",
            1000.0,
            None,
            1000.0,
            None,
        ),
        (
            "s2b-darwin-ct-minus-1s-boundary-verified",
            ["XF-LIV-07"],
            "darwin",
            "alive",
            1000.0,
            None,
            999.0,
            None,
        ),
        (
            "s2b-darwin-ct-plus-1s-boundary-verified",
            ["XF-LIV-07"],
            "darwin",
            "alive",
            1000.0,
            None,
            1001.0,
            None,
        ),
        (
            "s2b-darwin-ct-earlier-1.001s-dead",
            ["XF-LIV-07"],
            "darwin",
            "alive",
            1000.0,
            None,
            998.999,
            None,
        ),
        (
            "s2b-darwin-ct-later-1.001s-unknown",
            ["XF-LIV-07", "XF-LIV-05"],
            "darwin",
            "alive",
            1000.0,
            None,
            1001.001,
            None,
        ),
        # Windows create_time ±1.0s boundary.
        (
            "s2b-win32-ct-within-1s-verified",
            ["XF-LIV-07"],
            "win32",
            "alive",
            1000.0,
            None,
            1000.9,
            None,
        ),
        (
            "s2b-win32-ct-earlier-1.001s-dead",
            ["XF-LIV-07"],
            "win32",
            "alive",
            1000.0,
            None,
            998.999,
            None,
        ),
        (
            "s2b-win32-ct-later-1.001s-unknown",
            ["XF-LIV-07", "XF-LIV-05"],
            "win32",
            "alive",
            1000.0,
            None,
            1001.001,
            None,
        ),
        # Alive but uninspectable (EPERM / hidepid=2 / ERROR_ACCESS_DENIED) -> unverified.
        (
            "s2b-linux-eperm-alive-unverified",
            ["XF-LIV-05", "XF-LIV-06"],
            "linux",
            "alive",
            None,
            None,
            1000.0,
            500,
        ),
        (
            "s2b-darwin-eperm-alive-unverified",
            ["XF-LIV-05", "XF-LIV-06"],
            "darwin",
            "alive",
            None,
            None,
            1000.0,
            None,
        ),
        (
            "s2b-win32-access-denied-unverified",
            ["XF-LIV-05", "XF-LIV-06"],
            "win32",
            "alive",
            None,
            None,
            1000.0,
            None,
        ),
        (
            "s2b-linux-record-lacks-start-unverified",
            ["XF-LIV-05"],
            "linux",
            "alive",
            1000.0,
            500,
            None,
            None,
        ),
        (
            "s2b-other-platform-dead-pid",
            ["XF-LIV-05"],
            "other",
            "dead",
            None,
            None,
            None,
            None,
        ),
        (
            "s2b-other-platform-alive-unverified",
            ["XF-LIV-05"],
            "other",
            "alive",
            None,
            None,
            1000.0,
            None,
        ),
    ]

    stage2b_pid_probe_cases: list[dict[str, Any]] = []
    for (
        cid,
        sids,
        plat,
        state,
        actual_ct,
        actual_ticks,
        exp_ct,
        exp_ticks,
    ) in stage2b_specs:
        outcome = proto._PidProbeOutcome(
            state=state,
            actual_create_time=actual_ct,
            actual_start_ticks=actual_ticks,
        )
        verdict = proto._evaluate_pid_probe(
            plat,
            outcome,
            expected_create_time=exp_ct,
            expected_start_ticks=exp_ticks,
        )
        stage2b_pid_probe_cases.append(
            {
                "id": cid,
                "spec_ids": sids,
                "platform": plat,
                "outcome": {
                    "state": state,
                    "actual_create_time": actual_ct,
                    "actual_start_ticks_str": str(actual_ticks)
                    if actual_ticks is not None
                    else None,
                },
                "expected_create_time": exp_ct,
                "expected_start_ticks_str": str(exp_ticks) if exp_ticks is not None else None,
                "expected_verdict": verdict,
            }
        )

    return _envelope(
        "liveness_rule6",
        "Two-stage lazy pure Rule 6 liveness truth table: boot IDs, Stage 1 scope/routing, Stage 2a earlier-boot 60s margin, and Stage 2b PID-reuse verdicts.",
        {
            "boot_id_cases": boot_id_cases,
            "exact_boot_id_cases": exact_boot_id_cases,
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
