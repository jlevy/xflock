#!/usr/bin/env python3
"""
Seeded 3-way Layer 0 differential fuzzer across Python, Rust, and TypeScript.

Deterministically generates mutated inputs across all `xflock/v1.0` Layer 0 protocol families
(`ALL_FAMILIES`), evaluates the identical JSONL batch through each selected implementation, and
asserts canonical output agreement case-by-case.

Python stdlib-only (plus `xflock._protocol` for the Python evaluator).
"""

from __future__ import annotations

import argparse
import copy
import json
import math
import os
import random
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath
from typing import Any, Literal, cast

CONFORMANCE_DIR = Path(__file__).resolve().parent
REPO_ROOT = CONFORMANCE_DIR.parent
PYTHON_SRC = REPO_ROOT / "python" / "src"
RUST_MANIFEST = REPO_ROOT / "rust" / "Cargo.toml"
TS_ROOT = REPO_ROOT / "typescript"

if str(PYTHON_SRC) not in sys.path:
    sys.path.insert(0, str(PYTHON_SRC))

import xflock._protocol as _proto  # noqa: E402

ALL_FAMILIES: tuple[str, ...] = (
    "token",
    "name",
    "file_name",
    "owner_json",
    "serialize",
    "hmac",
    "proc_mount",
    "local_fs",
    "rule6",
    "lock_path",
)
ALL_LANGS: tuple[str, ...] = ("python", "rust", "typescript")
DEFAULT_SEED = 20261224
DEFAULT_COUNT = 2000

_SAMPLE_TOKEN = "20261219T143012Z-481920-k8f2x9q1m0v7c3b5p4n"
_ALT_TOKEN = "20261219T143012Z-000001-0"
_UUID_A = "550e8400-e29b-41d4-a716-446655440000"
_UUID_A_UPPER = "550E8400-E29B-41D4-A716-446655440000"
_UUID_B = "6ba7b810-9dad-11d1-80b4-00c04fd430c8"
_MACHINE_A = "37c7ebc6409b69a8a2a7a1d716905d57"
_MACHINE_B = "187a414fec730e88463cc477533e4a54"
_INIT_PIDNS = "pid:[4026531836]"
_OTHER_PIDNS = "pid:[4026532200]"
_TIMENS_A = "time:[4026531834]"
_TIMENS_B = "time:[4026532999]"
_BASE36 = "0123456789abcdefghijklmnopqrstuvwxyz"
_DOS_BASES: tuple[str, ...] = (
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "COM1",
    "COM2",
    "COM3",
    "COM4",
    "COM5",
    "COM6",
    "COM7",
    "COM8",
    "COM9",
    "LPT1",
    "LPT2",
    "LPT3",
    "LPT4",
    "LPT5",
    "LPT6",
    "LPT7",
    "LPT8",
    "LPT9",
)
_FORBIDDEN_SCALAR_CHARS: tuple[str, ...] = (
    tuple(chr(c) for c in range(0x00, 0x20))
    + tuple(chr(c) for c in range(0x7F, 0xA0))
    + ("\u061c", "\u200e", "\u200f", "\u2028", "\u2029")
    + tuple(chr(c) for c in range(0x202A, 0x202F))
    + tuple(chr(c) for c in range(0x2066, 0x206A))
)
_WINDOWS_RESERVED_CHARS = ':<>"|?*'


@dataclass(frozen=True)
class Divergence:
    case_id: str
    family: str
    case_input: dict[str, Any]
    per_lang: dict[str, Any]


# ---- Deterministic Seeded Case Generators ----


def _rand_base36(rng: random.Random, min_len: int = 1, max_len: int = 24) -> str:
    n = rng.randint(min_len, max_len)
    return "".join(rng.choice(_BASE36) for _ in range(n))


def _rand_valid_token(rng: random.Random) -> str:
    year = rng.choice(
        [
            rng.randint(1, 99),
            1970,
            1999,
            2000,
            2024,
            2026,
            2400,
            9999,
            rng.randint(1900, 2500),
        ]
    )
    month = rng.randint(1, 12)
    is_leap = (year % 4 == 0 and year % 100 != 0) or (year % 400 == 0)
    max_day = (
        31
        if month in {1, 3, 5, 7, 8, 10, 12}
        else 30
        if month in {4, 6, 9, 11}
        else (29 if is_leap else 28)
    )
    day = rng.randint(1, max_day)
    hour = rng.randint(0, 23)
    minute = rng.randint(0, 59)
    second = rng.randint(0, 59)
    usec = rng.choice([0, 1, 500_000, 999_999, rng.randint(0, 999_999)])
    return (
        f"{year:04d}{month:02d}{day:02d}T{hour:02d}{minute:02d}{second:02d}Z-"
        f"{usec:06d}-{_rand_base36(rng, 1, 24)}"
    )


def _gen_token_inputs(rng: random.Random, n: int) -> list[dict[str, Any]]:
    curated: list[str] = [
        _SAMPLE_TOKEN,
        "00010101T000000Z-000000-0",
        "00420704T123456Z-999999-abc123",
        "00991231T235959Z-000001-z",
        "19700101T000000Z-000000-0",
        "20000229T120000Z-000000-leap2000",
        "24000229T235959Z-999999-leap2400",
        "99991231T235959Z-999999-" + ("z" * 24),
        # Impossible calendar dates (valid grammar, None UTC timestamp).
        "00000101T000000Z-000000-a",
        "20250229T000000Z-000000-a",
        "19000229T000000Z-000000-a",
        "21000229T123000Z-000000-a",
        "20260431T000000Z-000000-a",
        "20261301T000000Z-000000-a",
        "20260010T000000Z-000000-a",
        "20260100T000000Z-000000-a",
        "20261231T235960Z-000000-leapsec",
        "20261231T240000Z-000000-h24",
        # Grammar rejections.
        "20261219T143012Z-481920-",
        "20261219T143012Z-481920-" + ("a" * 25),
        "20261219T143012Z-481920-UpperCase",
        "20261219t143012z-481920-a",
        "20261219T143012Z-48192-a",
        "20261219T143012Z-4819200-a",
        "20261219T143012Z-481920-a\n",
        "20261219T143012Z-481920-a\x00",
        "٢٠٢٦١٢١٩T143012Z-481920-a",
        "20261219T143012Z-481920-\u212a",
    ]
    out: list[dict[str, Any]] = []
    if n >= len(curated):
        out.extend({"raw": s} for s in curated)
    else:
        for s in rng.sample(curated, k=min(n // 2, len(curated))):
            out.append({"raw": s})

    while len(out) < n:
        kind = rng.randint(0, 5)
        if kind == 0:
            raw = _rand_valid_token(rng)
        elif kind == 1:
            # Impossible calendar mutations.
            bad_date = rng.choice(
                [
                    (rng.choice([1900, 2023, 2025, 2100, 2200]), 2, 29, 0, 0, 0),
                    (rng.randint(1970, 2100), rng.choice([4, 6, 9, 11]), 31, 12, 0, 0),
                    (rng.randint(1970, 2100), rng.randint(13, 99), 15, 0, 0, 0),
                    (rng.randint(1970, 2100), 1, rng.choice([0, 32, 99]), 0, 0, 0),
                    (rng.randint(1970, 2100), 12, 31, 23, 59, rng.choice([60, 61, 99])),
                    (rng.randint(1970, 2100), 6, 15, rng.choice([24, 99]), 0, 0),
                    (rng.randint(1970, 2100), 6, 15, 12, rng.choice([60, 99]), 0),
                    (0, 1, 1, 0, 0, 0),
                ]
            )
            y, m, d, hh, mm, ss = bad_date
            raw = (
                f"{y:04d}{m:02d}{d:02d}T{hh:02d}{mm:02d}{ss:02d}Z-"
                f"{rng.randint(0, 999999):06d}-{_rand_base36(rng, 1, 16)}"
            )
        elif kind == 2:
            # Base36 length boundary: 0, 1, 24, 25..36.
            b36_len = rng.choice([0, 1, 24, 25, 26, rng.randint(27, 40)])
            raw = f"20260615T083045Z-123456-{''.join(rng.choice(_BASE36) for _ in range(b36_len))}"
        elif kind == 3:
            # Case / control / unicode mutation of a valid token.
            base = _rand_valid_token(rng)
            mut = rng.choice(
                [
                    base.upper(),
                    base.lower(),
                    base + rng.choice(["\n", "\r", " ", "\x00", "!", "_"]),
                    rng.choice([" ", "\t", "\n"]) + base,
                    base[:-1] + rng.choice(["A", "Z", "é", "😀", "\u212a", "\x1f"]),
                ]
            )
            raw = mut
        elif kind == 4:
            # Years 0001..0099 and leap centuries.
            y = rng.choice([rng.randint(1, 99), 4, 100, 400, 1600, 2000, 2400])
            is_leap = (y % 4 == 0 and y % 100 != 0) or (y % 400 == 0)
            day = 29 if is_leap and rng.random() < 0.5 else rng.randint(1, 28)
            raw = (
                f"{y:04d}02{day:02d}T{rng.randint(0, 23):02d}"
                f"{rng.randint(0, 59):02d}{rng.randint(0, 59):02d}Z-"
                f"{rng.randint(0, 999999):06d}-{_rand_base36(rng, 1, 20)}"
            )
        else:
            # Random truncation / corruption.
            base = _rand_valid_token(rng)
            cut = rng.randint(0, max(0, len(base) - 1))
            raw = base[:cut]
        out.append({"raw": raw})
    return out


def _gen_name_inputs(rng: random.Random, n: int) -> list[dict[str, Any]]:
    curated: list[str] = [
        "",
        ".",
        "..",
        "app.lock",
        " leading.lock",
        "trailing-dot.",
        "trailing-space ",
        "a" * 255,
        "a" * 256,
        "😀" * 255,
        "😀" * 256,
        "é" * 255,
        "é" * 256,
        "CON",
        "con.lock",
        "CON   .lock",
        "PRN.txt",
        "AUX .lock",
        "nul.lock",
        "COM1",
        "com9 .lock",
        "LPT1.lock",
        "COM0.lock",
        "CONSOLE.lock",
        ".foo.locktmp",
        ".FOO.LOCKTMP",
        ".foo.loc\u212atmp",
        ".locktmp",
        "foo.locktmp",
        ".foo.locktmp.bak",
        *(f"a{ch}b.lock" for ch in _WINDOWS_RESERVED_CHARS),
        "x.lock::$INDEX_ALLOCATION",
        "x.lock:$I30:$INDEX_ALLOCATION",
        ".x.lock.locktmp::$INDEX_ALLOCATION",
        "NUL:",
        "a\uff1ab.lock",
        "a/b.lock",
        "a\\b.lock",
        "bad\x00name",
        "bad\x1fname",
        "bad\x7fname",
        "bad\x9fname",
        "bad\u061cname",
        "bad\u200ename",
        "bad\u2028name",
        "bad\u2029name",
        "bad\u202ename",
        "bad\u2066name",
    ]
    out: list[dict[str, Any]] = []
    if n >= len(curated):
        out.extend({"raw": s} for s in curated)
    else:
        for s in rng.sample(curated, k=min(n // 2, len(curated))):
            out.append({"raw": s})

    while len(out) < n:
        kind = rng.randint(0, 6)
        if kind == 0:
            # DOS reserved with random case, spaces, and extension.
            stem = rng.choice(_DOS_BASES)
            cased = "".join(c.lower() if rng.random() < 0.5 else c.upper() for c in stem)
            spaces = " " * rng.randint(0, 3)
            ext = rng.choice(["", ".lock", ".txt", ".a.b", "x.lock"])
            raw = f"{cased}{spaces}{ext}"
        elif kind == 1:
            # Reserved .locktmp variants with mixed case and Kelvin sign U+212A.
            prefix = rng.choice([".", "..", ".a", ".my-lock", ""])
            suffix_chars = list(".locktmp")
            mutated_suffix = "".join(
                "\u212a"
                if ch == "k" and rng.random() < 0.5
                else (ch.upper() if rng.random() < 0.5 else ch)
                for ch in suffix_chars
            )
            tail = rng.choice(["", "", "", ".bak", "x"])
            raw = f"{prefix}{mutated_suffix}{tail}"
        elif kind == 2:
            # 254 / 255 / 256 code-point boundary across ASCII, 2-byte, and 4-byte scalars.
            ch = rng.choice(["x", "é", "中", "😀"])
            length = rng.choice([254, 255, 256, 257])
            raw = ch * length
        elif kind == 3:
            # Forbidden control / bidi / separator injection.
            bad = rng.choice([*_FORBIDDEN_SCALAR_CHARS, *_WINDOWS_RESERVED_CHARS])
            raw = rng.choice([f"pre_{bad}_post.lock", f"{bad}x.lock", f"x.lock{bad}"])
        elif kind == 4:
            # Slashes, backslashes, trailing dots/spaces.
            sep = rng.choice(["/", "\\"])
            raw = rng.choice(
                [
                    f"dir{sep}name.lock",
                    f"name{rng.choice(['.', ' ', '..', '  ', '. '])}",
                    f" {''.join(rng.choices('abc123-_', k=rng.randint(1, 10)))}.lock",
                ]
            )
        elif kind == 5:
            # Clean Unicode and punctuation names.
            alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_+.é中😀"
            body = "".join(rng.choices(alphabet, k=rng.randint(1, 20)))
            raw = f"{body}_ok"
        else:
            # Near-miss DOS names.
            stem = rng.choice(["COM0", "LPT0", "COM10", "CON1", "NULX", "AUX_", "PRN-1"])
            raw = f"{stem}.lock"
        out.append({"raw": raw})
    return out


def _gen_file_name_inputs(rng: random.Random, n: int) -> list[dict[str, Any]]:
    """Names of the files and directories of the protocol, and names close to them."""
    out: list[dict[str, Any]] = []
    while len(out) < n:
        token = _rand_valid_token(rng)
        if rng.random() < 0.3:
            token = rng.choice(
                [
                    "",
                    token.upper(),
                    f"{token[:24]}{'z' * 25}",
                    f"{token}\n",
                    f"{token}-0",
                    f"é{token}",
                ]
            )
        stem, suffix = rng.choice(
            [("owner-", ".json"), ("stage-", ""), ("retire-", ".json"), ("clean-", "")]
        )
        if rng.random() < 0.3:
            stem = rng.choice(["", "-", stem.upper(), stem[:-1], f" {stem}", stem * 2, "stage-"])
        if rng.random() < 0.3:
            suffix = rng.choice(["", ".json", "xjson", ".JSON", ".json\n", ".json.json", ".", " "])
        out.append({"raw": f"{stem}{token}{suffix}"})
    return out


def _make_record_bytes(
    *,
    fmt: str = '"xflock/v1.0"',
    token: str = f'"{_SAMPLE_TOKEN}"',
    owner_body: str = '"host":"worker-01","pid":42',
    extra_top: str = "",
) -> bytes:
    return f'{{"format":{fmt},"token":{token}{extra_top},"owner":{{{owner_body}}}}}'.encode()


# Two spellings, in JSON text, of one member name and of two different ones. Escapes are resolved
# before names are compared; an unpaired surrogate stands for itself.
_EQUAL_NAMES = (
    ("a", "a"),
    ("", ""),
    ("a", r"\u0061"),
    ("é", r"\u00E9"),
    ("\U0001f600", r"\ud83d\ude00"),
    (r"\ud800", r"\uD800"),
)
_DISTINCT_NAMES = (
    ("a", "A"),
    ("a", "a "),
    ("k", "\u212a"),
    ("é", "e\u0301"),
    (r"\ud800", r"\ud801"),
    (r"\ud83d", "\U0001f600"),
)


def _make_name_pair_record(rng: random.Random, token: str) -> bytes:
    """
    A record with two members added to one of its objects, with names from the lists above.

    A value can also break the depth limit, which a reader that drops it before it counts misses.
    """
    first, second = rng.choice(_EQUAL_NAMES if rng.random() < 0.7 else _DISTINCT_NAMES)
    values = rng.choices(["1", "2", '"x"', "null", '{"a":1}', "[" * 128 + "]" * 128], k=2)
    pair = f'"{first}":{values[0]},"{second}":{values[1]}'
    ext = rng.choice([f"{{{pair}}}", f"[0,{{{pair}}}]", f'{{"b":{{{pair}}}}}'])
    return rng.choice(
        [
            _make_record_bytes(fmt='"xflock/v1.1"', token=f'"{token}"', extra_top=f",{pair}"),
            _make_record_bytes(token=f'"{token}"', owner_body=f'"host":"h",{pair},"pid":1'),
            _make_record_bytes(fmt='"xflock/v1.1"', token=f'"{token}"', extra_top=f',"ext":{ext}'),
        ]
    )


# Values of `lock_name` in JSON text. A reader keeps a string and ignores any other value.
_LOCK_NAME_VALUES = (
    '"app.lock"',
    '""',
    '"é \U0001f600"',
    r'"\u00e9\ud83d\ude00"',
    r'"a\u0000/\n"',
    r'"\ud800"',
    "null",
    "17",
    "true",
    '["app.lock"]',
    '{"a":"app.lock"}',
)


def _gen_owner_json_inputs(rng: random.Random, n: int) -> list[dict[str, Any]]:
    base_for_size = _make_record_bytes()
    pad_64k = 65_536 - len(base_for_size)

    curated: list[tuple[bytes, str | None]] = [
        # Exact 64 KiB boundary vs 64 KiB + 1 byte.
        (base_for_size + b" " * pad_64k, _SAMPLE_TOKEN),
        (base_for_size + b" " * (pad_64k + 1), _SAMPLE_TOKEN),
        # Exact u64 start_ticks > 2^53 - 1 and u64::MAX + overflow.
        (
            _make_record_bytes(owner_body='"host":"h","pid":1,"start_ticks":9007199254740993'),
            _SAMPLE_TOKEN,
        ),
        (
            _make_record_bytes(owner_body='"host":"h","pid":1,"start_ticks":18446744073709551615'),
            _SAMPLE_TOKEN,
        ),
        (
            _make_record_bytes(owner_body='"host":"h","pid":1,"start_ticks":18446744073709551616'),
            _SAMPLE_TOKEN,
        ),
        # Float-as-int, -0, 1e400, NaN/Infinity.
        (_make_record_bytes(owner_body='"host":"h","pid":1.0'), _SAMPLE_TOKEN),
        (_make_record_bytes(owner_body='"host":"h","pid":1,"start_ticks":1.0'), _SAMPLE_TOKEN),
        (_make_record_bytes(owner_body='"host":"h","pid":1,"start_ticks":-0'), _SAMPLE_TOKEN),
        (_make_record_bytes(owner_body='"host":"h","pid":-0'), _SAMPLE_TOKEN),
        (_make_record_bytes(owner_body='"host":"h","pid":1,"create_time":-0'), _SAMPLE_TOKEN),
        (_make_record_bytes(owner_body='"host":"h","pid":1,"create_time":1e400'), _SAMPLE_TOKEN),
        (
            _make_record_bytes(fmt='"xflock/v1.1"', extra_top=',"huge":1e400'),
            _SAMPLE_TOKEN,
        ),
        (
            _make_record_bytes(fmt='"xflock/v1.1"', extra_top=',"bad":NaN'),
            _SAMPLE_TOKEN,
        ),
        (
            _make_record_bytes(fmt='"xflock/v1.1"', extra_top=',"bad":-Infinity'),
            _SAMPLE_TOKEN,
        ),
        # Surrogates: valid pair vs lone/reversed/high+ascii.
        (_make_record_bytes(owner_body=r'"host":"ok\uD83D\uDE00host","pid":1'), _SAMPLE_TOKEN),
        (_make_record_bytes(owner_body=r'"host":"bad\uD800host","pid":1'), _SAMPLE_TOKEN),
        (_make_record_bytes(owner_body=r'"host":"bad\uDC00host","pid":1'), _SAMPLE_TOKEN),
        (_make_record_bytes(owner_body=r'"host":"bad\uDE00\uD83D","pid":1'), _SAMPLE_TOKEN),
        (_make_record_bytes(owner_body=r'"host":"bad\uD800\u0041","pid":1'), _SAMPLE_TOKEN),
        (
            _make_record_bytes(fmt='"xflock/v1.1"', extra_top=r',"ext":"\uD800"'),
            _SAMPLE_TOKEN,
        ),
        # Duplicate keys.
        (
            _make_record_bytes(owner_body='"host":"h","pid":0,"pid":42'),
            _SAMPLE_TOKEN,
        ),
        (
            _make_record_bytes(owner_body='"host":"h","pid":42,"pid":0'),
            _SAMPLE_TOKEN,
        ),
        (
            f'{{"format":"xflock/v2.0","format":"xflock/v1.0","token":"{_SAMPLE_TOKEN}",'
            f'"owner":{{"host":"h","pid":1}}}}'.encode(),
            _SAMPLE_TOKEN,
        ),
        (
            f'{{"format":"xflock/v1.0","format":"xflock/v2.0","token":"{_SAMPLE_TOKEN}",'
            f'"owner":{{"host":"h","pid":1}}}}'.encode(),
            _SAMPLE_TOKEN,
        ),
        # BOM, invalid UTF-8, trailing garbage.
        (b"\xef\xbb\xbf" + base_for_size, _SAMPLE_TOKEN),
        (b'{"a":"\xff"}', _SAMPLE_TOKEN),
        (base_for_size + b" trailing", _SAMPLE_TOKEN),
        # Nested unknown v1.1 keys & unsupported v2.0.
        (
            _make_record_bytes(
                fmt='"xflock/v1.1"',
                extra_top=',"meta":{"nested":[1,true,null,"ok",{"k":2}]}',
                owner_body='"host":"h","pid":7,"ext":{"arr":[1,2,3]}',
            ),
            _SAMPLE_TOKEN,
        ),
        (_make_record_bytes(fmt='"xflock/v2.0"'), _SAMPLE_TOKEN),
        (_make_record_bytes(fmt='"xflock/v0.1"'), _SAMPLE_TOKEN),
        (_make_record_bytes(fmt='"xflock/v01.0"'), _SAMPLE_TOKEN),
        # Deep nesting > 128 (top-level object, array, and inside `owner` — tests DoS depth guard).
        ((b'{"a":' * 150) + b"1" + (b"}" * 150), _SAMPLE_TOKEN),
        ((b"[" * 200) + (b"]" * 200), _SAMPLE_TOKEN),
        ((b'{"a":' * 1500) + b"1" + (b"}" * 1500), _SAMPLE_TOKEN),
        (
            b'{"format":"xflock/v1.1","token":"'
            + _SAMPLE_TOKEN.encode()
            + b'","owner":'
            + (b'{"a":' * 200)
            + b"1"
            + (b"}" * 200)
            + b"}",
            _SAMPLE_TOKEN,
        ),
        # Portable XF-JSN-01 reader budget inside otherwise VALID v1.1 owner envelopes:
        # depth 128 (root + 127 containers) accepted, depth 129 rejected, 4,301-digit
        # unknown RFC 8259 integer accepted, and malformed leading-zero big integer rejected.
        (
            _make_record_bytes(
                fmt='"xflock/v1.1"',
                extra_top=',"ext":' + ("[" * 127) + "1" + ("]" * 127),
            ),
            _SAMPLE_TOKEN,
        ),
        (
            _make_record_bytes(
                fmt='"xflock/v1.1"',
                extra_top=',"ext":' + ("[" * 128) + "1" + ("]" * 128),
            ),
            _SAMPLE_TOKEN,
        ),
        (
            _make_record_bytes(
                fmt='"xflock/v1.1"',
                extra_top=',"ext":' + ('{"a":' * 127) + "1" + ("}" * 127),
            ),
            _SAMPLE_TOKEN,
        ),
        (
            _make_record_bytes(
                fmt='"xflock/v1.1"',
                extra_top=',"ext":' + ('{"a":' * 128) + "1" + ("}" * 128),
            ),
            _SAMPLE_TOKEN,
        ),
        (
            _make_record_bytes(
                fmt='"xflock/v1.1"',
                extra_top=',"big":' + ("9" * 4301),
            ),
            _SAMPLE_TOKEN,
        ),
        (
            _make_record_bytes(
                fmt='"xflock/v1.1"',
                extra_top=',"big":0' + ("9" * 4300),
            ),
            _SAMPLE_TOKEN,
        ),
    ]
    out: list[dict[str, Any]] = []
    if n >= len(curated):
        out.extend({"raw_hex": raw.hex(), "filename_token": ftok} for raw, ftok in curated)
    else:
        for raw, ftok in rng.sample(curated, k=min(n // 2, len(curated))):
            out.append({"raw_hex": raw.hex(), "filename_token": ftok})

    while len(out) < n:
        kind = rng.randint(0, 9)
        tok = _rand_valid_token(rng)
        ftok: str | None = rng.choice([tok, tok, None, _ALT_TOKEN])
        if kind == 0:
            # Valid randomized v1.x record with exact u64 start_ticks and optional fields.
            minor = rng.choice([0, 1, 2, rng.randint(0, 999_999_999)])
            pid = rng.choice([1, 42, 0x7FFF_FFFF, 0xFFFF_FFFF, rng.randint(1, 0xFFFF_FFFF)])
            ticks = rng.choice(
                [
                    None,
                    0,
                    9_007_199_254_740_991,
                    9_007_199_254_740_993,
                    18_446_744_073_709_551_615,
                    rng.randint(0, 18_446_744_073_709_551_615),
                ]
            )
            ct = rng.choice(
                [None, 0.001, 1_700_000_000, 1_700_000_000.125, round(rng.uniform(1.0, 2e9), 3)]
            )
            parts = [f'"host":"worker-{rng.randint(1, 99)}"', f'"pid":{pid}']
            if ticks is not None:
                parts.append(f'"start_ticks":{ticks}')
            if ct is not None:
                parts.append(f'"create_time":{ct}')
            if rng.random() < 0.5:
                parts.append(f'"machine_id":"{_MACHINE_A}"')
            if rng.random() < 0.5:
                parts.append(f'"boot_id":"{_UUID_A}"')
            extra_top = ""
            if rng.random() < 0.5:
                extra_top = f',"lock_name":{rng.choice(_LOCK_NAME_VALUES)}'
            if minor > 0:
                depth = rng.randint(1, 8)
                nested = ("[" * depth) + "1" + ("]" * depth)
                extra_top += f',"v1x_ext":{nested}'
            raw = _make_record_bytes(
                fmt=f'"xflock/v1.{minor}"',
                token=f'"{tok}"',
                owner_body=",".join(parts),
                extra_top=extra_top,
            )
        elif kind == 1:
            # Invalid numeric types/bounds on pid, start_ticks, create_time.
            field = rng.choice(["pid", "start_ticks", "create_time"])
            bad_val = rng.choice(
                [
                    "0",
                    "-1",
                    "-0",
                    "1.0",
                    "1e2",
                    "1e400",
                    "true",
                    "false",
                    '"42"',
                    "4294967296",
                    "18446744073709551616",
                    "1" + ("0" * 400),
                    "null",
                ]
            )
            if field == "pid":
                body = f'"host":"h","pid":{bad_val}'
            else:
                body = f'"host":"h","pid":1,"{field}":{bad_val}'
            raw = _make_record_bytes(token=f'"{tok}"', owner_body=body)
        elif kind == 2:
            # Format mutations (supported & unsupported).
            fmt_raw = rng.choice(
                [
                    '"xflock/v2.0"',
                    '"xflock/v0.0"',
                    '"xflock/v01.1"',
                    '"xflock/v1.0.0"',
                    '"xflock/v1000000000.0"',
                    '"xflock/v1.1000000000"',
                    '""',
                    "null",
                    "123",
                    f'"bad-format-{"x" * 80}"',
                    '"xflock/v1.0"',
                ]
            )
            raw = _make_record_bytes(fmt=fmt_raw, token=f'"{tok}"')
        elif kind == 3:
            # Surrogate escape mutations in schema vs unknown keys.
            esc = rng.choice(
                [
                    r"\uD800",
                    r"\uDBFF",
                    r"\uDC00",
                    r"\uDFFF",
                    r"\uD83D\uDE00",
                    r"\uDE00\uD83D",
                    r"\uD800\u0041",
                    r"\uD800\uD83D\uDE00",
                ]
            )
            where = rng.choice(["host", "machine_id", "format", "unknown"])
            if where == "host":
                raw = _make_record_bytes(token=f'"{tok}"', owner_body=f'"host":"a{esc}b","pid":1')
            elif where == "machine_id":
                raw = _make_record_bytes(
                    token=f'"{tok}"',
                    owner_body=f'"host":"h","pid":1,"machine_id":"a{esc}b"',
                )
            elif where == "format":
                raw = _make_record_bytes(fmt=f'"xflock/{esc}"', token=f'"{tok}"')
            else:
                raw = _make_record_bytes(
                    fmt='"xflock/v1.1"',
                    token=f'"{tok}"',
                    extra_top=f',"ext":"a{esc}b"',
                )
        elif kind == 4:
            # RFC 8259 syntax violations & raw binary noise.
            raw = rng.choice(
                [
                    b"",
                    b"[]",
                    b"null",
                    b"true",
                    b"123",
                    b'"hello"',
                    b'{"format":"xflock/v1.0",}',
                    b"{'format':'xflock/v1.0'}",
                    _make_record_bytes(token=f'"{tok}"', owner_body='"host":"h","pid":01'),
                    _make_record_bytes(token=f'"{tok}"') + b" ,",
                    b"\xef\xbb\xbf" + _make_record_bytes(token=f'"{tok}"'),
                    b'{"host":"h\x01","pid":1}',
                    bytes(rng.randint(0, 255) for _ in range(rng.randint(1, 64))),
                ]
            )
        elif kind == 5:
            raw = _make_name_pair_record(rng, tok)
        elif kind == 6:
            # Duplicate keys with conflicting validity.
            if rng.random() < 0.5:
                raw = _make_record_bytes(
                    token=f'"{tok}"',
                    owner_body=f'"host":"h","pid":{rng.choice([0, -1, 1.0])},"pid":7',
                )
            else:
                raw = _make_record_bytes(
                    token=f'"{tok}"',
                    owner_body=f'"host":"h","pid":7,"pid":{rng.choice([0, -1, 1.0])}',
                )
        elif kind == 7:
            # Optional text field mutations (empty, forbidden char, 255 vs 256 chars, int).
            opt_key = rng.choice(["machine_id", "boot_id", "pidns", "timens"])
            val = rng.choice(
                [
                    "null",
                    '""',
                    "123",
                    f'"{"a" * 255}"',
                    f'"{"a" * 256}"',
                    r'"bad\nval"',
                    r'"bad\u202eval"',
                    '"valid-id"',
                ]
            )
            raw = _make_record_bytes(
                token=f'"{tok}"', owner_body=f'"host":"h","pid":1,"{opt_key}":{val}'
            )
        elif kind == 8:
            # 64 KiB boundary variations (65535, 65536, 65537).
            target_len = rng.choice([65_535, 65_536, 65_537, 65_600])
            rec = _make_record_bytes(token=f'"{tok}"')
            raw = rec + b" " * max(0, target_len - len(rec))
        else:
            # Deep nesting variations (> 128 on root object/array or nested `owner` object).
            d = rng.randint(130, 1500)
            shape = rng.randint(0, 2)
            if shape == 0:
                raw = (b'{"x":' * d) + b"0" + (b"}" * d)
            elif shape == 1:
                raw = (b"[" * d) + (b"]" * d)
            else:
                nested_owner = ('{"k":' * d) + "1" + ("}" * d)
                raw = f'{{"format":"xflock/v1.1","token":"{tok}","owner":{nested_owner}}}'.encode()
        out.append({"raw_hex": raw.hex(), "filename_token": ftok})
    return out


def _gen_serialize_inputs(rng: random.Random, n: int) -> list[dict[str, Any]]:
    """
    The fields of an owner record to write. A `create_time` is the text of a float, because the JSON
    reader of the Rust evaluator does not round every number to the nearest float.
    """
    texts = [
        "app.lock",
        _UUID_A,
        "a b",
        'quote " and \\ backslash',
        "\b\t\n\f\r\x00\x1f\x7f\x85",
        "</script>",
        "é\u2028\u2029\ufeff\uffff",
        "\U0001f600",
        "",
        "x" * 255,
    ]
    out: list[dict[str, Any]] = []
    while len(out) < n:
        create_time = rng.choice(
            [
                None,
                1_700_000_000.0,
                1_700_000_000.25,
                5e-324,
                1e-07,
                0.1 + 0.2,
                2.0**53,
                1e16,
                1e21,
                1.7976931348623157e308,
                rng.uniform(0.0, 2e9),
            ]
        )
        ticks = rng.choice([None, 0, 2**53 + 1, 2**64 - 1, rng.randint(0, 2**64 - 1)])
        out.append(
            {
                "lock_name": rng.choice(texts),
                "token": _rand_valid_token(rng),
                "owner": {
                    "host": rng.choice(texts),
                    "pid": rng.choice([1, 0x7FFF_FFFF, 0xFFFF_FFFF, rng.randint(1, 100_000)]),
                    "machine_id": rng.choice([None, _MACHINE_A, *texts]),
                    "boot_id": rng.choice([None, "boot:1700000000", *texts]),
                    "pidns": rng.choice([None, _INIT_PIDNS, *texts]),
                    "timens": rng.choice([None, _TIMENS_A, *texts]),
                    "start_ticks_str": None if ticks is None else str(ticks),
                    "create_time": None if create_time is None else repr(create_time),
                },
            }
        )
    return out


def _gen_hmac_inputs(rng: random.Random, n: int) -> list[dict[str, Any]]:
    curated: list[dict[str, Any]] = [
        {"op": "hash", "raw_hex": b"".hex()},
        {"op": "hash", "raw_hex": b"0123456789abcdef0123456789abcdef".hex()},
        {"op": "hash", "raw_hex": (b"\xab" * 16).hex()},
        {"op": "hash", "raw_hex": (b"\xcd" * 63).hex()},
        {"op": "hash", "raw_hex": (b"\xef" * 64).hex()},
        {"op": "hash", "raw_hex": (b"\x12" * 65).hex()},
        {"op": "hash", "raw_hex": (b"\x34" * 128).hex()},
        {"op": "linux", "raw_hex": b"0123456789abcdef0123456789abcdef\n".hex()},
        {"op": "linux", "raw_hex": b" \t\x0b\x0c0123456789abcdef0123456789abcdef\r\n ".hex()},
        {"op": "linux", "raw_hex": (b"0" * 32).hex()},
        {"op": "linux", "raw_hex": b"0123456789ABCDEF0123456789ABCDEF".hex()},
        {"op": "linux", "raw_hex": b"01234567-89ab-cdef-0123-456789abcdef".hex()},
        {"op": "linux", "raw_hex": b"0123456789abcdef0123456789abcdeg".hex()},
        {"op": "linux", "raw_hex": b"".hex()},
        {"op": "windows", "raw": "B5C3A1E2-7F4D-4E21-9A6B-3C8D2E1F0A9B"},
        {"op": "windows", "raw": "  \tB5C3A1E2-7F4D-4E21-9A6B-3C8D2E1F0A9B \r\n\x00\x00"},
        {"op": "windows", "raw": "   \t\x00\x00"},
        {"op": "windows", "raw": ""},
        {"op": "windows", "raw": "abc\x00def\x00"},
        {"op": "windows", "raw": "\u00a0guid\u00a0"},
        {"op": "macos", "uuid_hex": bytes.fromhex("b5c3a1e27f4d4e219a6b3c8d2e1f0a9b").hex()},
        {"op": "macos", "uuid_hex": (b"\x00" * 16).hex()},
        {"op": "macos", "uuid_hex": (b"\x01" * 15).hex()},
        {"op": "macos", "uuid_hex": (b"\x01" * 17).hex()},
    ]
    out: list[dict[str, Any]] = []
    if n >= len(curated):
        out.extend(curated)
    else:
        out.extend(rng.sample(curated, k=min(n // 2, len(curated))))

    ws_bytes = [b"", b" ", b"\t", b"\n", b"\r\n", b"\x0b\x0c"]
    while len(out) < n:
        op = rng.choice(["hash", "linux", "windows", "macos"])
        if op == "hash":
            length = rng.choice([0, 1, 16, 32, 63, 64, 65, 128, rng.randint(2, 140)])
            raw = bytes(rng.randint(0, 255) for _ in range(length))
            out.append({"op": "hash", "raw_hex": raw.hex()})
        elif op == "linux":
            variant = rng.randint(0, 4)
            if variant == 0:
                hex32 = "".join(rng.choices("0123456789abcdef", k=32)).encode("ascii")
                raw = rng.choice(ws_bytes) + hex32 + rng.choice(ws_bytes)
            elif variant == 1:
                hex32 = "".join(rng.choices("0123456789ABCDEF", k=32)).encode("ascii")
                raw = hex32
            elif variant == 2:
                # Hyphens or wrong length.
                length = rng.choice([0, 16, 31, 33, 36])
                raw = "".join(rng.choices("0123456789abcdef-", k=length)).encode("ascii")
            elif variant == 3:
                # Non-hex or raw non-ASCII bytes.
                raw = "".join(rng.choices("0123456789abcdefgz", k=32)).encode("ascii")
            else:
                raw = b"0" * 32 + rng.choice(ws_bytes)
            out.append({"op": "linux", "raw_hex": raw.hex()})
        elif op == "windows":
            ws = rng.choice(["", " ", "\t", " \r\n", "\x0b\x0c"])
            nuls = "\x00" * rng.randint(0, 3)
            body = rng.choice(
                [
                    "",
                    "   ",
                    "B5C3A1E2-7F4D-4E21-9A6B-3C8D2E1F0A9B",
                    "".join(rng.choices("0123456789abcdefABCDEF-", k=rng.randint(1, 40))),
                    f"id-{rng.randint(1, 999)}-é-中",
                ]
            )
            out.append({"op": "windows", "raw": f"{ws}{body}{ws}{nuls}"})
        else:
            length = rng.choice([0, 15, 16, 16, 16, 17])
            raw = (
                b"\x00" * 16
                if length == 16 and rng.random() < 0.15
                else bytes(rng.randint(0, 255) for _ in range(length))
            )
            out.append({"op": "macos", "uuid_hex": raw.hex()})
    return out


# Characters that a standard library may split at or strip, though they do not separate the fields
# of `/proc` text.
_NO_SEPARATORS = "\r\x0b\x0c\x1c\x85\xa0\u2028\u3000\ufeff"


def _other_spellings(number: str) -> list[str]:
    """Texts that some integer parser takes for `number`, and no kernel writes."""
    return [
        f"+{number}",
        f"-{number}",
        f" {number}",
        f"{number}\n",
        f"0{number}",
        f"{number}.0",
        f"{number[:1]}_{number[1:]}",
        number.translate({ord("0") + d: 0x0660 + d for d in range(10)}),  # Arabic-Indic digits.
        number.translate({ord("0") + d: 0xFF10 + d for d in range(10)}),  # Fullwidth digits.
        "",
    ]


def _respell(rng: random.Random, number: str) -> str:
    return rng.choice(_other_spellings(number)) if rng.random() < 0.25 else number


def _confuse_separators(rng: random.Random, text: str) -> str:
    """Often put a character of `_NO_SEPARATORS` beside or in place of a separator of `text`."""
    if rng.random() < 0.6:
        return text
    at = rng.choice([m.start() for m in re.finditer("[ \t\n]", text)])
    return text[:at] + rng.choice(_NO_SEPARATORS) + text[at + rng.randint(0, 1) :]


def _make_proc_stat_line(
    comm: str, state: str, num_threads: str, ticks: str, *, trailing_fields: int = 2
) -> str:
    # After `) `: field[0]=state, fields[1..16]=16 zeros, field[17]=num_threads,
    # field[18]=0, field[19]=starttime (ticks), plus trailing fields.
    zeros = " ".join(["0"] * 16)
    tail = (" " + " ".join(["0"] * trailing_fields)) if trailing_fields > 0 else ""
    return f"42 ({comm}) {state} {zeros} {num_threads} 0 {ticks}{tail}\n"


def _gen_proc_mount_inputs(rng: random.Random, n: int) -> list[dict[str, Any]]:
    curated: list[dict[str, Any]] = [
        {
            "op": "proc_stat",
            "raw": _make_proc_stat_line("my (app) v2) final", "R", "4", "500"),
            "clk_tck": 100,
            "boot_time_s": 1_700_000_000,
        },
        {
            "op": "proc_stat",
            "raw": _make_proc_stat_line("line1\nline2", "S", "1", "12345"),
            "clk_tck": 100,
            "boot_time_s": 1_700_000_000,
        },
        {
            "op": "proc_stat",
            "raw": _make_proc_stat_line("z1", "Z", "1", "100"),
            "clk_tck": 100,
            "boot_time_s": 1_700_000_000,
        },
        {
            "op": "proc_stat",
            "raw": _make_proc_stat_line("z2", "Z", "2", "100"),
            "clk_tck": 100,
            "boot_time_s": 1_700_000_000,
        },
        {
            "op": "proc_stat",
            "raw": _make_proc_stat_line("zbad", "Z", "bad", "100"),
            "clk_tck": 100,
            "boot_time_s": 1_700_000_000,
        },
        {
            "op": "proc_stat",
            "raw": _make_proc_stat_line("deadX", "X", "1", "100"),
            "clk_tck": 100,
            "boot_time_s": 1_700_000_000,
        },
        {
            "op": "proc_stat",
            "raw": _make_proc_stat_line("deadx", "x", "1", "100"),
            "clk_tck": 100,
            "boot_time_s": 1_700_000_000,
        },
        {
            "op": "proc_stat",
            "raw": _make_proc_stat_line("badticks", "S", "1", "notanint"),
            "clk_tck": 100,
            "boot_time_s": 1_700_000_000,
        },
        {
            "op": "proc_stat",
            "raw": _make_proc_stat_line("bigticks", "S", "1", "18446744073709551615"),
            "clk_tck": 100,
            "boot_time_s": None,
        },
        {"op": "proc_stat", "raw": "no rparen here", "clk_tck": 100, "boot_time_s": 1_700_000_000},
        {"op": "proc_stat", "raw": "42 (short) S 0 0 0\n", "clk_tck": 100, "boot_time_s": None},
        {"op": "nstgid", "status": "Name:\tpython\nNStgid:\t42\n", "pid": 42},
        {"op": "nstgid", "status": "Name:\tpython\nNStgid:\t12345\t1\n", "pid": 1},
        {"op": "nstgid", "status": "Name:\tevil\rNStgid:\t42\nNStgid:\t99\t42\n", "pid": 42},
        {"op": "nstgid", "status": "Name:\tevil\u2028NStgid:\t42\n", "pid": 42},
        {"op": "nstgid", "status": "Name:\tpython\nPid:\t42\n", "pid": 42},
        {"op": "btime", "proc_stat": "cpu 1 2\nbtime 1700000000\n"},
        {"op": "btime", "proc_stat": "intr 0\rbtime 999\nbtime 1700000123\n"},
        {"op": "btime", "proc_stat": "btime notanint\n"},
        {"op": "btime", "proc_stat": "cpu 1 2\nprocesses 5\n"},
        {"op": "unescape", "raw": r"/mnt/my\040disk\134sub\400end"},
        {"op": "unescape", "raw": r"/a\011b\012c\777d\\040e\089f\12"},
        {
            "op": "covers",
            "mountinfo": "22 1 0:21 / /proc\\040sys rw - proc proc rw\n",
            "target_posix": "/proc sys",
        },
        {
            "op": "covers",
            "mountinfo": "22 1 0:21 / /proc/sys/kernel/random/boot_id ro - tmpfs tmpfs ro\n",
            "target_posix": "/proc/sys/kernel/random/boot_id",
        },
        {
            "op": "covers",
            "mountinfo": "short line\n\n22 1 0:21 / /other rw - ext4 /dev/sda1 rw\n",
            "target_posix": "/proc",
        },
    ]
    out: list[dict[str, Any]] = []
    if n >= len(curated):
        out.extend(curated)
    else:
        out.extend(rng.sample(curated, k=min(n // 2, len(curated))))

    while len(out) < n:
        op = rng.choice(["proc_stat", "nstgid", "btime", "fdinfo", "fstype", "unescape", "covers"])
        if op == "proc_stat":
            if rng.random() < 0.12:
                raw = rng.choice(["42 (trunc) S 0 1 2", "missing_paren", "42 (eof)", "42 () "])
            else:
                comm = rng.choice(
                    [
                        "worker",
                        "my app (1)",
                        "a) b (c)",
                        "multi\nline\rcomm",
                        "",
                        "spaced  name",
                    ]
                )
                state = rng.choice(["R", "S", "D", "T", "Z", "Z", "X", "x"])
                nthreads = rng.choice(["-1", "0", "1", "2", "16", "bad", *_other_spellings("1")])
                ticks = rng.choice(
                    [
                        "0",
                        "1",
                        str(rng.randint(10, 10_000_000)),
                        str(rng.randint(2**53, 2**64 - 1)),
                        str(2**64 - 1),
                        str(2**64),
                        "9" * 5000,
                        "bad_ticks",
                    ]
                )
                raw = _make_proc_stat_line(
                    comm,
                    state,
                    nthreads,
                    _respell(rng, ticks),
                    trailing_fields=rng.choice([0, 1, 3]),
                )
                raw = _confuse_separators(rng, raw)
            clk_tck = rng.choice([0, -1, 100, 250, 1000])
            btime_s = rng.choice(
                [None, 0, 1_700_000_000, rng.randint(1_500_000_000, 1_900_000_000)]
            )
            out.append({"op": "proc_stat", "raw": raw, "clk_tck": clk_tck, "boot_time_s": btime_s})
        elif op == "nstgid":
            pid = rng.choice([1, 42, 9999, rng.randint(1, 100_000)])
            spoof_sep = rng.choice(["\r", "\u2028", "\u0085"])
            variant = rng.randint(0, 6)
            if variant == 0:
                status = f"Name:\tapp\nPid:\t{pid}\nNStgid:\t{pid}\n"
            elif variant == 1:
                status = f"Name:\tapp\nNStgid:\t{pid + 100}\t{pid}\n"
            elif variant == 2:
                status = f"Name:\tevil{spoof_sep}NStgid:\t{pid}\nNStgid:\t{pid + 1}\n"
            elif variant == 3:
                status = f"Name:\tapp\nNStgid:\t{rng.choice(['', '   ', str(pid + 5)])}\n"
            elif variant == 4:
                status = f"Name:\tevil{spoof_sep}NStgid:\t{pid}\nPid:\t{pid}\n"
            else:
                blank = rng.choice(["\t", " ", " \t "])
                line = f"NStgid:{blank}{_respell(rng, str(pid))}{rng.choice(['', blank])}\n"
                status = f"Name:\tapp\n{_confuse_separators(rng, line)}Pid:\t{pid}\n"
            out.append({"op": "nstgid", "status": status, "pid": pid})
        elif op == "btime":
            variant = rng.randint(0, 5)
            if variant <= 2:
                seconds = [0, rng.randint(1_000_000_000, 2_000_000_000), 10**15 - 1, 10**15]
                bt = _respell(rng, str(rng.choice(seconds)))
                ws = rng.choice([" ", "   ", " \t"])
                line = _confuse_separators(rng, f"btime{ws}{bt}\n")
                proc_stat = f"cpu 1 2 3\n{line}processes 10\n"
            elif variant == 3:
                sep = rng.choice(["\r", "\u2028", "\u0085"])
                proc_stat = (
                    f"intr 0{sep}btime 111\nbtime {rng.randint(1_600_000_000, 1_800_000_000)}\n"
                )
            elif variant == 4:
                proc_stat = f"cpu 1 2\nbtime {rng.choice(['bad', '', '12.5', 'xyz'])}\n"
            else:
                proc_stat = "cpu 1 2 3\nprocesses 42\n"
            out.append({"op": "btime", "proc_stat": proc_stat})
        elif op == "fdinfo":
            key = rng.choice([*["mnt_id"] * 4, "mnt_idx", "MNT_ID", " mnt_id", "mnt_id "])
            value = rng.choice(["22", "1234", "", " ", "22 33", "22:33"])
            blank = rng.choice(["\t", " ", "", "\t \t"])
            line = f"{key}:{blank}{value}{rng.choice(['', '', ' '])}\n"
            lines = ["pos:\t0\n", _confuse_separators(rng, line), "mnt_id\n", "\n"]
            if rng.random() < 0.3:
                lines.append("mnt_id:\t99\n")
            rng.shuffle(lines)
            out.append({"op": "fdinfo", "fdinfo": "".join(lines)})
        elif op == "fstype":
            fstype = rng.choice([*["ext4"] * 4, "", "fuse.sshfs", "-"])
            dash = rng.choice([*[" - "] * 6, " ", "", " -", "- ", "  -  ", "\t-\t", " - a - "])
            options = rng.choice(["rw", "rw shared:1", "rw shared:1 master:2"])
            lines = [
                f"{rng.choice(['22', '022', '22x', ' 22'])} 1 0:21 / /a {options}{dash}{fstype} /dev/a rw",
                "2 1 0:22 / /b rw - xfs /dev/b rw",
                f"22 1 0:23 / /c rw{dash}{fstype}",
                rng.choice(["", "22"]),
            ]
            rng.shuffle(lines)
            out.append(
                {
                    "op": "fstype",
                    "mountinfo": _confuse_separators(rng, "\n".join(lines) + "\n"),
                    "mount_id": rng.choice([*["22"] * 6, "2", "", "3", "22 1"]),
                }
            )
        elif op == "unescape":
            pieces = rng.choices(
                [
                    "/mnt",
                    "dir",
                    r"\040",
                    r"\011",
                    r"\012",
                    r"\134",
                    r"\400",
                    r"\525",
                    r"\777",
                    r"\\040",
                    r"\08",
                    r"\12",
                    "\\",
                    "café",
                ],
                k=rng.randint(1, 6),
            )
            out.append({"op": "unescape", "raw": "".join(pieces)})
        else:
            mp = rng.choice(
                [
                    "/proc",
                    r"/proc\040dir",
                    r"/a\134b",
                    r"/u\400path",
                    "/proc/sys/kernel/random/boot_id",
                    "/",
                ]
            )
            target = rng.choice(
                [
                    "/proc",
                    "/proc dir",
                    r"/a\b",
                    "/u\u0100path",
                    "/proc/sys/kernel/random/boot_id",
                    "/nope",
                    "/",
                ]
            )
            lines = [
                "bad short",
                "",
                f"10 1 0:1 / {mp} rw - tmpfs tmpfs rw",
                "11 1 0:2 / /var/tmp rw - ext4 /dev/vda1 rw",
            ]
            rng.shuffle(lines)
            out.append(
                {
                    "op": "covers",
                    "mountinfo": _confuse_separators(rng, "\n".join(lines) + "\n"),
                    "target_posix": target,
                }
            )
    return out


def _gen_local_fs_inputs(rng: random.Random, n: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    while len(out) < n:
        op = rng.choice(["linux", "macos", "windows", "drive_root"])
        if op == "linux":
            magic = rng.choice([*sorted(_proto._LINUX_LOCAL_FS_MAGICS), 0x6969, 0, 2**32, None])
            fstype = rng.choice(
                [*sorted(_proto._LINUX_LOCAL_FSTYPES), "nfs4", "EXT4", " xfs", "", None]
            )
            out.append({"op": "linux", "magic": magic, "fstype": fstype})
        elif op == "macos":
            name = rng.choice([*sorted(_proto._MACOS_LOCAL_FS_TYPES), b"smbfs", b"apf", b""])
            raw = rng.choice(
                [
                    name,
                    name.upper(),
                    name + b"\x00\xff",
                    b"\x00" + name,
                    b" " + name,
                    # The same characters if only seven bits of a byte count.
                    bytes([*(b | 0x80 for b in name[:1]), *name[1:]]),
                ]
            )
            flags = rng.choice([0x1000, 0x1000, 0x8020_1000, 0xFFFF_FFFF, 0, 0xFFFF_EFFF])
            out.append({"op": "macos", "flags": flags, "fstype_hex": raw.hex()})
        elif op == "windows":
            root = rng.choice(["C:\\", "C:\\", "", None])
            out.append({"op": "windows", "root": root, "type": rng.choice([3, 3, 2, 4, 0, None])})
        else:
            prefix = rng.choice(
                [
                    "",
                    "",
                    "\\\\?\\",
                    "//?/",
                    "\\\\.\\",
                    "//./",
                    "\\\\?/",
                    "\\??\\",
                    "\\\\",
                    "\\",
                    " ",
                ]
            )
            drive = rng.choice(
                ["C:", "z:", "C:", "UNC", "unc", "Unc", "1:", "é:", "\u212a:", "CC:", ""]
            )
            tail = rng.choice(
                ["", "\\", "/", "\\dir\\app.lock", "/dir/app.lock", "app.lock", "\\\\"]
            )
            out.append({"op": "drive_root", "path": f"{prefix}{drive}{tail}"})
    return out


def _rand_boot_seconds_pair(rng: random.Random) -> tuple[str, str]:
    """Two `boot:<seconds>` values close to each other, the first often not spelled canonically."""
    seconds = rng.choice([0, 9, 100, 1_700_000_000, 999_999_999_999_997])
    near = str(max(0, seconds + rng.randint(-7, 7)))
    spelling = rng.choice([*[near] * 4, *_other_spellings(near)])
    return f"boot:{spelling}", f"boot:{seconds}"


# JSON has no such numbers, so a case has them as text.
_NON_FINITE = ("NaN", "Infinity", "-Infinity")


def _gen_rule6_inputs(rng: random.Random, n: int) -> list[dict[str, Any]]:
    curated: list[dict[str, Any]] = [
        # Stage 1: Linux timens "" (TIMENS_UNSUPPORTED) vs None vs matching timens.
        {
            "op": "scope",
            "owner": {
                "host": "worker-01",
                "pid": 42,
                "machine_id": _MACHINE_A,
                "boot_id": _UUID_A,
                "pidns": _INIT_PIDNS,
                "timens": None,
                "start_ticks_str": "500",
                "create_time": None,
            },
            "local": {
                "platform": "linux",
                "host": "worker-01",
                "machine_id": _MACHINE_A,
                "pidns": _INIT_PIDNS,
                "boot_id": _UUID_A,
                "timens": "",
            },
            "token_utc": 1_700_000_000.0,
        },
        {
            "op": "scope",
            "owner": {
                "host": "worker-01",
                "pid": 42,
                "machine_id": _MACHINE_A,
                "boot_id": _UUID_A,
                "pidns": _INIT_PIDNS,
                "timens": None,
                "start_ticks_str": "500",
                "create_time": None,
            },
            "local": {
                "platform": "linux",
                "host": "worker-01",
                "machine_id": _MACHINE_A,
                "pidns": _INIT_PIDNS,
                "boot_id": _UUID_A,
                "timens": None,
            },
            "token_utc": 1_700_000_000.0,
        },
        # Stage 1: Linux earlier boot check vs non-initial pidns vs generic host.
        {
            "op": "scope",
            "owner": {
                "host": "worker-01",
                "pid": 42,
                "machine_id": _MACHINE_A,
                "boot_id": _UUID_A,
                "pidns": _INIT_PIDNS,
                "timens": _TIMENS_A,
                "start_ticks_str": "500",
                "create_time": 1_700_000_000.0,
            },
            "local": {
                "platform": "linux",
                "host": "worker-01",
                "machine_id": _MACHINE_A,
                "pidns": _INIT_PIDNS,
                "boot_id": _UUID_B,
                "timens": _TIMENS_A,
            },
            "token_utc": 1_700_000_000.0,
        },
        {
            "op": "scope",
            "owner": {
                "host": "localhost",
                "pid": 42,
                "machine_id": _MACHINE_A,
                "boot_id": _UUID_A,
                "pidns": _INIT_PIDNS,
                "timens": _TIMENS_A,
                "start_ticks_str": "500",
                "create_time": 1_700_000_000.0,
            },
            "local": {
                "platform": "linux",
                "host": "localhost",
                "machine_id": _MACHINE_A,
                "pidns": _INIT_PIDNS,
                "boot_id": _UUID_B,
                "timens": _TIMENS_A,
            },
            "token_utc": 1_700_000_000.0,
        },
        # Stage 1: Windows high PID > 2^31 - 1 vs POSIX rejection.
        {
            "op": "scope",
            "owner": {
                "host": "win-01",
                "pid": 0x8000_0000,
                "machine_id": _MACHINE_B,
                "boot_id": "boot:1700000000",
                "pidns": None,
                "timens": None,
                "start_ticks_str": None,
                "create_time": 1_700_000_000.0,
            },
            "local": {
                "platform": "win32",
                "host": "win-01",
                "machine_id": _MACHINE_B,
                "pidns": None,
                "boot_id": "boot:1700009999",
                "timens": None,
            },
            "token_utc": 1_700_000_000.0,
        },
        {
            "op": "scope",
            "owner": {
                "host": "mac-01",
                "pid": 0x8000_0000,
                "machine_id": _MACHINE_B,
                "boot_id": _UUID_A,
                "pidns": None,
                "timens": None,
                "start_ticks_str": None,
                "create_time": 1_700_000_000.0,
            },
            "local": {
                "platform": "darwin",
                "host": "mac-01",
                "machine_id": _MACHINE_B,
                "pidns": None,
                "boot_id": _UUID_A_UPPER,
                "timens": None,
            },
            "token_utc": 1_700_000_000.0,
        },
        # Stage 2a: earlier_boot margin boundaries & non-local FS.
        {
            "op": "earlier_boot",
            "is_verified_local_fs": True,
            "boot_time_utc": 1_700_000_100.0,
            "token_utc": 1_700_000_039.999,
        },
        {
            "op": "earlier_boot",
            "is_verified_local_fs": True,
            "boot_time_utc": 1_700_000_100.0,
            "token_utc": 1_700_000_040.0,
        },
        {
            "op": "earlier_boot",
            "is_verified_local_fs": False,
            "boot_time_utc": 1_700_000_100.0,
            "token_utc": 1_700_000_000.0,
        },
        # Stage 2b: Linux create_time-only never-dead vs darwin/win32 dead.
        {
            "op": "pid_probe",
            "platform": "linux",
            "outcome": {
                "state": "alive",
                "actual_create_time": 2000.0,
                "actual_start_ticks_str": None,
            },
            "expected_create_time": 1000.0,
            "expected_start_ticks_str": None,
        },
        {
            "op": "pid_probe",
            "platform": "darwin",
            "outcome": {
                "state": "alive",
                "actual_create_time": 2000.0,
                "actual_start_ticks_str": None,
            },
            "expected_create_time": 1000.0,
            "expected_start_ticks_str": None,
        },
        {
            "op": "pid_probe",
            "platform": "linux",
            "outcome": {
                "state": "alive",
                "actual_create_time": None,
                "actual_start_ticks_str": "18446744073709551615",
            },
            "expected_create_time": None,
            "expected_start_ticks_str": "18446744073709551614",
        },
        # Boot ID matching boundaries.
        {
            "op": "boot_match",
            "platform": "linux",
            "recorded": _UUID_A,
            "current": _UUID_A_UPPER,
        },
        {
            "op": "boot_match",
            "platform": "darwin",
            "recorded": "boot:1700000000",
            "current": "boot:1700000005",
        },
        {
            "op": "boot_match",
            "platform": "darwin",
            "recorded": "boot:1700000000",
            "current": "boot:1700000006",
        },
        # At most 15 digits are a number of seconds.
        {
            "op": "boot_match",
            "platform": "darwin",
            "recorded": "boot:999999999999999",
            "current": "boot:1000000000000000",
        },
        # A `create_time` at both ends of the tolerance.
        *(
            {
                "op": "pid_probe",
                "platform": "darwin",
                "outcome": {
                    "state": "alive",
                    "actual_create_time": 1_700_000_000.0,
                    "actual_start_ticks_str": None,
                },
                "expected_create_time": 1_700_000_000.0 + difference,
                "expected_start_ticks_str": None,
            }
            for difference in (-1.0, 1.0)
        ),
    ]
    out: list[dict[str, Any]] = []
    if n >= len(curated):
        out.extend(curated)
    else:
        out.extend(rng.sample(curated, k=min(n // 2, len(curated))))

    platforms = ["linux", "darwin", "win32", "other"]
    hosts = ["worker-01", "worker-02", "localhost", "LOCALHOST", "(none)", "", "bad\nhost"]
    mids = [_MACHINE_A, _MACHINE_B, None]
    boots = [
        _UUID_A,
        _UUID_A_UPPER,
        _UUID_B,
        "boot:1700000000",
        "boot:1700000005",
        "boot:1700000006",
        None,
    ]
    pidnss = [_INIT_PIDNS, _OTHER_PIDNS, None]
    local_timenss = [_TIMENS_A, _TIMENS_B, "", None]
    owner_timenss = [_TIMENS_A, _TIMENS_B, None]
    pids = [0, 1, 42, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF]
    ticks_choices: list[str | None] = [
        None,
        "0",
        "100",
        "101",
        "9007199254740993",
        "9007199254740994",
        "18446744073709551615",
    ]

    while len(out) < n:
        op = rng.choices(
            ["scope", "earlier_boot", "pid_probe", "boot_match"],
            weights=[40, 20, 25, 15],
            k=1,
        )[0]
        if op == "scope":
            plat = rng.choice(platforms)
            same_host = rng.random() < 0.75
            lhost = rng.choice(hosts)
            ohost = lhost if same_host else rng.choice(hosts)
            lmid = rng.choice(mids)
            omid = lmid if rng.random() < 0.8 else rng.choice(mids)
            lpidns = (
                rng.choice(pidnss) if plat == "linux" else rng.choice([None, None, _INIT_PIDNS])
            )
            opidns = lpidns if rng.random() < 0.8 else rng.choice(pidnss)
            lboot = rng.choice(boots)
            oboot = lboot if rng.random() < 0.5 else rng.choice(boots)
            ltimens = rng.choice(local_timenss) if plat == "linux" else None
            otimens = (
                (None if ltimens == "" else ltimens)
                if rng.random() < 0.7
                else rng.choice(owner_timenss)
            )
            out.append(
                {
                    "op": "scope",
                    "owner": {
                        "host": ohost,
                        "pid": rng.choice(pids),
                        "machine_id": omid,
                        "boot_id": oboot,
                        "pidns": opidns,
                        "timens": otimens,
                        "start_ticks_str": rng.choice(ticks_choices),
                        "create_time": rng.choice(
                            [None, 1_700_000_000.0, 1_700_000_500.25, rng.choice(_NON_FINITE)]
                        ),
                    },
                    "local": {
                        "platform": plat,
                        "host": lhost,
                        "machine_id": lmid,
                        "pidns": lpidns,
                        "boot_id": lboot,
                        "timens": ltimens,
                    },
                    "token_utc": rng.choice(
                        [None, 1_700_000_000.0, 1_699_999_000.5, rng.choice(_NON_FINITE)]
                    ),
                }
            )
        elif op == "earlier_boot":
            bt = rng.choice([None, 1_700_000_100.0, 2_000_000_000.0])
            if bt is None:
                tu = rng.choice([None, 1_699_999_000.0])
            else:
                delta = rng.choice([-3600.0, -60.5, -60.001, -60.0, -59.999, 0.0, 30.0, None])
                tu = None if delta is None else bt + delta
            if rng.random() < 0.25:
                bt = rng.choice([bt, *_NON_FINITE])
                tu = rng.choice([tu, *_NON_FINITE])
            out.append(
                {
                    "op": "earlier_boot",
                    "is_verified_local_fs": rng.choice([True, False]),
                    "boot_time_utc": bt,
                    "token_utc": tu,
                }
            )
        elif op == "pid_probe":
            plat = rng.choice(platforms)
            state = rng.choices(["alive", "dead", "unknown"], weights=[75, 15, 10], k=1)[0]
            base_ct = 1_700_000_000.0
            act_ct = rng.choice([None, base_ct, base_ct, base_ct, rng.choice(_NON_FINITE)])
            exp_delta = rng.choice([None, -5.0, -1.5, -1.0, -0.5, 0.0, 0.5, 1.0, 1.5, 5.0])
            exp_ct = None if exp_delta is None else base_ct + exp_delta
            if rng.random() < 0.15:
                exp_ct = rng.choice(_NON_FINITE)
            out.append(
                {
                    "op": "pid_probe",
                    "platform": plat,
                    "outcome": {
                        "state": state,
                        "actual_create_time": act_ct,
                        "actual_start_ticks_str": rng.choice(ticks_choices),
                    },
                    "expected_create_time": exp_ct,
                    "expected_start_ticks_str": rng.choice(ticks_choices),
                }
            )
        else:
            pair = [rng.choice([*boots, "boot:abc", "not-a-uuid"]) for _ in range(2)]
            if rng.random() < 0.7:
                pair = list(_rand_boot_seconds_pair(rng))
                rng.shuffle(pair)
            out.append(
                {
                    "op": "boot_match",
                    "platform": rng.choice(platforms),
                    "recorded": pair[0],
                    "current": pair[1],
                }
            )
    return out


# Windows takes a path with this prefix as it is, without resolving `.` or empty components.
_LITERAL_PREFIX = "\\\\?\\"


def _flavour(win: bool) -> type[PurePath]:
    return PureWindowsPath if win else PurePosixPath


def _gen_lock_path_inputs(rng: random.Random, n: int) -> list[dict[str, Any]]:
    """
    Lock paths with the path rules (`win`) and the working directory that apply to them.

    Two forms with a known difference are left out (see `fs-policy-matrix.md`): a path relative to
    another drive, which TypeScript refuses, and a `.` or empty component after `\\\\?\\`, which
    only Python removes.
    """
    names = [
        *["app.lock"] * 6,
        "a",
        "x y.lock",
        "café.lock",
        "\U0001f512",
        "x" * 255,
        # Not lock names.
        "C:x.lock",
        ":x.lock",
        "x.lock::$INDEX_ALLOCATION",
        "",
        ".",
        "..",
        "app.lock.",
        "app.lock ",
        "NUL",
        "com1.lock",
        "a\u202eb",
        "a\x00b",
        ".app.lock.LOCKTMP",
        "x" * 256,
    ]
    out: list[dict[str, Any]] = []
    while len(out) < n:
        win = rng.random() < 0.6
        middle = rng.choices(["dir", "café", "C:", "C:d", ":d", ".", "..", ""], k=rng.randint(0, 2))
        if win:
            prefix = rng.choice(
                [
                    "",
                    ".\\",
                    "\\",
                    "C:",
                    "C:\\",
                    "1:\\",
                    "é:",
                    "\\:",
                    "\\\\server\\share\\",
                    "\\\\\\server\\share\\",
                    "\\\\?\\",
                    "\\\\?\\C:\\",
                    "\\\\?\\UNC\\server\\",
                    "\\\\?\\UNC\\server\\share\\",
                    "\\\\.\\C:\\",
                ]
            )
            sep = rng.choice("\\/")
        else:
            prefix = rng.choice(["", "./", "/", "//", "a\\b/", "C:\\", "/C:/"])
            sep = "/"
        raw = prefix + sep.join([*middle, rng.choice(names)]) + sep * rng.choice([0, 0, 0, 1, 2])
        if win:
            cwds = ["C:\\", "C:\\work", "C:\\work\\x"]
            if not raw.startswith("C:"):
                cwds += [
                    "1:\\work",
                    "\\\\server\\share",
                    "\\\\server\\share\\",
                    "\\\\server\\share\\dir",
                    "\\\\?\\C:\\work",
                    "\\\\?\\UNC\\server\\share\\dir",
                ]
        else:
            cwds = ["/", "/work", "/work/x", "/we\\ird"]
        cwd = rng.choice(cwds)
        literal = win and _LITERAL_PREFIX in {raw[:4], cwd[:4]}
        if literal and (prefix == ".\\" or {"", "."} & set(middle)):
            continue
        out.append({"win": win, "cwd": cwd, "raw": raw})
    return out


def generate_cases(*, seed: int, count: int) -> list[dict[str, Any]]:
    """Generate `count` deterministic Layer 0 differential fuzz cases across all families."""
    if count <= 0:
        raise ValueError(f"count must be positive, got {count}")
    rng = random.Random(seed)
    base, rem = divmod(count, len(ALL_FAMILIES))
    quotas = {fam: base + (1 if idx < rem else 0) for idx, fam in enumerate(ALL_FAMILIES)}

    generators = {
        "token": _gen_token_inputs,
        "name": _gen_name_inputs,
        "file_name": _gen_file_name_inputs,
        "owner_json": _gen_owner_json_inputs,
        "serialize": _gen_serialize_inputs,
        "hmac": _gen_hmac_inputs,
        "proc_mount": _gen_proc_mount_inputs,
        "local_fs": _gen_local_fs_inputs,
        "rule6": _gen_rule6_inputs,
        "lock_path": _gen_lock_path_inputs,
    }

    cases: list[dict[str, Any]] = []
    idx = 0
    for fam in ALL_FAMILIES:
        quota = quotas[fam]
        if quota == 0:
            continue
        for inp in generators[fam](rng, quota):
            cases.append({"id": f"{idx:04d}:{fam}", "family": fam, "input": inp})
            idx += 1
    return cases


# ---- In-Process Python Layer 0 Evaluator ----


def _parse_opt_int(raw: Any) -> int | None:
    return int(raw) if isinstance(raw, str) else None


def _parse_opt_float(raw: Any) -> float | None:
    return None if raw is None else float(raw)


def _owner_fields(raw: dict[str, Any]) -> dict[str, object]:
    return {
        "host": str(raw["host"]),
        "pid": int(raw["pid"]),
        "machine_id": raw["machine_id"],
        "boot_id": raw["boot_id"],
        "pidns": raw["pidns"],
        "timens": raw["timens"],
        "start_ticks": _parse_opt_int(raw["start_ticks_str"]),
        "create_time": _parse_opt_float(raw["create_time"]),
    }


def evaluate_python_case(case: dict[str, Any]) -> dict[str, Any]:
    """Evaluate one Layer 0 fuzz case directly against `xflock._protocol`."""
    family = str(case["family"])
    inp = cast("dict[str, Any]", case["input"])

    if family == "token":
        raw = str(inp["raw"])
        return {
            "valid": _proto._is_valid_token(raw),
            "timestamp_utc": _proto._parse_token_timestamp_utc(raw),
        }

    if family == "name":
        raw = str(inp["raw"])
        return {
            "valid_lock_name": _proto._is_valid_lock_name(raw),
            "text_non_empty": _proto._is_text_field(raw, allow_empty=False),
            "text_allow_empty": _proto._is_text_field(raw, allow_empty=True),
        }

    if family == "file_name":
        recognizers = {
            "owner": _proto._OWNER_FILE_RE,
            "stage": _proto._STAGE_ENTRY_RE,
            "retire": _proto._RETIRE_ENTRY_RE,
            "clean": _proto._CLEAN_ENTRY_RE,
        }
        found = {kind: regex.fullmatch(inp["raw"]) for kind, regex in recognizers.items()}
        return {kind: match and match.group(1) for kind, match in found.items()}

    if family == "serialize":
        written = _proto._serialize_owner_record(
            inp["lock_name"], inp["token"], _owner_fields(inp["owner"])
        )
        return {"written": written.decode()}

    if family == "owner_json":
        raw_bytes = bytes.fromhex(str(inp["raw_hex"]))
        ftok = cast("str | None", inp["filename_token"])
        info, detail = _proto._parse_owner_record_with_detail(raw_bytes, filename_token=ftok)
        if info is None:
            return {
                "valid": False,
                "unsupported_format": detail.startswith(_proto._UNSUPPORTED_FORMAT_DETAIL),
            }
        owner = cast("dict[str, Any]", info["owner"])
        ticks = owner["start_ticks"]
        ct = owner["create_time"]
        return {
            "valid": True,
            "unsupported_format": False,
            "format": str(info["format"]),
            "token": str(info["token"]),
            "lock_name": name if isinstance(name := info.get("lock_name"), str) else None,
            "owner": {
                "host": str(owner["host"]),
                "pid": int(owner["pid"]),
                "machine_id": owner["machine_id"],
                "boot_id": owner["boot_id"],
                "pidns": owner["pidns"],
                "timens": owner["timens"],
                "start_ticks_str": str(ticks) if ticks is not None else None,
                "create_time": float(ct) if ct is not None else None,
            },
        }

    if family == "hmac":
        op = str(inp["op"])
        if op == "hash":
            raw_b = bytes.fromhex(str(inp["raw_hex"]))
            return {"machine_id": _proto._hash_machine_id(raw_b)}
        if op == "linux":
            raw_b = bytes.fromhex(str(inp["raw_hex"]))
            norm = _proto._normalize_linux_machine_id(raw_b)
            if norm is None:
                return {"normalized_hex": None, "machine_id": None}
            return {
                "normalized_hex": norm.hex(),
                "machine_id": _proto._hash_machine_id(norm),
            }
        if op == "windows":
            norm = _proto._normalize_windows_machine_id(str(inp["raw"]))
            if norm is None:
                return {"normalized_hex": None, "machine_id": None}
            return {
                "normalized_hex": norm.hex(),
                "machine_id": _proto._hash_machine_id(norm),
            }
        if op == "macos":
            raw_b = bytes.fromhex(str(inp["uuid_hex"]))
            fmt = _proto._format_macos_machine_id(raw_b)
            if fmt is None:
                return {"formatted_hex": None, "machine_id": None}
            return {
                "formatted_hex": fmt.hex(),
                "machine_id": _proto._hash_machine_id(fmt),
            }
        raise ValueError(f"unknown hmac op: {op!r}")

    if family == "proc_mount":
        op = str(inp["op"])
        if op == "proc_stat":
            parsed = _proto._parse_linux_proc_stat(
                str(inp["raw"]),
                clk_tck=int(inp["clk_tck"]),
                boot_time_s=cast("int | None", inp["boot_time_s"]),
            )
            if parsed is None:
                return {"parsed": None}
            alive, ct, ticks = parsed
            return {
                "parsed": {
                    "alive": alive,
                    "create_time": ct,
                    "start_ticks_str": str(ticks) if ticks is not None else None,
                }
            }
        if op == "nstgid":
            return {"result": _proto._nstgid_names_only(str(inp["status"]), int(inp["pid"]))}
        if op == "btime":
            return {"btime": _proto._parse_linux_btime(str(inp["proc_stat"]))}
        if op == "fdinfo":
            return {"mount_id": _proto._parse_linux_fdinfo_mnt_id(inp["fdinfo"])}
        if op == "fstype":
            return {
                "fstype": _proto._parse_linux_mountinfo_fstype(inp["mountinfo"], inp["mount_id"])
            }
        if op == "unescape":
            return {"unescaped": _proto._unescape_mountinfo_path(str(inp["raw"]))}
        if op == "covers":
            return {
                "covered": _proto._mountinfo_covers_path(
                    str(inp["mountinfo"]), str(inp["target_posix"])
                )
            }
        raise ValueError(f"unknown proc_mount op: {op!r}")

    if family == "local_fs":
        op = str(inp["op"])
        if op == "linux":
            return {"local": _proto._is_linux_local_fs(inp["magic"], inp["fstype"])}
        if op == "macos":
            raw_fstype = bytes.fromhex(inp["fstype_hex"])
            return {"local": _proto._is_macos_local_fs(inp["flags"], raw_fstype)}
        if op == "windows":
            return {"local": _proto._is_windows_local_fs(inp["root"], inp["type"])}
        if op == "drive_root":
            return {"root": _proto._win_drive_root(inp["path"])}
        raise ValueError(f"unknown local_fs op: {op!r}")

    if family == "rule6":
        op = str(inp["op"])
        if op == "scope":
            loc = cast("dict[str, Any]", inp["local"])
            local = _proto._LocalLivenessScope(
                platform=cast("_proto._PlatformOS", loc["platform"]),
                host=str(loc["host"]),
                machine_id=cast("str | None", loc["machine_id"]),
                pidns=cast("str | None", loc["pidns"]),
                boot_id=cast("str | None", loc["boot_id"]),
                timens=cast("str | None", loc["timens"]),
            )
            dec = _proto._evaluate_liveness_scope(
                _owner_fields(inp["owner"]),
                local,
                token_utc=_parse_opt_float(inp["token_utc"]),
            )
            return {
                "action": dec.action,
                "need_create_time": dec.need_create_time,
            }
        if op == "earlier_boot":
            verdict = _proto._evaluate_earlier_boot(
                is_verified_local_fs=bool(inp["is_verified_local_fs"]),
                boot_time_utc=_parse_opt_float(inp["boot_time_utc"]),
                token_utc=_parse_opt_float(inp["token_utc"]),
            )
            return {"verdict": verdict}
        if op == "pid_probe":
            out_raw = cast("dict[str, Any]", inp["outcome"])
            outcome = _proto._PidProbeOutcome(
                state=cast("Literal['alive', 'dead', 'unknown']", out_raw["state"]),
                actual_create_time=_parse_opt_float(out_raw["actual_create_time"]),
                actual_start_ticks=_parse_opt_int(out_raw["actual_start_ticks_str"]),
            )
            verdict = _proto._evaluate_pid_probe(
                cast("_proto._PlatformOS", inp["platform"]),
                outcome,
                expected_create_time=_parse_opt_float(inp["expected_create_time"]),
                expected_start_ticks=_parse_opt_int(inp["expected_start_ticks_str"]),
            )
            return {"verdict": verdict}
        if op == "boot_match":
            plat = cast("_proto._PlatformOS", inp["platform"])
            rec = cast("str | None", inp["recorded"])
            cur = cast("str | None", inp["current"])
            return {
                "matched": _proto._boot_ids_match(rec, cur),
                "recorded_exact": rec is not None and _proto._is_exact_boot_id_for_os(rec, plat),
                "current_exact": cur is not None and _proto._is_exact_boot_id_for_os(cur, plat),
            }
        raise ValueError(f"unknown rule6 op: {op!r}")

    if family == "lock_path":
        try:
            text = _proto._anchor_lock_path(inp["raw"], cwd=lambda: inp["cwd"], win=inp["win"])
        except ValueError:
            return {"valid": False, "anchored": None}
        return {"valid": True, "anchored": str(_flavour(inp["win"])(text))}

    raise ValueError(f"unknown family: {family!r}")


def evaluate_python_batch(cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {"id": c["id"], "family": c["family"], "output": evaluate_python_case(c)} for c in cases
    ]


# ---- Subprocess Rust and TypeScript Evaluators ----


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    # Split strictly on LF so Unicode line separators (U+2028, U+2029, U+0085) inside JSON
    # strings never split a record across lines.
    for line in path.read_text(encoding="utf-8").split("\n"):
        stripped = line.strip()
        if stripped:
            records.append(cast("dict[str, Any]", json.loads(stripped)))
    return records


def evaluate_rust_batch(input_jsonl: Path, work_dir: Path) -> list[dict[str, Any]]:
    output_jsonl = work_dir / "rust_out.jsonl"
    env = dict(os.environ)
    env["XFLOCK_DIFF_FUZZ_INPUT"] = str(input_jsonl)
    env["XFLOCK_DIFF_FUZZ_OUTPUT"] = str(output_jsonl)
    cmd = [
        "cargo",
        "test",
        "--manifest-path",
        str(RUST_MANIFEST),
        "--locked",
        "--lib",
        "protocol::tests::diff_fuzz_layer0_batch",
        "--",
        "--exact",
    ]
    res = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(
            f"Rust evaluator failed (rc={res.returncode}):\n"
            f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}"
        )
    if not output_jsonl.is_file():
        raise RuntimeError(f"Rust evaluator did not produce {output_jsonl}")
    return _read_jsonl(output_jsonl)


def evaluate_typescript_batch(input_jsonl: Path, work_dir: Path) -> list[dict[str, Any]]:
    tsc_cli = TS_ROOT / "node_modules" / "typescript" / "bin" / "tsc"
    if not tsc_cli.is_file():
        raise RuntimeError(
            f"TypeScript compiler not found at {tsc_cli}; run `pnpm --dir typescript install --frozen-lockfile` first"
        )
    build_dir = work_dir / "ts_build"
    build_dir.mkdir(parents=True, exist_ok=True)
    (build_dir / "package.json").write_text('{"type":"module"}\n', encoding="utf-8")

    compile_cmd = [
        "node",
        str(tsc_cli),
        "tests/diff_fuzz_eval.ts",
        "--outDir",
        str(build_dir),
        "--rootDir",
        ".",
        "--module",
        "NodeNext",
        "--moduleResolution",
        "NodeNext",
        "--target",
        "ES2022",
        "--lib",
        "ES2022,ESNext.Disposable",
        "--skipLibCheck",
        "--strict",
        "--noEmit",
        "false",
    ]
    comp = subprocess.run(compile_cmd, cwd=TS_ROOT, capture_output=True, text=True, check=False)
    if comp.returncode != 0:
        raise RuntimeError(
            f"TypeScript compile failed (rc={comp.returncode}):\n"
            f"stdout:\n{comp.stdout}\nstderr:\n{comp.stderr}"
        )

    eval_js = build_dir / "tests" / "diff_fuzz_eval.js"
    output_jsonl = work_dir / "ts_out.jsonl"
    run_res = subprocess.run(
        ["node", str(eval_js), str(input_jsonl), str(output_jsonl)],
        capture_output=True,
        text=True,
        check=False,
    )
    if run_res.returncode != 0:
        raise RuntimeError(
            f"TypeScript evaluator failed (rc={run_res.returncode}):\n"
            f"stdout:\n{run_res.stdout}\nstderr:\n{run_res.stderr}"
        )
    if not output_jsonl.is_file():
        raise RuntimeError(f"TypeScript evaluator did not produce {output_jsonl}")
    return _read_jsonl(output_jsonl)


# ---- Canonical Normalization & Cross-Language Comparison ----


_FLOAT_FIELD_NAMES = frozenset({"timestamp_utc", "create_time"})


def normalize_output(value: object, *, field_name: str | None = None) -> Any:
    """Normalize JSON output so float vs whole-number serialization agrees across languages."""
    if isinstance(value, dict):
        d = cast("dict[str, Any]", value)
        return {k: normalize_output(v, field_name=k) for k, v in sorted(d.items())}
    if isinstance(value, list):
        return [normalize_output(item) for item in cast("list[Any]", value)]
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return value
    if isinstance(value, float):
        return 0.0 if value == 0.0 else value
    if isinstance(value, int):
        if field_name in _FLOAT_FIELD_NAMES:
            f = float(value)
            return 0.0 if f == 0.0 else f
        return value
    return value


def _values_equal(left: object, right: object) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left == right
    if left is None or right is None:
        return left is right
    if isinstance(left, float) or isinstance(right, float):
        if not (isinstance(left, float) and isinstance(right, float)):
            return False
        return math.isfinite(left) and left == right
    if isinstance(left, dict) or isinstance(right, dict):
        if not (isinstance(left, dict) and isinstance(right, dict)):
            return False
        ld = cast("dict[str, object]", left)
        rd = cast("dict[str, object]", right)
        if ld.keys() != rd.keys():
            return False
        return all(_values_equal(ld[k], rd[k]) for k in ld)
    if isinstance(left, list) or isinstance(right, list):
        if not (isinstance(left, list) and isinstance(right, list)):
            return False
        ll = cast("list[object]", left)
        rl = cast("list[object]", right)
        return len(ll) == len(rl) and all(_values_equal(a, b) for a, b in zip(ll, rl, strict=True))
    return type(left) is type(right) and bool(left == right)


def _langs_for_case(case: dict[str, Any], langs: list[str]) -> list[str]:
    """
    The languages that evaluate `case`: all of them, except that Rust lets the system it runs on
    anchor a path, so it takes only the lock paths that are absolute by the rules of this host.
    Windows also resolves `..` in them, which the other languages leave in the path, and decides on
    a server or a share without a name.
    """
    if case["family"] == "lock_path":
        inp = case["input"]
        if inp["win"]:
            path = inp["raw"].replace("/", "\\")
            drive, root, rest = _proto._win_split_root(path)
            nameless = "\\\\" in (drive + root)[1:]
            comparable = drive and root and not nameless and ".." not in rest.split("\\")
        else:
            comparable = inp["raw"].startswith("/")
        if inp["win"] != (os.name == "nt") or not comparable:
            return [lang for lang in langs if lang != "rust"]
    return langs


def _comparable_output(case: dict[str, Any], output: object) -> Any:
    if case["family"] == "serialize":
        # The languages may spell a value in different ways, but a reader must get the same one.
        text = cast("dict[str, str]", output)["written"]
        try:
            return normalize_output(json.loads(text))
        except ValueError:
            return {"not JSON": text}
    out = normalize_output(output)
    if case["family"] == "owner_json" and re.search("[\ud800-\udfff]", out.get("lock_name") or ""):
        out["lock_name"] = None  # Rust cannot hold it (see `docs/xflock-notes.md`).
    if case["family"] == "lock_path" and out.get("anchored") is not None:
        # Python drops the `.` and empty components of a path; the other languages keep them.
        win = case["input"]["win"]
        if not (win and out["anchored"].startswith(_LITERAL_PREFIX)):
            out["anchored"] = str(_flavour(win)(out["anchored"]))
    return out


def compare_batches(
    cases: list[dict[str, Any]],
    per_lang_records: dict[str, list[dict[str, Any]]],
    langs: list[str],
) -> list[Divergence]:
    """Compare normalized outputs across `langs` for every case, returning any divergences."""
    case_langs = [_langs_for_case(case, langs) for case in cases]
    for lang in langs:
        found = len(per_lang_records[lang])
        expected = sum(lang in evaluating for evaluating in case_langs)
        if found != expected:
            raise RuntimeError(f"Language {lang!r} returned {found} records, expected {expected}")

    divergences: list[Divergence] = []
    records = {lang: iter(per_lang_records[lang]) for lang in langs}
    for case, evaluating in zip(cases, case_langs, strict=True):
        cid = str(case["id"])
        fam = str(case["family"])
        norm_by_lang: dict[str, Any] = {}
        for lang in evaluating:
            rec = next(records[lang])
            if rec.get("id") != cid or rec.get("family") != fam:
                raise RuntimeError(
                    f"Record alignment mismatch for {lang!r}: "
                    f"got ({rec.get('id')!r}, {rec.get('family')!r}), expected ({cid!r}, {fam!r})"
                )
            norm_by_lang[lang] = _comparable_output(case, rec["output"])

        outputs = list(norm_by_lang.values())
        if any(not _values_equal(outputs[0], other) for other in outputs[1:]):
            divergences.append(
                Divergence(
                    case_id=cid,
                    family=fam,
                    case_input=cast("dict[str, Any]", case["input"]),
                    per_lang=norm_by_lang,
                )
            )
    return divergences


def format_divergence_report(
    *, seed: int, count: int, langs: list[str], divergences: list[Divergence]
) -> str:
    lines: list[str] = [
        f"DIVERGENCE DETECTED: {len(divergences)} mismatch(es) out of {count} cases "
        f"(--seed {seed} --count {count} --langs {','.join(langs)})"
    ]
    for div in divergences[:10]:
        lines.append(f"  case_id: {div.case_id} (family={div.family})")
        lines.append(f"  input:   {json.dumps(div.case_input, sort_keys=True, ensure_ascii=False)}")
        for lang, output in div.per_lang.items():
            lines.append(f"  {lang:>10}: {json.dumps(output, sort_keys=True, ensure_ascii=False)}")
    if len(divergences) > 10:
        lines.append(f"  ... ({len(divergences) - 10} more divergences omitted)")
    return "\n".join(lines)


def _inject_synthetic_mutation(
    records: list[dict[str, Any]], *, case_index: int = 0
) -> tuple[list[dict[str, Any]], str]:
    """Return a deep copy of `records` with a guaranteed semantic mutation at `case_index`."""
    mutated = copy.deepcopy(records)
    target = mutated[case_index]
    out = cast("dict[str, Any]", target["output"])
    flipped = False
    for key, val in out.items():
        if isinstance(val, bool):
            out[key] = not val
            flipped = True
            break
    if not flipped:
        out["__synthetic_divergence__"] = "injected"
    return mutated, str(target["id"])


def parse_langs(raw: str) -> list[str]:
    parts = [p.strip().lower() for p in raw.split(",") if p.strip()]
    if not parts:
        raise ValueError("--langs must specify at least one language")
    deduped: list[str] = []
    for p in parts:
        if p not in ALL_LANGS:
            raise ValueError(f"unsupported language {p!r}; expected subset of {ALL_LANGS}")
        if p not in deduped:
            deduped.append(p)
    return deduped


def evaluate_languages(
    cases: list[dict[str, Any]], langs: list[str]
) -> dict[str, list[dict[str, Any]]]:
    """Evaluate `cases` across every language in `langs`."""
    results: dict[str, list[dict[str, Any]]] = {}
    with tempfile.TemporaryDirectory(prefix="xflock-diff-fuzz-") as tmp_str:
        work_dir = Path(tmp_str)

        def write_input(lang: str) -> Path:
            input_jsonl = work_dir / f"{lang}_input.jsonl"
            lines = [
                json.dumps(c, separators=(",", ":"), ensure_ascii=True)
                for c in cases
                if _langs_for_case(c, [lang])
            ]
            input_jsonl.write_text("\n".join(lines) + "\n", encoding="utf-8")
            return input_jsonl

        if "python" in langs:
            results["python"] = evaluate_python_batch(cases)
        if "rust" in langs:
            results["rust"] = evaluate_rust_batch(write_input("rust"), work_dir)
        if "typescript" in langs:
            results["typescript"] = evaluate_typescript_batch(write_input("typescript"), work_dir)
    return results


def _run_comparison_outcome(
    *,
    seed: int,
    cases: list[dict[str, Any]],
    per_lang: dict[str, list[dict[str, Any]]],
    langs: list[str],
) -> tuple[int, str]:
    divergences = compare_batches(cases, per_lang, langs)
    if divergences:
        return 1, format_divergence_report(
            seed=seed, count=len(cases), langs=langs, divergences=divergences
        )
    family_counts: dict[str, int] = {}
    for c in cases:
        fam = str(c["family"])
        family_counts[fam] = family_counts.get(fam, 0) + 1
    counts_str = ", ".join(f"{fam}={family_counts.get(fam, 0)}" for fam in ALL_FAMILIES)
    return 0, (
        f"diff-fuzz PASS: {len(cases)} cases agreed across [{','.join(langs)}] "
        f"(--seed {seed}; {counts_str})"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Seeded 3-way Layer 0 differential fuzzer across Python, Rust, and TypeScript."
    )
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--count", type=int, default=DEFAULT_COUNT)
    parser.add_argument(
        "--langs",
        type=str,
        default=",".join(ALL_LANGS),
        help="Comma-separated languages from {python,rust,typescript} (default: all 3).",
    )
    parser.add_argument(
        "--self-test-detect-divergence",
        action="store_true",
        help=(
            "Mandatory negative probe: verify clean baseline parity, then inject a synthetic "
            "1-case mutation into one language's response and assert diff_fuzz detects it with "
            "nonzero exit, exact seed, case ID, and per-language diff."
        ),
    )
    parser.add_argument(
        "--inject-divergence",
        type=str,
        default=None,
        help=argparse.SUPPRESS,
    )
    args = parser.parse_args(argv)

    langs = parse_langs(args.langs)
    cases = generate_cases(seed=args.seed, count=args.count)
    per_lang = evaluate_languages(cases, langs)

    if args.self_test_detect_divergence:
        if len(langs) < 2:
            print(
                "FAIL: --self-test-detect-divergence requires at least 2 languages",
                file=sys.stderr,
            )
            return 1
        base_rc, base_msg = _run_comparison_outcome(
            seed=args.seed, cases=cases, per_lang=per_lang, langs=langs
        )
        if base_rc != 0:
            print(
                f"FAIL: baseline parity failed before negative probe:\n{base_msg}",
                file=sys.stderr,
            )
            return 1

        target_lang = langs[-1]
        mutated_per_lang = dict(per_lang)
        mutated_records, mutated_case_id = _inject_synthetic_mutation(
            per_lang[target_lang], case_index=min(len(cases) - 1, len(cases) // 3)
        )
        # Round-trip the mutated output through JSONL serialization + `_read_jsonl` so the
        # negative probe exercises the real on-disk deserialization boundary as well.
        with tempfile.TemporaryDirectory(prefix="xflock-diff-fuzz-probe-") as probe_tmp:
            mutated_jsonl = Path(probe_tmp) / f"{target_lang}_mutated_out.jsonl"
            mutated_jsonl.write_text(
                "\n".join(
                    json.dumps(r, separators=(",", ":"), ensure_ascii=True) for r in mutated_records
                )
                + "\n",
                encoding="utf-8",
            )
            mutated_per_lang[target_lang] = _read_jsonl(mutated_jsonl)
        probe_rc, probe_msg = _run_comparison_outcome(
            seed=args.seed, cases=cases, per_lang=mutated_per_lang, langs=langs
        )

        seed_token = f"--seed {args.seed}"
        has_all_langs = all(f"{lang:>10}:" in probe_msg for lang in langs)
        ok = (
            probe_rc != 0
            and seed_token in probe_msg
            and mutated_case_id in probe_msg
            and has_all_langs
        )
        if not ok:
            print(
                f"self-test-detect-divergence: FAIL (rc={probe_rc}, case={mutated_case_id})\n"
                f"{probe_msg}",
                file=sys.stderr,
            )
            return 1
        print(
            f"self-test-detect-divergence: PASS "
            f"(mutated lang={target_lang}, case_id={mutated_case_id}, "
            f"probe_exit={probe_rc}, --seed {args.seed}, baseline={len(cases)} cases)"
        )
        return 0

    if args.inject_divergence is not None:
        target = args.inject_divergence.strip().lower()
        if target not in per_lang:
            print(
                f"ERROR: --inject-divergence target {target!r} not in active langs {langs}",
                file=sys.stderr,
            )
            return 2
        per_lang[target], _ = _inject_synthetic_mutation(per_lang[target], case_index=0)

    rc, message = _run_comparison_outcome(
        seed=args.seed, cases=cases, per_lang=per_lang, langs=langs
    )
    print(message, file=sys.stdout if rc == 0 else sys.stderr)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
