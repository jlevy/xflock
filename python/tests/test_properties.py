"""
Repo-only Hypothesis property-based tests for `xflock` Layer 0 (`_protocol.py`).

Excluded from the PyPI sdist (`pyproject.toml` + `devtools/verify_package.py`) so standalone
sdist `pytest` runs remain zero-extra-dependency.
"""

from __future__ import annotations

import json
import math
import string
from datetime import UTC, datetime

from hypothesis import given, settings
from hypothesis import strategies as st

import xflock._protocol as proto

_BASE36 = "0123456789abcdefghijklmnopqrstuvwxyz"
_SAFE_TEXT_ALPHABET = st.characters(
    min_codepoint=0x20,
    max_codepoint=0x10FFFF,
    blacklist_categories=("Cc", "Cs"),
    blacklist_characters="\u061c\u200e\u200f\u2028\u2029"
    "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069",
)


def _format_token(dt: datetime, usec: int, rand: str) -> str:
    return f"{dt:%Y%m%dT%H%M%SZ}-{usec:06d}-{rand}"


_VALID_TOKENS = st.builds(
    _format_token,
    st.datetimes(min_value=datetime(1970, 1, 2), max_value=datetime(2100, 12, 31)),
    st.integers(min_value=0, max_value=999_999),
    st.text(alphabet=_BASE36, min_size=1, max_size=24),
)
_FORBIDDEN_CHARS = st.sampled_from(
    [chr(c) for c in range(0x00, 0x20)]
    + [chr(c) for c in range(0x7F, 0xA0)]
    + ["\u061c", "\u200e", "\u200f", "\u2028", "\u2029"]
    + [chr(c) for c in range(0x202A, 0x202F)]
    + [chr(c) for c in range(0x2066, 0x206A)]
)


@settings(max_examples=150, derandomize=True)
@given(token=_VALID_TOKENS)
def test_property_valid_tokens_round_trip_utc(token: str) -> None:
    assert proto._is_valid_token(token)
    ts = proto._parse_token_timestamp_utc(token)
    assert ts is not None
    assert math.isfinite(ts)
    assert len(token) <= 48
    assert proto._OWNER_FILE_RE.fullmatch(proto._owner_filename(token)) is not None


@settings(max_examples=150, derandomize=True)
@given(
    year=st.integers(min_value=1970, max_value=2100),
    month=st.integers(min_value=13, max_value=99),
    day=st.integers(min_value=1, max_value=99),
    rand=st.text(alphabet=_BASE36, min_size=1, max_size=12),
)
def test_property_impossible_calendar_tokens_fail_closed_utc(
    year: int, month: int, day: int, rand: str
) -> None:
    tok = f"{year:04d}{month:02d}{day:02d}T000000Z-000000-{rand}"
    assert proto._is_valid_token(tok)
    assert proto._parse_token_timestamp_utc(tok) is None


@settings(max_examples=150, derandomize=True)
@given(value=st.text(alphabet=_SAFE_TEXT_ALPHABET, min_size=1, max_size=255))
def test_property_safe_unicode_text_accepted_up_to_255_codepoints(value: str) -> None:
    assert proto._is_text_field(value, allow_empty=False)


@settings(max_examples=150, derandomize=True)
@given(
    prefix=st.text(alphabet=string.ascii_letters + string.digits + "_-", max_size=10),
    bad=_FORBIDDEN_CHARS,
    suffix=st.text(alphabet=string.ascii_letters + string.digits + "_-", max_size=10),
)
def test_property_forbidden_codepoints_always_rejected_in_text_and_lock_names(
    prefix: str, bad: str, suffix: str
) -> None:
    value = f"{prefix}{bad}{suffix}"
    assert not proto._is_text_field(value, allow_empty=True)
    assert not proto._is_valid_lock_name(value)


@settings(max_examples=150, derandomize=True)
@given(
    base=st.sampled_from(
        ["CON", "PRN", "AUX", "NUL"]
        + [f"COM{i}" for i in range(1, 10)]
        + [f"LPT{i}" for i in range(1, 10)]
    ),
    spaces=st.text(alphabet=" ", max_size=3),
    ext=st.sampled_from(["", ".lock", ".txt", ".json"]),
    lower=st.booleans(),
)
def test_property_windows_dos_reserved_names_always_rejected(
    base: str, spaces: str, ext: str, lower: bool
) -> None:
    stem = base.lower() if lower else base
    candidate = f"{stem}{spaces}{ext}"
    assert not proto._is_valid_lock_name(candidate)


@settings(max_examples=150, derandomize=True)
@given(
    token=_VALID_TOKENS,
    pid=st.integers(min_value=1, max_value=proto._MAX_WIN_PID),
    minor=st.integers(min_value=0, max_value=999),
    start_ticks=st.one_of(st.none(), st.integers(min_value=0, max_value=2**64 - 1)),
    create_time=st.one_of(
        st.none(),
        st.floats(min_value=1.0, max_value=4_000_000_000.0, allow_nan=False, allow_infinity=False),
    ),
    extra_val=st.one_of(st.none(), st.booleans(), st.integers(-100, 100), st.text(max_size=20)),
)
def test_property_v1x_owner_records_accept_valid_and_ignore_unknown_keys(
    token: str,
    pid: int,
    minor: int,
    start_ticks: int | None,
    create_time: float | None,
    extra_val: object,
) -> None:
    payload = {
        "format": f"xflock/v1.{minor}",
        "token": token,
        "future_top_level": extra_val,
        "owner": {
            "host": "worker-01",
            "pid": pid,
            "start_ticks": start_ticks,
            "create_time": create_time,
            "future_owner_field": extra_val,
        },
    }
    raw = json.dumps(payload).encode("utf-8")
    parsed = proto._parse_owner_record(raw, filename_token=token)
    assert parsed is not None
    owner = parsed["owner"]
    assert isinstance(owner, dict)
    assert owner["pid"] == pid
    assert owner["start_ticks"] == start_ticks


@settings(max_examples=150, derandomize=True)
@given(
    token=_VALID_TOKENS,
    major=st.integers(min_value=2, max_value=999_999),
    minor=st.integers(min_value=0, max_value=999),
)
def test_property_unsupported_major_versions_fail_closed(
    token: str, major: int, minor: int
) -> None:
    raw = json.dumps(
        {
            "format": f"xflock/v{major}.{minor}",
            "token": token,
            "owner": {"host": "worker-01", "pid": 42},
        }
    ).encode("utf-8")
    assert proto._parse_owner_record(raw, filename_token=token) is None


@settings(max_examples=150, derandomize=True)
@given(
    raw_bytes=st.binary(min_size=1, max_size=64),
)
def test_property_machine_id_hmac_always_32_lowercase_hex(raw_bytes: bytes) -> None:
    digest = proto._hash_machine_id(raw_bytes)
    assert len(digest) == 32
    assert all(ch in "0123456789abcdef" for ch in digest)
    assert digest == proto._hash_machine_id(raw_bytes)


@settings(max_examples=150, derandomize=True)
@given(
    expected_ct=st.floats(
        min_value=10.0, max_value=4_000_000_000.0, allow_nan=False, allow_infinity=False
    ),
    actual_ct=st.floats(
        min_value=10.0, max_value=4_000_000_000.0, allow_nan=False, allow_infinity=False
    ),
)
def test_property_linux_rule6_create_time_only_never_returns_dead(
    expected_ct: float, actual_ct: float
) -> None:
    verdict = proto._evaluate_pid_probe(
        "linux",
        proto._PidProbeOutcome("alive", actual_create_time=actual_ct, actual_start_ticks=None),
        expected_create_time=expected_ct,
        expected_start_ticks=None,
    )
    assert verdict != "dead"


@settings(max_examples=150, derandomize=True)
@given(
    boot_time=st.floats(
        min_value=1_000_000.0, max_value=3_000_000_000.0, allow_nan=False, allow_infinity=False
    ),
    delta=st.floats(min_value=-3600.0, max_value=3600.0, allow_nan=False, allow_infinity=False),
    local_fs=st.booleans(),
)
def test_property_earlier_boot_strictly_respects_local_fs_and_60s_margin(
    boot_time: float, delta: float, local_fs: bool
) -> None:
    token_utc = boot_time + delta
    verdict = proto._evaluate_earlier_boot(
        is_verified_local_fs=local_fs,
        boot_time_utc=boot_time,
        token_utc=token_utc,
    )
    if not local_fs or token_utc >= boot_time - proto._EARLIER_BOOT_MARGIN_S:
        assert verdict == "unknown"
    else:
        assert verdict == "dead"


def test_generated_token_utc_is_current_and_valid() -> None:
    before = datetime.now(UTC).timestamp() - 2.0
    tok = proto._new_lock_token()
    after = datetime.now(UTC).timestamp() + 2.0
    assert proto._is_valid_token(tok)
    ts = proto._parse_token_timestamp_utc(tok)
    assert ts is not None
    assert before <= ts <= after
