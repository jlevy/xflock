"""
Lister of `smb_list_stress.py`: `python -I -S _lister.py DIR SECONDS INTERVAL SLOW_MS`.

Lists DIR for SECONDS, as fast as it can or, with INTERVAL > 0, once every INTERVAL seconds,
timing each call. Prints one JSON line with the totals; percentiles come from a uniform sample
of at most 100,000 calls, so that a fast local file system does not fill the memory. A listing
that finds DIR missing counts as `missing`. Standard library only.
"""

from __future__ import annotations

import json
import os
import random
import sys
import time

KEEP = 100_000


def main() -> int:
    target, seconds = sys.argv[1], float(sys.argv[2])
    interval, slow_ms = float(sys.argv[3]), float(sys.argv[4])
    durations: list[float] = []  # A uniform sample of the calls (reservoir sampling).
    rng = random.Random(os.getpid())
    count = 0
    longest = 0.0
    slow: list[float] = []
    missing = 0
    errors: dict[str, int] = {}
    start = time.monotonic()
    end = start + seconds
    while time.monotonic() < end:
        t0 = time.perf_counter()
        try:
            os.listdir(target)
        except FileNotFoundError:
            missing += 1
        except OSError as exc:
            key = f"{type(exc).__name__}({exc.errno})"
            errors[key] = errors.get(key, 0) + 1
        ms = (time.perf_counter() - t0) * 1000.0
        count += 1
        longest = max(longest, ms)
        if len(durations) < KEEP:
            durations.append(ms)
        elif (j := rng.randrange(count)) < KEEP:
            durations[j] = ms
        if ms >= slow_ms:
            slow.append(round(ms, 1))
        if interval > 0:
            next_at = start + interval * count
            time.sleep(max(0.0, min(next_at, end) - time.monotonic()))
    durations.sort()
    n = len(durations)
    summary = {
        "listings": count,
        "missing": missing,
        "errors": errors,
        "p50_ms": durations[n // 2] if n else None,
        "p99_ms": durations[min(n - 1, (99 * n) // 100)] if n else None,
        "max_ms": longest if n else None,
        "slow": len(slow),
        "slowest_ms": sorted(slow, reverse=True)[:10],
    }
    sys.stdout.write(json.dumps(summary) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
