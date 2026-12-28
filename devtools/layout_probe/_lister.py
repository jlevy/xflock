"""
Lister of `smb_list_stress.py`: `python -I -S _lister.py DIR COUNT SLOW_MS`.

Lists DIR COUNT times, timing each call. Prints `progress N` every 100 listings, then one
JSON line with the totals. A listing that finds DIR missing counts as `missing`. Standard
library only.
"""

from __future__ import annotations

import json
import os
import sys
import time


def main() -> int:
    target, count, slow_ms = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
    durations: list[float] = []
    slow: list[float] = []
    missing = 0
    errors: dict[str, int] = {}
    for i in range(count):
        t0 = time.perf_counter()
        try:
            os.listdir(target)
        except FileNotFoundError:
            missing += 1
        except OSError as exc:
            key = f"{type(exc).__name__}({exc.errno})"
            errors[key] = errors.get(key, 0) + 1
        ms = (time.perf_counter() - t0) * 1000.0
        durations.append(ms)
        if ms >= slow_ms:
            slow.append(round(ms, 1))
        if (i + 1) % 100 == 0:
            sys.stdout.write(f"progress {i + 1}\n")
            sys.stdout.flush()
    durations.sort()
    n = len(durations)
    summary = {
        "listings": n,
        "missing": missing,
        "errors": errors,
        "p50_ms": durations[n // 2] if n else None,
        "p99_ms": durations[min(n - 1, (99 * n) // 100)] if n else None,
        "max_ms": durations[-1] if n else None,
        "slow": len(slow),
        "slowest_ms": sorted(slow, reverse=True)[:10],
    }
    sys.stdout.write(json.dumps(summary) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
