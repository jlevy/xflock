"""Module entry point for `python -P -m xflock`."""

from __future__ import annotations

from xflock._cli import main

if __name__ == "__main__":
    raise SystemExit(main())
