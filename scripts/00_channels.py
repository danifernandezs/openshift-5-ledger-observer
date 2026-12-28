#!/usr/bin/env python3
"""Resolve channel patterns against the official channel list; prints the channel names, space separated.

    python scripts/00_channels.py stable-5.* eus-5.*

A pattern that matches nothing is reported on stderr and skipped, so a channel that does not exist yet
(`eus-5.*` today) starts being observed the day it appears. Exit status is non-zero only when nothing
resolves at all.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import graph, http  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    patterns = sys.argv[1:] if argv is None else argv
    try:
        resolved, unmatched = graph.resolve(patterns)
        for pattern in unmatched:
            print(f"warning: no channel matches {pattern} yet", file=sys.stderr)
        if not resolved:
            print("error: no channel resolved", file=sys.stderr)
            return 1
        print(" ".join(resolved))
    except (http.HttpError, OSError, ValueError, RuntimeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
