#!/usr/bin/env python3
"""Write cycles/YYYY/MM/DD/<HHMMSS>.json into the ledger: what this run saw and what it added.

Collects the state after the other scripts have run: the hash of every upstream graph looked at
(channel list and each channel x architecture), the records new in the ledger (from git), counters over
the signatures and artifacts the ledger holds, the errors reported in the scripts' logs, and the chain
to the previous cycle. Always written: a cycle that found nothing new still proves the run happened
and what it saw.

    python scripts/04_cycle.py --ledger /path/to/ledger --started-at 2026-12-28T12:00:00Z
                              [--channel stable-5.0]... [--arch amd64]... [--log-dir DIR]
                              [--observer-version VERSION] [--dry-run]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import cycle, graph, http, ledger  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ledger", required=True, type=Path, help="path to the ledger clone (contains schema/)")
    parser.add_argument("--started-at", required=True, help="when the run started (ISO 8601 UTC, from run.sh)")
    parser.add_argument(
        "--channel", action="append", help="channel observed in this run (repeatable; default: stable-5.0)"
    )
    parser.add_argument(
        "--arch",
        action="append",
        choices=["amd64", "arm64", "s390x", "ppc64le"],
        help="architectures observed (repeatable; default: all signed)",
    )
    parser.add_argument("--log-dir", type=Path, help="directory with the <script>.log outputs of this run")
    parser.add_argument("--observer-version", default="unknown", help="version of this observer (e.g. git describe)")
    parser.add_argument("--dry-run", action="store_true", help="print the record; write nothing")
    args = parser.parse_args(argv)
    channels = args.channel or ["stable-5.0"]
    archs = tuple(args.arch) if args.arch else ("amd64", "arm64", "s390x", "ppc64le")

    try:
        for channel in channels:
            if not graph.releases(channel):
                raise ValueError(f"{channel}: unknown channel (empty graph)")
        path, record = cycle.build(
            args.ledger, args.started_at, ledger.now_iso(), args.observer_version, channels, archs, args.log_dir
        )
        ledger.validate(record, args.ledger, "cycle")
        if args.dry_run:
            print(f"[dry-run] would write {path}")
            print(ledger.dumps(record), end="")
            return 0
        created = ledger.write_json(args.ledger, path, record)
        g = record["graphs"]
        print(
            f"{'created' if created else 'unchanged'} {path}: "
            f"{len(record['queries'])} queries, "
            + ", ".join(f"{c} latest {g[c]['amd64']['latest']} ({g[c]['amd64']['nodes']} nodes)" for c in channels)
            + f"; added {sum(len(v) for v in record['added'].values())}, alerts {len(record['alerts'])}"
        )
    except (ledger.LedgerError, http.HttpError, OSError, ValueError, RuntimeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
