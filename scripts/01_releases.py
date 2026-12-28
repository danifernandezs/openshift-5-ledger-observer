#!/usr/bin/env python3
"""Write releases/<version>/<arch>.json into the ledger: every release image of the observed channels.

For each channel, every version of the upgrade graph and each signed architecture, reads the release
image (manifest, config, release-manifests layer), builds the record, validates it against
schema/release.schema.json and writes it. Images already in the ledger are not downloaded again;
existing files are never rewritten (identical content is a no-op, different content is an error).

    python scripts/01_releases.py --ledger /path/to/ledger [--channel stable-5.0]... [--version 5.0.6]
                                 [--arch amd64]... [--pull-secret pull-secret.json] [--dry-run]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import graph, http, ledger, releases  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ledger", required=True, type=Path, help="path to the ledger clone (contains schema/)")
    parser.add_argument("--channel", action="append", help="channel to observe (repeatable; default: stable-5.0)")
    parser.add_argument("--version", help="only this version (default: every version of the channels)")
    parser.add_argument(
        "--arch", action="append", choices=list(releases.SIGNED_ARCHS), help="architecture (repeatable; default: all)"
    )
    parser.add_argument("--pull-secret", type=Path, help="pull secret file (only needed for private repositories)")
    parser.add_argument(
        "--all-versions",
        action="store_true",
        help=(
            "record every version of the channel graph, not only the channel's minor "
            "(e.g. the 4.22.x nodes of fast-5.0)"
        ),
    )
    parser.add_argument("--dry-run", action="store_true", help="print a summary per record; write nothing")
    args = parser.parse_args(argv)
    channels = args.channel or ["stable-5.0"]
    archs = args.arch or list(releases.SIGNED_ARCHS)

    created = unchanged = skipped = 0
    try:
        for channel in channels:
            versions = releases.discover(channel)
            if not versions:
                raise ValueError(f"{channel}: unknown channel (empty graph)")
            if args.version:
                if args.version not in versions:
                    raise ValueError(f"{channel}: version {args.version} not found in the channel graph")
                versions = {args.version: versions[args.version]}
            if not args.all_versions:
                minor = graph.minor(channel)
                before = len(versions)
                in_minor = [v for v in versions if v.split("-")[0].startswith(minor + ".")]
                versions = {v: versions[v] for v in in_minor}
                print(
                    f"{channel}: skipping {before - len(versions)} versions outside minor {minor} "
                    "(use --all-versions to record them)"
                )
            print(f"{channel}: {len(versions)} versions, architectures {', '.join(archs)}")
            for version, release in versions.items():
                for arch in archs:
                    digest = release.digests.get(graph.ARCH_SUFFIX[arch])
                    if not digest:
                        skipped += 1
                        print(f"  skipped  {version}/{arch}: no release image in the graph")
                        continue
                    rel = f"releases/{version}/{graph.ARCH_SUFFIX[arch]}.json"
                    if not args.dry_run and (args.ledger / rel).exists():
                        unchanged += 1
                        print(f"  unchanged {rel} (already in the ledger)")
                        continue
                    observed = releases.observe_image(version, arch, digest)
                    record = releases.build_record(observed, version, arch, ledger.now_iso())
                    ledger.validate(record, args.ledger, "release")
                    n = record["image_references"]["count"]
                    if args.dry_run:
                        print(f"  [dry-run] would write {rel}: {record['release_image']['digest'][:19]}..., {n} images")
                        continue
                    ledger.write_json(args.ledger, rel, record)
                    created += 1
                    print(f"  created   {rel}: {record['release_image']['digest'][:19]}..., {n} images")
    except (ledger.LedgerError, http.HttpError, OSError, ValueError, RuntimeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    if not args.dry_run:
        print(f"done: {created} created, {unchanged} unchanged, {skipped} skipped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
