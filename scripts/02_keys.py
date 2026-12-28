#!/usr/bin/env python3
"""Write keys/<hex>.json into the ledger: the keys Red Hat uses to sign a channel's latest release.

Observes the release image (ClusterImagePolicy, cosign signature bundles, GPG signature-1), builds one
key record per key with its provenance, validates each record against schema/key.schema.json and writes
it. Existing files are never rewritten: identical content is a no-op, different content is an error.

    python scripts/02_keys.py --ledger /path/to/ledger [--channel stable-5.0] [--arch amd64]
                              [--version 5.0.6] [--pull-secret pull-secret.json] [--dry-run]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import http, keys, ledger, registry, tools  # noqa: E402


def record_path(record: dict[str, Any]) -> str:
    """keys/<hex>.json: the lowercase fingerprint without its `sha256:` prefix."""
    fp = record["fingerprint"]
    return f"keys/{ledger.hex_of(fp) if fp.startswith('sha256:') else fp.lower()}.json"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ledger", required=True, type=Path, help="path to the ledger clone (contains schema/)")
    parser.add_argument("--channel", default="stable-5.0", help="channel whose latest release is observed")
    parser.add_argument("--arch", default="amd64", choices=["amd64", "arm64", "s390x", "ppc64le"])
    parser.add_argument("--version", help="observe this version instead of the channel's latest")
    parser.add_argument("--pull-secret", type=Path, help="pull secret file (only needed for private repositories)")
    parser.add_argument("--dry-run", action="store_true", help="print the records; write nothing")
    args = parser.parse_args(argv)

    try:
        pull_secret = registry.load_pull_secret(args.pull_secret) if args.pull_secret else None
        observed, manifests, sig_manifest = keys.observe_release(args.channel, args.arch, args.version, pull_secret)
        gpg = tools.gpg_version() or "MISSING"
        print(
            f"observed {observed.reference} ({observed.digest[:19]}...) "
            f"layer {manifests.layer.size} B, cosign signatures: {'yes' if sig_manifest else 'none'}, gpg: {gpg}"
        )
        records = keys.build_records(observed, manifests, sig_manifest, ledger.now_iso())
        written = 0
        for record in records:
            ledger.validate(record, args.ledger, "key")
            rel = record_path(record)
            # A key already in the ledger keeps the time it was first seen, so a re-run is a no-op.
            if not args.dry_run and (args.ledger / rel).exists():
                record["first_seen"]["at"] = ledger.read(args.ledger, rel)["first_seen"]["at"]
            roles = ", ".join(record["roles"])
            if args.dry_run:
                print(f"\n[dry-run] would write {rel}  roles={roles}")
                print(ledger.dumps(record), end="")
                continue
            created = ledger.write_json(args.ledger, rel, record)
            written += created
            print(f"{'created' if created else 'unchanged'} {rel}  {record['fingerprint'][:22]}...  roles={roles}")
        if not args.dry_run:
            print(f"done: {len(records)} key records, {written} created")
    except (ledger.LedgerError, http.HttpError, tools.ToolError, OSError, ValueError, RuntimeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
