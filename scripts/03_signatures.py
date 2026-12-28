#!/usr/bin/env python3
"""Write signatures/<hex>.json and artifacts/<hex>.json into the ledger for the release records already there.

Iterates the release records in the ledger (releases/<version>/<arch>.json), observes the signatures of
each release image (cosign layers of its `.sig` tag and its `signature-1` file), verifies them with the
keys recorded in the ledger (keys/*.json), validates every record against schema/signature.schema.json
and writes the raw artifacts before the signatures. Already present artifacts and signatures are left
untouched. Fails closed: a signature whose key is not in the ledger, or a missing verification tool,
is an error and nothing is written for that image.

    python scripts/03_signatures.py --ledger /path/to/ledger [--version 5.0.6] [--arch x86_64]
                                    [--pull-secret pull-secret.json] [--dry-run]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import graph, http, ledger, registry, signatures, tools  # noqa: E402

SUFFIX_TO_ARCH = {suffix: arch for arch, suffix in graph.ARCH_SUFFIX.items()}


def load_keys(root: Path) -> signatures.KeyIndex:
    records = [ledger.read(root, p.relative_to(root).as_posix()) for p in sorted((root / "keys").glob("*.json"))]
    return signatures.KeyIndex.from_records(records)


def release_records(root: Path, version: str | None, arch: str | None) -> list[tuple[Path, dict[str, Any]]]:
    paths = sorted((root / "releases").rglob("*.json"))
    out = []
    for path in paths:
        record = ledger.read(root, path.relative_to(root).as_posix())
        if version and record["version"] != version:
            continue
        if arch and record["arch"] != arch:
            continue
        out.append((path, record))
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ledger", required=True, type=Path, help="path to the ledger clone (contains schema/)")
    parser.add_argument("--version", help="only this version (default: every release record in the ledger)")
    parser.add_argument("--arch", help="only this architecture suffix, e.g. x86_64 (default: all)")
    parser.add_argument("--pull-secret", type=Path, help="pull secret file (only needed for private repositories)")
    parser.add_argument("--dry-run", action="store_true", help="print a summary per record; write nothing")
    args = parser.parse_args(argv)

    created = unchanged = 0
    try:
        versions = tools.version_info()
        missing = [t for t in ("cosign", "gpg") if not versions.get(t)]
        if missing:
            raise RuntimeError(f"verification tools not available: {', '.join(missing)}")
        pull_secret = registry.load_pull_secret(args.pull_secret) if args.pull_secret else None
        keys_index = load_keys(args.ledger)
        targets = release_records(args.ledger, args.version, args.arch)
        if not targets:
            raise RuntimeError("no release records in the ledger (run 01_releases first)")
        print(f"{len(targets)} release record(s); {len(keys_index.records)} key(s) in the ledger; {versions}")
        for _path, record in targets:
            ref = signatures.ReleaseRef(
                version=record["version"],
                arch=SUFFIX_TO_ARCH[record["arch"]],
                digest=record["release_image"]["digest"],
            )
            observed = signatures.observe(ref, pull_secret)
            records, artifacts = signatures.build(ref, observed, keys_index, ledger.now_iso())
            label = f"{ref.version}/{ref.suffix}"
            for artifact_path, artifact in artifacts.items():
                ledger.validate(artifact, args.ledger, "artifact")
                if (args.ledger / artifact_path).exists():
                    unchanged += 1
                    continue
                if args.dry_run:
                    print(f"  [dry-run] would write {artifact_path} ({len(artifact['bytes_base64'])} b64 chars)")
                    continue
                ledger.write_json(args.ledger, artifact_path, artifact)
                created += 1
                print(f"  artifact  {artifact_path}")
            for signature in records:
                ledger.validate(signature, args.ledger, "signature")
                rel = f"signatures/{ledger.hex_of(signature['id'])}.json"
                if (args.ledger / rel).exists():
                    unchanged += 1
                    print(f"  unchanged {rel}  {signature['kind']} {label}")
                    continue
                if args.dry_run:
                    fc = signature["first_check"]
                    print(f"  [dry-run] would write {rel}: {signature['kind']} {label} ok={fc['ok']}")
                    continue
                ledger.write_json(args.ledger, rel, signature)
                created += 1
                print(f"  signature {rel}: {signature['kind']} {label} ok={signature['first_check']['ok']}")
    except (ledger.LedgerError, http.HttpError, tools.ToolError, OSError, ValueError, RuntimeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    if not args.dry_run:
        print(f"done: {created} created, {unchanged} unchanged")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
