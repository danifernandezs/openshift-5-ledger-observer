"""Writing into the ledger: deterministic JSON, schema validation and the append-only rule.

The ledger is a directory tree (a clone of the data repository). ``schema/<name>.schema.json`` inside it
is the contract for each record type. Files are written once: creating a missing file is fine, rewriting
an existing one with different content is an error, and writing identical content is a no-op.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

_DIGEST_RE = re.compile(r"^sha256:([0-9a-f]{64})$")
_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class LedgerError(RuntimeError):
    """The ledger is inconsistent with what is being written: nothing is modified."""


def now_iso() -> str:
    """Current UTC instant, seconds precision: `2026-12-27T15:04:05Z`."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def digest_of(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def hex_of(digest: str) -> str:
    """`sha256:<hex>` -> `<hex>` (the file name of a record)."""
    m = _DIGEST_RE.match(digest)
    if not m:
        raise ValueError(f"not a sha256 digest: {digest!r}")
    return m.group(1)


def is_hex(value: str) -> bool:
    return bool(_HEX_RE.match(value))


def dumps(obj: Any) -> str:
    """Canonical serialization of a ledger file: 2-space indent, insertion order, UTF-8, LF, trailing newline."""
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"


def schema(root: Path, name: str) -> Draft202012Validator:
    path = root / "schema" / f"{name}.schema.json"
    if not path.exists():
        raise LedgerError(f"missing schema {path}")
    return Draft202012Validator(json.loads(path.read_text(encoding="utf-8")))


def validate(obj: Mapping[str, Any], root: Path, name: str) -> None:
    """Validate ``obj`` against schema/<name>.schema.json. Raises LedgerError listing every violation."""
    errors = sorted(schema(root, name).iter_errors(obj), key=lambda e: list(e.absolute_path))
    if errors:
        details = "; ".join(f"{'/'.join(str(p) for p in e.absolute_path) or '<root>'}: {e.message}" for e in errors)
        raise LedgerError(f"{name} schema violations: {details}")


def read(root: Path, relpath: str) -> Any:
    return json.loads((root / relpath).read_text(encoding="utf-8"))


def write_json(root: Path, relpath: str, obj: Mapping[str, Any]) -> bool:
    """Write ``obj`` to ``root/relpath`` with the canonical format.

    Returns True if the file was created, False if it already existed with identical content.
    Raises LedgerError if it existed with different content (the ledger is append-only).
    """
    path = root / relpath
    text = dumps(obj)
    if path.exists():
        if path.read_text(encoding="utf-8") == text:
            return False
        raise LedgerError(f"{relpath} already exists with different content; the ledger is append-only")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return True


def write_bytes(root: Path, relpath: str, data: bytes) -> bool:
    """Same contract as write_json for raw artifacts (stored byte for byte)."""
    path = root / relpath
    if path.exists():
        if path.read_bytes() == data:
            return False
        raise LedgerError(f"{relpath} already exists with different content; the ledger is append-only")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return True
