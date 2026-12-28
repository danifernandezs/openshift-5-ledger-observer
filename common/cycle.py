"""Build the cycle record (cycles/YYYY/MM/DD/<HHMMSS>.json): what one run saw and what it added.

A cycle is the only mutable kind of record: it is an observation with a date, chained to the previous
cycle by the SHA-256 of its bytes. It does not duplicate the immutable records; it points at what is
new (computed from git), counts what the ledger holds, records the hash of every upstream graph it
looked at, and collects the errors the scripts reported.
"""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from common import graph, http, ledger, tools

SIGNED_SUFFIXES: tuple[str, ...] = ("x86_64", "aarch64", "s390x", "ppc64le")
_ERROR_LINE = re.compile(r"^error:\s*(.*)$")
_SKIPPED_LINE = re.compile(r"^\s*skipped\s+(\S+):\s*(.*)$")


def _iso_now() -> str:
    return ledger.now_iso()


# ----------------------------------------------------------------------------------------------
# Upstream queries
# ----------------------------------------------------------------------------------------------


def channels_query() -> dict[str, Any]:
    """The channel list query with the hash of the raw response."""
    body, h = http.fetch_bytes(graph.CHANNELS_URL)
    return {
        "kind": "channels",
        "url": graph.CHANNELS_URL,
        "fetched_at": _iso_now(),
        "http_status": 200,
        "sha256": ledger.digest_of(body),
        "size": len(body),
    }


def graph_queries(
    channels: list[str], fetcher: Callable[[str], Any] = http.fetch_json
) -> tuple[list[dict[str, Any]], dict[str, dict[str, dict[str, Any]]]]:
    """One query per channel x architecture with the normalized snapshot hash, plus a per-graph summary."""
    queries: list[dict[str, Any]] = []
    graphs: dict[str, dict[str, dict[str, Any]]] = {}
    for channel in channels:
        graphs[channel] = {}
        for arch in graph.ARCHS:
            g = graph.fetch(channel, arch, fetcher)
            queries.append(
                {
                    "kind": "graph",
                    "url": f"{graph.GRAPH_URL}?channel={channel}&arch={arch}",
                    "fetched_at": _iso_now(),
                    "http_status": 200,
                    "sha256": g.snapshot_sha256,  # normalized: the API keeps no stable order
                }
            )
            graphs[channel][arch] = {
                "snapshot_sha256": g.snapshot_sha256,
                "nodes": len(g.nodes),
                "edges": len(g.edges),
                "conditional_edges": g.conditional_edges_count,
                "latest": g.latest(),
            }
    return queries, graphs


# ----------------------------------------------------------------------------------------------
# Ledger state
# ----------------------------------------------------------------------------------------------


def added_from_git(root: Path) -> dict[str, list[str]]:
    """Files new in the working tree or staged (uncommitted or staged-not-yet-committed), by record type."""
    out = subprocess.run(
        ["git", "status", "--porcelain", "--untracked-files=all"], cwd=root, capture_output=True, text=True, check=True
    ).stdout
    added: dict[str, list[str]] = {"keys": [], "releases": [], "signatures": [], "artifacts": []}
    for line in out.splitlines():
        status, path = line[:2], line[3:]
        if status.strip() not in ("??", "A"):
            continue
        parts = Path(path).parts
        if parts[0] == "releases" and len(parts) == 3:
            added["releases"].append(f"{parts[1]}/{Path(parts[2]).stem}")
        elif parts[0] in added and len(parts) == 2:
            added[parts[0]].append(Path(path).stem)
    return {k: sorted(v) for k, v in added.items()}


def checks_from_ledger(root: Path) -> dict[str, Any]:
    """Counters over the records the ledger holds (first checks; re-verification is a later step)."""
    sig_dir = root / "signatures"
    ok = failed = 0
    for path in sig_dir.glob("*.json") if sig_dir.exists() else []:
        record = ledger.read(root, path.relative_to(root).as_posix())
        if record.get("first_check", {}).get("ok"):
            ok += 1
        else:
            failed += 1
    artifacts = len(list((root / "artifacts").glob("*.json"))) if (root / "artifacts").exists() else 0
    return {
        "signatures": {"total": ok + failed, "ok": ok, "failed": failed, "unchecked": 0, "changed": []},
        "artifacts": {"total": artifacts, "unchanged": artifacts, "changed_or_missing": []},
    }


def previous_cycle(root: Path) -> dict[str, str] | None:
    """The latest cycle file before this one: path and SHA-256 of its bytes (the chain)."""
    files = sorted((root / "cycles").rglob("*.json")) if (root / "cycles").exists() else []
    if not files:
        return None
    last = files[-1]
    return {
        "path": last.relative_to(root).as_posix(),
        "sha256": ledger.digest_of(last.read_bytes()).removeprefix("sha256:"),
    }


def alerts_from_logs(log_dir: Path | None) -> list[dict[str, str]]:
    """Errors and skips reported by the scripts, in execution order (sorted log file names)."""
    alerts: list[dict[str, str]] = []
    if log_dir is None or not log_dir.exists():
        return alerts
    for log in sorted(log_dir.glob("*.log")):
        script = log.stem
        for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
            m = _ERROR_LINE.match(line)
            if m:
                alerts.append({"level": "error", "kind": script, "detail": m.group(1).strip()})
                continue
            m = _SKIPPED_LINE.match(line)
            if m:
                alerts.append(
                    {"level": "info", "kind": script, "detail": f"skipped {m.group(1)}: {m.group(2).strip()}"}
                )
    return alerts


# ----------------------------------------------------------------------------------------------
# Record
# ----------------------------------------------------------------------------------------------


def cycle_path(started_at: str) -> str:
    dt = datetime.strptime(started_at, "%Y-%m-%dT%H:%M:%SZ")
    return f"cycles/{dt.strftime('%Y/%m/%d/%H%M%S')}.json"


def build(
    root: Path,
    started_at: str,
    finished_at: str,
    observer_version: str,
    channels: list[str],
    archs: tuple[str, ...],
    log_dir: Path | None,
    fetcher: Callable[[str], Any] = http.fetch_json,
) -> tuple[str, dict[str, Any]]:
    """(path, record) of the cycle. The path derives from started_at; an existing path gets a suffix."""
    import platform

    tools_info = tools.version_info()
    queries: list[dict[str, Any]] = [channels_query()]
    graph_query_list, graphs = graph_queries(channels, fetcher)
    queries.extend(graph_query_list)
    record: dict[str, Any] = {
        "schema": "ledger.cycle/v0",
        "started_at": started_at,
        "finished_at": finished_at,
        "tools": {
            "observer": observer_version,
            "python": platform.python_version(),
            "cosign": tools_info.get("cosign"),
            "gpg": tools_info.get("gpg"),
        },
        "scope": {
            "channels": channels,
            "archs": [graph.ARCH_SUFFIX[a] for a in archs],
        },
        "queries": queries,
        "graphs": graphs,
        "added": added_from_git(root),
        "checks": checks_from_ledger(root),
        "alerts": alerts_from_logs(log_dir),
        "previous": previous_cycle(root),
    }
    path = cycle_path(started_at)
    n = 2
    while (root / path).exists():
        path = cycle_path(started_at).removesuffix(".json") + f"-{n}.json"
        n += 1
    return path, record
