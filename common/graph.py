"""OpenShift upgrade graph (Cincinnati): channels, nodes, edges and a stable snapshot hash.

Sources:
  - ``GET https://api.openshift.com/api/upgrades_info/v1/graph?channel=<channel>&arch=<arch>``:
    ``nodes[].version``, ``nodes[].payload`` (``...ocp-release@sha256:...``), ``metadata.url`` (errata),
    ``metadata["io.openshift.upgrades.graph.release.channels"]``; ``edges`` = pairs of **indexes** into
    ``nodes``; ``conditionalEdges[]`` = ``{edges: [{from, to}], risks}``.
  - ``GET https://api.github.com/repos/openshift/cincinnati-graph-data/contents/channels``: the
    authoritative list of channels (one YAML file per channel).

The graph API keeps no stable order: not for ``nodes``, not for ``edges``, not for the edge list inside
each conditional edge. The snapshot hash is therefore computed over a canonical form with all three
levels sorted (SNAPSHOT_VERSION 2). Hashing the raw response yields a different value on every request
even when the content is identical (verified 2026-12-27).
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from common import http

GRAPH_URL = "https://api.openshift.com/api/upgrades_info/v1/graph"
CHANNELS_URL = "https://api.github.com/repos/openshift/cincinnati-graph-data/contents/channels"

# Graph architectures -> suffix of the release image tag in the registry (`<version>-<suffix>`).
ARCHS: tuple[str, ...] = ("amd64", "arm64", "s390x", "ppc64le", "multi")
ARCH_SUFFIX: dict[str, str] = {
    "amd64": "x86_64",
    "arm64": "aarch64",
    "s390x": "s390x",
    "ppc64le": "ppc64le",
    "multi": "multi",
}
RELEASE_REPO = "quay.io/openshift-release-dev/ocp-release"
CHANNELS_META = "io.openshift.upgrades.graph.release.channels"
SNAPSHOT_VERSION = 2

_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
# Release versions (`5.0.6`) and pre-releases published in candidate channels (`5.0.0-ec.4`, ECI builds).
_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$")


def version_key(version: str) -> tuple[int | str, ...]:
    """Order versions numerically; a pre-release sorts right before its release (`5.0.0-ec.4` < `5.0.0`)."""
    core, _, pre = version.partition("-")
    nums = tuple(int(x) for x in core.split("."))
    if not pre:
        return (*nums, 1, "")
    parts: list[int | str] = []
    for p in pre.split("."):
        parts.append(int(p) if p.isdigit() else p)
    return (*nums, 0, *parts)


def minor(channel: str) -> str:
    """`stable-5.0` -> `5.0`."""
    return channel.rsplit("-", 1)[-1]


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _sha(obj: Any) -> str:
    return "sha256:" + hashlib.sha256(_canonical(obj).encode()).hexdigest()


@dataclass(frozen=True)
class Node:
    version: str
    digest: str
    channels: tuple[str, ...]
    errata: str | None


@dataclass(frozen=True)
class NormalizedGraph:
    """Canonical form of a graph response: this is what gets hashed."""

    nodes: list[list[str]]  # [[version, digest], ...] sorted by version
    edges: list[str]  # ["A->B", ...] sorted
    conditional_edges: list[dict[str, Any]]  # inner edge lists and risks sorted

    @property
    def snapshot_sha256(self) -> str:
        return _sha({"nodes": self.nodes, "edges": self.edges, "conditionalEdges": self.conditional_edges})

    @property
    def nodes_sha256(self) -> str:
        return _sha(self.nodes)

    @property
    def edges_sha256(self) -> str:
        return _sha(self.edges)


@dataclass(frozen=True)
class Graph:
    channel: str
    arch: str
    nodes: dict[str, Node]
    edges: frozenset[tuple[str, str]]
    snapshot_sha256: str
    nodes_sha256: str
    edges_sha256: str
    conditional_edges_count: int

    def latest(self) -> str | None:
        """Highest version in the channel graph."""
        return max(self.nodes, key=version_key) if self.nodes else None

    def edges_from(self, version: str) -> list[str]:
        return sorted(f"{a}->{b}" for a, b in self.edges if a == version)


def parse(raw: Mapping[str, Any], channel: str, arch: str) -> Graph:
    """Build a Graph from an API response. Raises ValueError on malformed nodes."""
    raw_nodes = raw.get("nodes") or []
    by_version: dict[str, Mapping[str, Any]] = {}
    for n in raw_nodes:
        version = str(n.get("version", ""))
        if not _VERSION_RE.match(version):
            raise ValueError(f"{channel}/{arch}: invalid node version {version!r}")
        by_version[version] = n
    ordered_versions = sorted(by_version, key=version_key)
    nodes_list: list[list[str]] = []
    nodes: dict[str, Node] = {}
    for v in ordered_versions:
        n = by_version[v]
        payload = str(n.get("payload", ""))
        digest = payload.split("@", 1)[1] if "@" in payload else ""
        if not _DIGEST_RE.match(digest):
            raise ValueError(f"{channel}/{arch}: node {v} has an invalid payload {payload!r}")
        meta = n.get("metadata") or {}
        channels = tuple(str(meta.get(CHANNELS_META, "")).split(",")) if meta.get(CHANNELS_META) else ()
        errata = meta.get("url")
        nodes[v] = Node(version=v, digest=digest, channels=channels, errata=str(errata) if errata else None)
        nodes_list.append([v, digest])

    edges = sorted(f"{raw_nodes[a]['version']}->{raw_nodes[b]['version']}" for a, b in raw.get("edges") or [] if a != b)
    cond: list[dict[str, Any]] = []
    for c in raw.get("conditionalEdges") or []:
        inner = sorted(c.get("edges") or [], key=lambda e: (version_key(str(e["from"])), version_key(str(e["to"]))))
        risks = sorted(c.get("risks") or [], key=_canonical)
        risks = [dict(r, matchingRules=sorted(r.get("matchingRules") or [], key=_canonical)) for r in risks]
        cond.append({"edges": inner, "risks": risks})
    cond.sort(key=lambda c: _canonical([[e["from"], e["to"]] for e in c["edges"]]))
    norm = NormalizedGraph(nodes=nodes_list, edges=edges, conditional_edges=cond)
    return Graph(
        channel=channel,
        arch=arch,
        nodes=nodes,
        edges=frozenset((a, b) for a, b in (e.split("->", 1) for e in edges)),
        snapshot_sha256=norm.snapshot_sha256,
        nodes_sha256=norm.nodes_sha256,
        edges_sha256=norm.edges_sha256,
        conditional_edges_count=len(cond),
    )


def fetch(channel: str, arch: str, fetcher: Callable[[str], Any] = http.fetch_json) -> Graph:
    raw = fetcher(f"{GRAPH_URL}?channel={channel}&arch={arch}")
    if not isinstance(raw, Mapping):
        raise ValueError(f"{channel}/{arch}: graph response is not an object")
    return parse(raw, channel, arch)


def channels(fetcher: Callable[[str], Any] = http.fetch_json) -> list[str]:
    """Channel names from the cincinnati-graph-data repository, sorted by version (candidate-4.2 ... stable-5.0)."""
    items = fetcher(CHANNELS_URL)
    names = [str(i["name"])[: -len(".yaml")] for i in items if str(i.get("name", "")).endswith(".yaml")]
    return sorted(names, key=lambda c: (version_key(minor(c) + ".0"), c))


def resolve(patterns: list[str], fetcher: Callable[[str], Any] = http.fetch_json) -> tuple[list[str], list[str]]:
    """Expand channel patterns against the channel list.

    A pattern containing ``*`` (e.g. ``stable-5.*``) is replaced by every matching channel, in version
    order; a pattern without ``*`` is kept as is. Returns (resolved, unmatched): a pattern that matches
    nothing is not an error (``eus-5.*`` today) so that a channel appearing later is picked up without
    touching the configuration.
    """
    known = channels(fetcher)
    resolved: list[str] = []
    unmatched: list[str] = []
    for pattern in patterns:
        if "*" in pattern:
            matches = [c for c in known if fnmatch.fnmatchcase(c, pattern)]
            if matches:
                resolved.extend(m for m in matches if m not in resolved)
            else:
                unmatched.append(pattern)
        elif pattern not in resolved:
            resolved.append(pattern)
    return resolved, unmatched


@dataclass(frozen=True)
class Release:
    """One version of a channel with its release image digest per architecture."""

    version: str
    digests: dict[str, str]  # suffix (x86_64, aarch64, s390x, ppc64le, multi) -> digest
    channels: tuple[str, ...]
    errata: str | None


def releases(
    channel: str,
    archs: tuple[str, ...] = ARCHS,
    fetcher: Callable[[str], Any] = http.fetch_json,
) -> dict[str, Release]:
    """Merge the per-architecture graphs of a channel into {version: Release}.

    A version present in one architecture but missing in another is kept with the digests it has;
    callers can detect the gap because ``digests`` has fewer keys than ``archs``.
    """
    merged: dict[str, dict[str, str]] = {}
    meta: dict[str, tuple[tuple[str, ...], str | None]] = {}
    for arch in archs:
        for v, node in fetch(channel, arch, fetcher).nodes.items():
            merged.setdefault(v, {})[ARCH_SUFFIX[arch]] = node.digest
            meta.setdefault(v, (node.channels, node.errata))
    return {
        v: Release(version=v, digests=dict(sorted(d.items())), channels=meta[v][0], errata=meta[v][1])
        for v, d in sorted(merged.items(), key=lambda kv: version_key(kv[0]), reverse=True)
    }
