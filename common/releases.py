"""Build release records (releases/<version>/<arch>.json): the immutable facts of a release image.

A release record describes what is inside one release image for one architecture, as served by the
registry: its manifest digest and config, the key its ClusterImagePolicy requires, the complete list of
images it is made of (``release-manifests/image-references``, including each component's source
repository and commit when annotated) and its upgrade metadata. Channel membership is not recorded
here because it changes over time (candidate -> fast -> stable); it belongs to the cycle records.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from common import graph, http, keys, ledger, registry

HOST = registry.QUAY_IO
REPO = graph.RELEASE_REPO.removeprefix(f"{HOST}/")
SIGNED_ARCHS: tuple[str, ...] = ("amd64", "arm64", "s390x", "ppc64le")
IMAGE_REFERENCES = "image-references"
RELEASE_METADATA = "release-metadata"
GRAPH_DOCS = "Cincinnati upgrade graph (developers.redhat.com, Upgrades Information Service)"
_SOURCE_LOCATION = "io.openshift.build.source-location"
_COMMIT_ID = "io.openshift.build.commit.id"


@dataclass(frozen=True)
class ObservedImage:
    """Everything read from the registry about one release image."""

    image: registry.Manifest
    config: dict[str, Any]
    manifests: registry.ReleaseManifests

    @property
    def created(self) -> str:
        return str(self.config["created"])


def observe_image(
    version: str,
    arch: str,
    digest: str,
    pull_secret: Mapping[str, Any] | None = None,
) -> ObservedImage:
    """Fetch the manifest, its config blob and the release-manifests layer of a release image."""
    auth = registry.auth_headers(HOST, REPO, pull_secret)
    image = registry.manifest(HOST, REPO, digest, auth)
    config = json.loads(registry.blob(HOST, REPO, str(image.json["config"]["digest"]), auth))
    manifests = registry.release_manifests(HOST, REPO, image, auth)
    return ObservedImage(image=image, config=config, manifests=manifests)


def build_record(observed: ObservedImage, version: str, arch: str, now: str) -> dict[str, Any]:
    """The release record for one image. Every value comes from the image itself."""
    suffix = graph.ARCH_SUFFIX[arch]
    manifests = observed.manifests
    policy_pem = keys.policy_key(manifests.text(keys.POLICY_FILE.removeprefix("release-manifests/")))
    refs_bytes = manifests.files[f"release-manifests/{IMAGE_REFERENCES}"]
    refs = json.loads(refs_bytes)
    meta = json.loads(manifests.text(RELEASE_METADATA))
    images = []
    for tag in refs.get("spec", {}).get("tags", []):
        ref = tag.get("from", {}).get("name", "")
        repository, _, digest = ref.partition("@")
        if not repository or not digest:
            continue
        entry: dict[str, Any] = {"name": tag["name"], "repository": repository, "digest": digest}
        annotations = tag.get("annotations") or {}
        if annotations.get(_SOURCE_LOCATION):
            entry["source_location"] = str(annotations[_SOURCE_LOCATION])
        if annotations.get(_COMMIT_ID):
            entry["commit_id"] = str(annotations[_COMMIT_ID])
        images.append(entry)
    return {
        "schema": "ledger.release/v0",
        "version": version,
        "arch": suffix,
        "release_image": {
            "repository": graph.RELEASE_REPO,
            "tag": f"{version}-{suffix}",
            "digest": observed.image.digest,
            "created": observed.created,
            "config_digest": observed.image.json["config"]["digest"],
        },
        "required_key": keys.spki_fingerprint(policy_pem),
        "image_references": {
            "count": len(images),
            "file_sha256": ledger.digest_of(refs_bytes),
            "images": images,
        },
        "release_metadata": {
            "previous": [str(v) for v in meta.get("previous", [])],
            **({"errata_url": str(meta["metadata"]["url"])} if (meta.get("metadata") or {}).get("url") else {}),
        },
        "source": {
            "documented_by": f"{GRAPH_DOCS}: node payload {graph.RELEASE_REPO}@{observed.image.digest}",
            "obtained_by": "registry v2: manifest, config blob, release-manifests layer (digests verified)",
            "first_seen_at": now,
            "layer": {"digest": manifests.layer.digest, "size": manifests.layer.size},
        },
    }


def discover(
    channel: str,
    fetcher: Callable[[str], Any] = http.fetch_json,
) -> dict[str, graph.Release]:
    """Versions of a channel with their per-architecture digests (from the upgrade graph)."""
    return graph.releases(channel, fetcher=fetcher)
