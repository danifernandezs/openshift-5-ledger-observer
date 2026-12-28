"""Build signature records (signatures/<hex>.json) and raw artifacts (artifacts/<hex>.json) for a release image.

A release image carries two kinds of signatures: cosign (one layer per signature in the registry tag
``sha256-<digest>.sig``, each with its Rekor bundle) and one OpenPGP "atomic" signature (the
``signature-1`` file on mirror.openshift.com). Every record is built from the signature itself and
verified with the key already recorded in the ledger; a signature whose key is not in the ledger, or a
missing verification tool, is an error (nothing is written) so that no doubtful first check is ever
frozen into the ledger. A check that runs and fails is a fact, and is recorded as such.

Artifacts are stored byte for byte inside a uniform envelope:
``{"sha256", "source", "content_type", "obtained_at", "bytes_base64"}``; the file name and ``sha256``
are the hash of the original bytes, so decoding ``bytes_base64`` reproduces exactly what was served.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from common import graph, http, keys, ledger, registry, tools

HOST = registry.QUAY_IO
REPO = graph.RELEASE_REPO.removeprefix(f"{HOST}/")
SIGNATURE1_BASE = keys.SIGNATURE1_BASE
SIGSTORE_DOCS = keys.SIGSTORE_DOCS
SIGNATURE_DOCS = "OpenShift documentation (docs.okd.io, Verifying image signatures with skopeo)"
_SIGNATURE_ANNOTATION = "dev.cosignproject.cosign/signature"


@dataclass(frozen=True)
class ReleaseRef:
    """The release image whose signatures are observed."""

    version: str
    arch: str  # graph architecture (amd64, arm64, ...)
    digest: str

    @property
    def suffix(self) -> str:
        return graph.ARCH_SUFFIX[self.arch]

    @property
    def image_ref(self) -> str:
        return f"{graph.RELEASE_REPO}:{self.version}-{self.suffix}"

    @property
    def sig_tag(self) -> str:
        return f"{graph.RELEASE_REPO}:sha256-{self.digest.split(':', 1)[1]}.sig"

    @property
    def signature1_url(self) -> str:
        return f"{SIGNATURE1_BASE}/sha256={self.digest.split(':', 1)[1]}/signature-1"


@dataclass(frozen=True)
class ObservedSignatures:
    """Raw signature material of one release image, exactly as served."""

    sig_manifest_raw: bytes | None
    sig_manifest: Mapping[str, Any] | None
    payload_blobs: list[bytes]  # one per layer of the `.sig` manifest
    signature1_raw: bytes | None
    signature1_content_type: str


@dataclass(frozen=True)
class KeyIndex:
    """The key records already in the ledger, to resolve the key a signature claims to use."""

    records: Mapping[str, Mapping[str, Any]]  # fingerprint -> key record

    @classmethod
    def from_records(cls, records: list[Mapping[str, Any]]) -> KeyIndex:
        return cls({str(k["fingerprint"]): k for k in records})

    def by_fingerprint(self, fingerprint: str) -> Mapping[str, Any] | None:
        return self.records.get(fingerprint)

    def by_key_id(self, key_id: str) -> Mapping[str, Any] | None:
        """OpenPGP 16-hex key id -> key record (the key record carries `key_id`)."""
        return next((k for k in self.records.values() if k.get("key_id") == key_id), None)


# ----------------------------------------------------------------------------------------------
# Artifacts
# ----------------------------------------------------------------------------------------------


def artifact_record(raw: bytes, source: str, content_type: str, now: str) -> tuple[str, dict[str, Any]]:
    """(path, record) of the envelope keeping ``raw`` byte for byte; the path derives from the raw hash."""
    digest = ledger.digest_of(raw)
    record = {
        "schema": "ledger.artifact/v0",
        "sha256": digest,
        "source": source,
        "content_type": content_type,
        "obtained_at": now,
        "bytes_base64": base64.b64encode(raw).decode("ascii"),
    }
    return f"artifacts/{ledger.hex_of(digest)}.json", record


def _artifact_ref(raw: bytes) -> dict[str, str]:
    digest = ledger.digest_of(raw)
    return {"sha256": digest, "path": f"artifacts/{ledger.hex_of(digest)}.json"}


# ----------------------------------------------------------------------------------------------
# Observation
# ----------------------------------------------------------------------------------------------


def observe(ref: ReleaseRef, pull_secret: Mapping[str, Any] | None = None) -> ObservedSignatures:
    """Fetch the `.sig` manifest, its layer blobs and the `signature-1` file of the release image."""
    auth = registry.auth_headers(HOST, REPO, pull_secret)
    try:
        sig_raw, sig_manifest = registry.manifest_raw(HOST, REPO, ref.sig_tag.split(":")[-1], auth)
        sig: Mapping[str, Any] | None = sig_manifest.json
    except http.HttpError as e:
        if e.status != 404:
            raise
        sig_raw, sig = None, None
    blobs = []
    if sig:
        for layer in sig.get("layers") or []:
            blobs.append(registry.blob(HOST, REPO, str(layer["digest"]), auth))
    try:
        sig1, headers = http.fetch_bytes(ref.signature1_url)
        content_type = headers.get("content-type", "")
    except http.HttpError as e:
        if e.status != 404:
            raise
        sig1, content_type = None, ""
    return ObservedSignatures(
        sig_manifest_raw=sig_raw,
        sig_manifest=sig,
        payload_blobs=blobs,
        signature1_raw=sig1,
        signature1_content_type=content_type,
    )


# ----------------------------------------------------------------------------------------------
# Records
# ----------------------------------------------------------------------------------------------


def _iso(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _cosign_check(ref: ReleaseRef, key: Mapping[str, Any]) -> dict[str, Any]:
    tool = f"cosign {tools.cosign_version() or '?'}"
    method = f"cosign verify --key {key['fingerprint']} --rekor-threshold=0 {graph.RELEASE_REPO}@{ref.digest}"
    result = tools.cosign_verify(f"{graph.RELEASE_REPO}@{ref.digest}", str(key["public_key"]))
    check: dict[str, Any] = {"at": ledger.now_iso(), "tool": tool, "method": method, "ok": result.ok}
    if result.ok:
        check["detail"] = f"{result.verified} signature(s) of this digest verified with this key"
    else:
        check["detail"] = result.error or ""
    return check


def _subject(payload: Mapping[str, Any], ref: ReleaseRef) -> dict[str, str]:
    critical = payload["critical"]
    signed_digest = str(critical["image"]["docker-manifest-digest"])
    if signed_digest != ref.digest:
        raise ledger.LedgerError(f"{ref.image_ref}: signature signs {signed_digest}, not {ref.digest}")
    return {
        "repository": graph.RELEASE_REPO,
        "digest": signed_digest,
        "reference": str(critical["identity"]["docker-reference"]),
        "version": ref.version,
        "arch": ref.suffix,
    }


def build(
    ref: ReleaseRef,
    observed: ObservedSignatures,
    keys_index: KeyIndex,
    now: str,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """(signature records, {artifact path: artifact record}) for the release image.

    ``keys_index`` resolves the key a signature claims to use to the key record already in the ledger.
    A signature whose key is unknown is an error: nothing is written for it.
    """
    records: list[dict[str, Any]] = []
    artifacts: dict[str, dict[str, Any]] = {}

    if observed.sig_manifest_raw is not None and observed.sig_manifest is not None:
        manifest_path, manifest_record = artifact_record(
            observed.sig_manifest_raw, ref.sig_tag, "application/vnd.oci.image.manifest.v1+json", now
        )
        artifacts[manifest_path] = manifest_record
        by_id: dict[str, dict[str, Any]] = {}
        for index, layer in enumerate(observed.sig_manifest.get("layers") or []):
            annotations = layer.get("annotations") or {}
            signature_b64 = annotations.get(_SIGNATURE_ANNOTATION)
            bundle_raw = annotations.get(keys._BUNDLE_ANNOTATION)
            payload = json.loads(observed.payload_blobs[index])
            if not signature_b64 or not bundle_raw:
                raise ledger.LedgerError(f"{ref.sig_tag} layer {index}: missing signature or bundle annotation")
            bundle = json.loads(bundle_raw)
            rekor = bundle["Payload"]
            body = json.loads(base64.b64decode(rekor["body"]))
            pem = keys._pem(base64.b64decode(body["spec"]["signature"]["publicKey"]["content"]))
            fingerprint = keys.spki_fingerprint(pem)
            key = keys_index.by_fingerprint(fingerprint)
            if key is None:
                raise ledger.LedgerError(
                    f"{ref.sig_tag} layer {index}: key {fingerprint} is not in the ledger (run 02_keys first)"
                )
            signature_id = ledger.digest_of(base64.b64decode(signature_b64))
            if signature_id in by_id:
                # The same signature listed again (upstream duplicates layers): keep every layer index.
                by_id[signature_id]["source"]["layers"].append(index)
                continue
            blob_path, blob_record = artifact_record(
                observed.payload_blobs[index], f"{ref.sig_tag} layer {index}", "application/json", now
            )
            artifacts[blob_path] = blob_record
            by_id[signature_id] = {
                "schema": "ledger.signature/v0",
                "id": signature_id,
                "kind": "cosign",
                "created_at": _iso(int(rekor["integratedTime"])),
                "subject": _subject(payload, ref),
                "key": fingerprint,
                "source": {
                    "type": "oci-tag",
                    "location": ref.sig_tag,
                    "layer": index,
                    "layers": [index],
                    "documented_by": (
                        f"{SIGSTORE_DOCS}: cosign signatures live in the "
                        "`sha256-<digest>.sig` tag of the signed repository"
                    ),
                    "obtained_by": "registry v2: .sig manifest and layer blob (digests verified)",
                    "first_seen_at": now,
                    "artifact": _artifact_ref(observed.sig_manifest_raw),
                    "payload_artifact": _artifact_ref(observed.payload_blobs[index]),
                },
                "transparency": {
                    "log_id": "sha256:" + str(rekor["logID"]),
                    "log_index": int(rekor["logIndex"]),
                    "integrated_at": _iso(int(rekor["integratedTime"])),
                    "public": False,
                },
                "first_check": _cosign_check(ref, key),
            }
        records.extend(by_id.values())

    if observed.signature1_raw is not None:
        packets = tools.signature_packets(observed.signature1_raw)
        key = keys_index.by_key_id(packets.key_id)
        if key is None:
            raise ledger.LedgerError(
                f"{ref.signature1_url}: signing key {packets.key_id} is not in the ledger (run 02_keys first)"
            )
        check_result = tools.gpg_decrypt(observed.signature1_raw, str(key["public_key"]).encode("utf-8"))
        if not check_result.content:
            raise ledger.LedgerError(f"{ref.signature1_url}: gpg produced no signed content: {check_result.error}")
        payload = json.loads(check_result.content)
        path, record = artifact_record(
            observed.signature1_raw, ref.signature1_url, observed.signature1_content_type, now
        )
        artifacts[path] = record
        check: dict[str, Any] = {
            "at": ledger.now_iso(),
            "tool": f"gpg {tools.gpg_version() or '?'}",
            "method": f"gpg --decrypt signature-1 with {key['fingerprint']}",
            "ok": check_result.ok,
            "key_seen": packets.key_id,
        }
        if not check_result.ok:
            check["detail"] = check_result.error or ""
        records.append(
            {
                "schema": "ledger.signature/v0",
                "id": ledger.digest_of(observed.signature1_raw),
                "kind": "gpg-atomic",
                "created_at": packets.created_at,
                "subject": _subject(payload, ref),
                "key": str(key["fingerprint"]),
                "source": {
                    "type": "https-file",
                    "location": ref.signature1_url,
                    "documented_by": f"{SIGNATURE_DOCS}: signature-1 of each release image digest",
                    "obtained_by": "HTTP GET",
                    "first_seen_at": now,
                    "artifact": _artifact_ref(observed.signature1_raw),
                },
                "transparency": None,
                "first_check": check,
            }
        )
    return records, artifacts
