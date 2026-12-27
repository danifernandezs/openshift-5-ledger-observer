"""Build the key records (keys/<hex>.json): the keys Red Hat uses to sign a release, with provenance.

Everything in a record is observed during the run; nothing is assumed:
  - K1 is read from the ClusterImagePolicy shipped inside the release image (release-manifests/).
  - The cosign signer keys are read from the Rekor bundles embedded in the release's `.sig` tag.
  - The OpenPGP release key is downloaded from its published location and cross-checked against the
    key id inside the release's `signature-1` file.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

import yaml

from common import graph, http, registry, tools

HOST = registry.QUAY_IO
REPO = graph.RELEASE_REPO.removeprefix(f"{HOST}/")  # registry path; graph.RELEASE_REPO keeps the host for references
POLICY_FILE = "release-manifests/0000_90_openshift-cluster-image-policy.yaml"
SIGNATURE1_BASE = "https://mirror.openshift.com/pub/openshift-v4/signatures/openshift-release-dev/ocp-release"
GPG_KEY_URL = "https://access.redhat.com/security/data/fd431d51.txt"
GPG_KEY_PAGE = "https://access.redhat.com/security/team/key/"

SIGSTORE_DOCS = "Sigstore documentation (docs.okd.io, Using Sigstore)"
_BUNDLE_ANNOTATION = "dev.sigstore.cosign/bundle"
_PEM_RE = re.compile(r"-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----", re.S)


@dataclass(frozen=True)
class ObservedRelease:
    """The release used as the evidence source for the keys."""

    channel: str
    version: str
    arch: str
    digest: str
    sig_manifest_digest: str | None  # digest of the `.sig` manifest; None when the image carries none

    @property
    def reference(self) -> str:
        return f"{graph.RELEASE_REPO}:{self.version}-{graph.ARCH_SUFFIX[self.arch]}"

    @property
    def signature1_url(self) -> str:
        return f"{SIGNATURE1_BASE}/sha256={self.digest.split(':', 1)[1]}/signature-1"


@dataclass(frozen=True)
class BundleKey:
    """A public key found in the Rekor bundle of a cosign signature."""

    fingerprint: str
    pem: str
    layers: list[int]  # indexes of the `.sig` manifest layers carrying a signature by this key


# ----------------------------------------------------------------------------------------------
# Key material helpers
# ----------------------------------------------------------------------------------------------


def spki_fingerprint(pem: str) -> str:
    """`sha256:<hex>` of the DER-encoded SubjectPublicKeyInfo (the base64 body of the PEM)."""
    return "sha256:" + hashlib.sha256(_spki_der(pem)).hexdigest()


def _spki_der(pem: str) -> bytes:
    body = "".join(line for line in pem.splitlines() if line and not line.startswith("-----"))
    return base64.b64decode(body, validate=True)


def _pem(data: bytes) -> str:
    m = _PEM_RE.search(data.decode("utf-8"))
    if not m:
        raise ValueError("no PUBLIC KEY PEM block found")
    return m.group(0) + "\n"


def pem_from_base64(key_data: str) -> str:
    """Decode the `keyData` field of a ClusterImagePolicy (base64 of a PEM) into the PEM text."""
    return _pem(base64.b64decode(key_data))


def rsa_bits(pem: str) -> int:
    """Modulus size of an RSA public key, read from the SPKI DER with a minimal ASN.1 walker."""
    der = _spki_der(pem)

    def tlv(buf: bytes, pos: int) -> tuple[int, int, int]:
        tag, length, header = buf[pos], buf[pos + 1], 2
        if length & 0x80:  # long form
            n = length & 0x7F
            length = int.from_bytes(buf[pos + 2 : pos + 2 + n], "big")
            header += n
        return tag, pos + header, length

    _, seq_pos, seq_len = tlv(der, 0)  # SubjectPublicKeyInfo ::= SEQUENCE
    inner = der[seq_pos : seq_pos + seq_len]
    _, alg_pos, alg_len = tlv(inner, 0)  # AlgorithmIdentifier (skipped)
    bit_tag, bit_pos, _ = tlv(inner, alg_pos + alg_len)  # BIT STRING
    if bit_tag != 0x03 or inner[bit_pos] != 0x00:
        raise ValueError("unexpected SubjectPublicKeyInfo structure")
    _, rsa_pos, _ = tlv(inner, bit_pos + 1)  # RSAPublicKey ::= SEQUENCE
    _, mod_pos, mod_len = tlv(inner, rsa_pos)  # modulus INTEGER
    modulus = inner[mod_pos : mod_pos + mod_len].lstrip(b"\x00")
    return int.from_bytes(modulus, "big").bit_length()


def policy_key(policy_yaml: str) -> str:
    """The PEM of the key the release requires, from the ClusterImagePolicy YAML."""
    doc = yaml.safe_load(policy_yaml)
    key_data = doc["spec"]["policy"]["rootOfTrust"]["publicKey"]["keyData"]
    return pem_from_base64(str(key_data))


def bundle_keys(sig_manifest: Mapping[str, Any]) -> list[BundleKey]:
    """Every public key carried by the Rekor bundles of a `.sig` manifest, with the layers it signed."""
    found: dict[str, BundleKey] = {}
    for index, layer in enumerate(sig_manifest.get("layers") or []):
        raw = (layer.get("annotations") or {}).get(_BUNDLE_ANNOTATION)
        if not raw:
            continue
        body = json.loads(base64.b64decode(json.loads(raw)["Payload"]["body"]))
        pem = _pem(base64.b64decode(body["spec"]["signature"]["publicKey"]["content"]))
        fp = spki_fingerprint(pem)
        if fp in found:
            found[fp].layers.append(index)
        else:
            found[fp] = BundleKey(fingerprint=fp, pem=pem, layers=[index])
    return sorted(found.values(), key=lambda k: k.layers[0])


# ----------------------------------------------------------------------------------------------
# Observation
# ----------------------------------------------------------------------------------------------


def observe_release(
    channel: str,
    arch: str = "amd64",
    version: str | None = None,
    pull_secret: Mapping[str, Any] | None = None,
    fetcher: Callable[[str], Any] = http.fetch_json,
) -> tuple[ObservedRelease, registry.ReleaseManifests, Mapping[str, Any]]:
    """Pick the release (latest of the channel unless given) and fetch what is needed to find the keys.

    Returns the release, its release-manifests files and the `.sig` manifest ({} when the image
    carries no cosign signatures).
    """
    releases = graph.releases(channel, fetcher=fetcher)
    if not releases and version is None:
        raise ValueError(f"{channel}: the channel graph is empty (unknown channel?)")
    version = version or next(iter(releases))
    if version not in releases:
        raise ValueError(f"{channel}: version {version} not found in the channel graph")
    digest = releases[version].digests.get(graph.ARCH_SUFFIX[arch])
    if not digest:
        raise ValueError(f"{channel}: version {version} has no {arch} release image")
    auth = registry.auth_headers(HOST, REPO, pull_secret)
    image = registry.manifest(HOST, REPO, digest, auth)
    manifests = registry.release_manifests(HOST, REPO, image, auth)
    try:
        sig = registry.manifest(HOST, REPO, f"sha256-{digest.split(':', 1)[1]}.sig", auth)
        sig_manifest, sig_digest = dict(sig.json), sig.digest
    except http.HttpError as e:
        if e.status != 404:
            raise
        sig_manifest, sig_digest = {}, None
    observed = ObservedRelease(
        channel=channel, version=version, arch=arch, digest=digest, sig_manifest_digest=sig_digest
    )
    return observed, manifests, sig_manifest


def build_records(
    observed: ObservedRelease,
    manifests: registry.ReleaseManifests,
    sig_manifest: Mapping[str, Any],
    now: str,
) -> list[dict[str, Any]]:
    """Key records for the observed release, in a stable order: K1 (policy), other cosign keys, OpenPGP.

    Every field is something this run observed; ``roles`` only lists uses seen in this evidence.
    """
    rel = f"release {observed.version}/{observed.arch}"
    ref = observed.reference
    records: list[dict[str, Any]] = []

    # --- K1: required by the ClusterImagePolicy inside the release image ---
    k1_pem = policy_key(manifests.text(POLICY_FILE.removeprefix("release-manifests/")))
    k1_fp = spki_fingerprint(k1_pem)
    signers = bundle_keys(sig_manifest) if sig_manifest else []
    k1_is_signer = any(k.fingerprint == k1_fp for k in signers)
    records.append(
        {
            "schema": "ledger.key/v0",
            "fingerprint": k1_fp,
            "format": "cosign-public-key",
            "algorithm": f"rsa-{rsa_bits(k1_pem)}",
            "public_key": k1_pem,
            "published_by": {
                "documented_by": (
                    f"{SIGSTORE_DOCS}: every release image ships the ClusterImagePolicy that names this key"
                ),
                "location": (
                    f"{ref} -> layer {manifests.layer.digest} -> {POLICY_FILE}"
                    " -> .spec.policy.rootOfTrust.publicKey.keyData"
                ),
                "obtained_by": (
                    "registry v2: manifest, release-manifests layer (digest verified), YAML parsed, base64 decoded"
                ),
                "discovered_by": f"file listed under release-manifests/ of {ref}",
            },
            "first_seen": {"at": now, "in": rel},
            "roles": ["required-by-cluster-image-policy"] + (["cosign-signer"] if k1_is_signer else []),
            "notes": "Key that OpenShift clusters require for release images (ClusterImagePolicy/openshift).",
        }
    )

    # --- Other cosign keys found in the Rekor bundles of the release's signatures ---
    sig_ref = f"{graph.RELEASE_REPO}:sha256-{observed.digest.split(':', 1)[1]}.sig"
    for key in signers:
        if key.fingerprint == k1_fp:
            continue
        records.append(
            {
                "schema": "ledger.key/v0",
                "fingerprint": key.fingerprint,
                "format": "cosign-public-key",
                "algorithm": f"rsa-{rsa_bits(key.pem)}",
                "public_key": key.pem,
                "published_by": {
                    "documented_by": (
                        "No published location known: only present in the Rekor bundle of each cosign signature"
                    ),
                    "location": (
                        f"{sig_ref} -> layers {key.layers} -> annotation {_BUNDLE_ANNOTATION}"
                        " -> Payload.body -> spec.signature.publicKey.content"
                    ),
                    "obtained_by": "registry v2: .sig manifest, layer annotations, base64 decoded",
                    "discovered_by": f"public keys carried by the Rekor bundles of the cosign signatures of {ref}",
                },
                "first_seen": {"at": now, "in": f"cosign signature of {rel}"},
                "roles": ["cosign-signer"],
                "notes": "Secondary cosign signer; purpose and rotation policy not documented by Red Hat.",
            }
        )

    # --- OpenPGP release key: published file, cross-checked against signature-1 of the same release ---
    armored, _ = http.fetch_bytes(GPG_KEY_URL)
    info = tools.import_key(armored)
    roles: list[str] = []
    try:
        sig1, _ = http.fetch_bytes(observed.signature1_url)
        if tools.signature_packets(sig1).key_id == info.key_id:
            roles = ["gpg-atomic-signer"]
    except http.HttpError as e:
        if e.status != 404:
            raise
    notes = "; ".join(p for p in (info.user_id, f"created {info.created_at}" if info.created_at else None) if p)
    pgp: dict[str, Any] = {
        "schema": "ledger.key/v0",
        "fingerprint": info.fingerprint,
        "format": "pgp-public-key",
        "public_key": armored.decode("utf-8"),
        "key_id": info.key_id,
        "published_by": {
            "documented_by": f"Red Hat Customer Portal, Product Signing Keys ({GPG_KEY_PAGE})",
            "location": GPG_KEY_URL,
            "obtained_by": (
                "HTTP GET of the armored key file (redirects followed); identity read with gpg in a temporary keyring"
            ),
            "discovered_by": (
                f"key id inside {observed.signature1_url} -> short key id -> file name {info.short_key_id}.txt"
            ),
        },
        "first_seen": {"at": now, "in": f"gpg signature of {rel}"},
        "roles": roles or ["unknown"],
        "notes": notes,
    }
    if info.bits:
        pgp["algorithm"] = f"rsa-{info.bits}"
    records.append(pgp)
    return records
