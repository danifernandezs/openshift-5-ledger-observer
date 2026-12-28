"""Docker Registry v2 API client (token or basic auth), standard library only.

Works with quay.io and any registry that implements the distribution v2 protocol. Authentication
follows the standard challenge flow: GET /v2/ returns a ``WWW-Authenticate`` challenge that tells
whether to use a bearer token (obtained from the realm, anonymously or with credentials) or basic auth.

The optional ``pull_secret`` is the standard ``{"auths": {"<host>": {"auth": "base64(user:password)"}}}``
document. When the host is not in it, the request proceeds anonymously. Credential values never appear
in error messages or logs.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import tarfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from common import http

QUAY_IO = "quay.io"
MANIFEST_ACCEPT = ", ".join(
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
)
# The layer carrying release-manifests/ is a few MB; the base OS layers are tens of MB. Trying the
# small layers first avoids downloading the whole image just to read a few files.
MAX_LAYER_BYTES = 32 * 1024 * 1024
_CHALLENGE_PARAM = re.compile(r'(\w+)="([^"]*)"')
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


@dataclass(frozen=True)
class Layer:
    digest: str
    size: int
    media_type: str


@dataclass(frozen=True)
class Manifest:
    """A manifest as served by the registry, plus the digest the registry reports for it."""

    digest: str
    media_type: str
    json: dict[str, Any]

    @property
    def layers(self) -> list[Layer]:
        return [
            Layer(digest=layer["digest"], size=int(layer.get("size", 0)), media_type=str(layer.get("mediaType", "")))
            for layer in self.json.get("layers", [])
        ]


# ----------------------------------------------------------------------------------------------
# Authentication
# ----------------------------------------------------------------------------------------------


def load_pull_secret(path: Path | str) -> dict[str, Any]:
    """Load a pull secret file (JSON). Returns {} for a missing path so callers can pass None instead."""
    p = Path(path)
    if not p.exists():
        return {}
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{p}: pull secret must be a JSON object")
    return data


def basic_authorization(pull_secret: Mapping[str, Any] | None, host: str) -> str | None:
    """`Basic <...>` value for ``host`` from the pull secret, or None when the secret does not cover it."""
    if not pull_secret:
        return None
    entry = (pull_secret.get("auths") or {}).get(host)
    if not isinstance(entry, dict):
        return None
    if entry.get("auth"):
        return "Basic " + str(entry["auth"])
    if entry.get("username") and entry.get("password"):
        raw = f"{entry['username']}:{entry['password']}".encode()
        return "Basic " + base64.b64encode(raw).decode()
    return None


def _challenge(host: str) -> tuple[str, dict[str, str]]:
    """Return (scheme, params) of the registry's ``WWW-Authenticate`` challenge (served with the 401)."""
    try:
        http.fetch_bytes(f"https://{host}/v2/", retries=1)
    except http.HttpError as e:
        if e.status != 401:
            raise
        challenge = e.headers.get("www-authenticate", "")
    else:
        challenge = ""
    if not challenge:
        return "none", {}
    parts = challenge.split(" ", 1)
    scheme = parts[0].lower()
    params = dict(_CHALLENGE_PARAM.findall(parts[1] if len(parts) > 1 else ""))
    return scheme, params


def auth_headers(host: str, repo: str, pull_secret: Mapping[str, Any] | None = None) -> dict[str, str]:
    """Authorization headers for pulling ``repo`` from ``host`` (anonymous unless the secret covers host)."""
    basic = basic_authorization(pull_secret, host)
    scheme, params = _challenge(host)
    if scheme == "bearer":
        realm = params.get("realm", f"https://{host}/v2/auth")
        query = {
            "service": params.get("service", host),
            "scope": params.get("scope") or f"repository:{repo}:pull",
        }
        url = realm + ("&" if "?" in realm else "?") + "&".join(f"{k}={v}" for k, v in query.items())
        data = http.fetch_json(url, headers={"Authorization": basic} if basic else None)
        token = data.get("token") or data.get("access_token")
        if not token:
            raise RuntimeError(f"{realm}: token endpoint returned no token")
        return {"Authorization": f"Bearer {token}"}
    if scheme == "basic" or basic:
        return {"Authorization": basic} if basic else {}
    return {}


# ----------------------------------------------------------------------------------------------
# Registry operations
# ----------------------------------------------------------------------------------------------


def manifest(host: str, repo: str, ref: str, auth: Mapping[str, str]) -> Manifest:
    """GET the manifest for a digest or a tag. ``ref`` may be `sha256:...` or a tag name."""
    return manifest_raw(host, repo, ref, auth)[1]


def manifest_raw(host: str, repo: str, ref: str, auth: Mapping[str, str]) -> tuple[bytes, Manifest]:
    """GET the manifest and return (bytes exactly as served, parsed Manifest)."""
    headers = {**auth, "Accept": MANIFEST_ACCEPT}
    body, h = http.fetch_bytes(f"https://{host}/v2/{repo}/manifests/{ref}", headers)
    digest = h.get("docker-content-digest") or ref
    if not _DIGEST_RE.match(digest):
        raise ValueError(f"{host}/{repo}@{ref}: registry did not report a valid digest ({digest!r})")
    parsed = Manifest(digest=digest, media_type=h.get("content-type", ""), json=json.loads(body.decode("utf-8")))
    return body, parsed


def blob(host: str, repo: str, digest: str, auth: Mapping[str, str]) -> bytes:
    """GET a blob by digest and verify its content against the digest."""
    if not _DIGEST_RE.match(digest):
        raise ValueError(f"invalid blob digest {digest!r}")
    body, _ = http.fetch_bytes(f"https://{host}/v2/{repo}/blobs/{digest}", headers=dict(auth))
    actual = "sha256:" + hashlib.sha256(body).hexdigest()
    if actual != digest:
        raise ValueError(f"{host}/{repo} blob {digest}: content digest mismatch ({actual})")
    return body


# ----------------------------------------------------------------------------------------------
# Release images
# ----------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class ReleaseManifests:
    """The `release-manifests/` files shipped inside a release image, and the layer they came from."""

    layer: Layer
    files: dict[str, bytes]

    def text(self, name: str) -> str:
        return self.files[f"release-manifests/{name}"].decode("utf-8")


def release_manifests(
    host: str,
    repo: str,
    image: Manifest,
    auth: Mapping[str, str],
    max_layer_bytes: int = MAX_LAYER_BYTES,
) -> ReleaseManifests:
    """Locate the layer that carries ``release-manifests/`` and extract its files.

    Layers are tried smallest first and never larger than ``max_layer_bytes``; each one is verified
    against its digest before being opened.
    """
    candidates = sorted((c for c in image.layers if 0 < c.size <= max_layer_bytes), key=lambda c: c.size)
    for layer in candidates:
        data = blob(host, repo, layer.digest, auth)
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                files = {
                    m.name: tf.extractfile(m).read()  # type: ignore[union-attr]
                    for m in tf.getmembers()
                    if m.isfile() and m.name.startswith("release-manifests/")
                }
        except (tarfile.TarError, OSError, EOFError):
            continue
        if files:
            return ReleaseManifests(layer=layer, files=files)
    raise LookupError(
        f"{host}/{repo}@{image.digest}: no layer under {max_layer_bytes} bytes contains release-manifests/"
    )
