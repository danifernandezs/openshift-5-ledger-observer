"""External tools invoked as subprocesses, isolated from the host: gpg today, cosign later.

Every gpg call runs with its own temporary ``GNUPGHOME`` so the host keyring is never read or modified,
and in ``--batch`` mode so nothing can prompt. Missing tools are reported, not faked.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

GPG_TIMEOUT = 60
_KEYID_RE = re.compile(r"keyid ([0-9A-F]{16})")
# `:signature packet: algo 1, keyid ...\n\tversion 4, created 1797401366, ...` (created is on the next line)
_CREATED_RE = re.compile(r"^:signature packet:.*?created (\d+)", re.M | re.S)


class ToolError(RuntimeError):
    """A tool is missing, failed or produced output that could not be parsed."""


@dataclass(frozen=True)
class KeyInfo:
    fingerprint: str  # 40 hex, uppercase
    key_id: str  # last 16 hex of the fingerprint, uppercase
    user_id: str | None
    created_at: str | None  # key creation time from the key packet, ISO 8601 UTC
    bits: int | None  # public key size as reported by gpg (e.g. 4096)

    @property
    def short_key_id(self) -> str:
        """Last 8 hex: Red Hat names its published key file after it (`fd431d51.txt`)."""
        return self.fingerprint[-8:].lower()


@dataclass(frozen=True)
class SignaturePackets:
    """What the OpenPGP packets of a signed message say before any verification."""

    key_id: str  # 16 hex, uppercase, of the signing key
    created_at: str  # ISO 8601 UTC


@contextmanager
def _gnupg_home() -> Iterator[str]:
    with tempfile.TemporaryDirectory(prefix="observer-gnupg-") as home:
        os.chmod(home, 0o700)
        yield home


def gpg_version() -> str | None:
    exe = shutil.which("gpg")
    if not exe:
        return None
    out = subprocess.run([exe, "--version"], capture_output=True, text=True, check=False, timeout=30).stdout
    return out.strip().splitlines()[0] if out.strip() else "unknown"


def _run(args: list[str], home: str, inp: bytes | None = None) -> tuple[int, str, str]:
    exe = shutil.which("gpg")
    if not exe:
        raise ToolError("gpg is not installed")
    env = {**os.environ, "GNUPGHOME": home}
    proc = subprocess.run(
        [exe, "--homedir", home, "--no-tty", "--batch", "--quiet", *args],
        input=inp,
        capture_output=True,
        env=env,
        timeout=GPG_TIMEOUT,
        check=False,
    )
    return proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace")


def import_key(armored: bytes) -> KeyInfo:
    """Import an ASCII-armored public key into a throwaway keyring and return its identity."""
    with _gnupg_home() as home:
        code, _, err = _run(["--import"], home, armored)
        if code != 0:
            raise ToolError(f"gpg --import failed (exit {code}): {err.strip()[-300:]}")
        code, out, _ = _run(["--list-keys", "--with-colons"], home)
    fingerprint = key_id = created = bits = None
    uid: str | None = None
    for line in out.splitlines():
        # pub:-:4096:1:199E2F91FD431D51:1256212795:::-:::scSC::::::23::0:  (2 = bits, 4 = key id, 5 = created)
        if line.startswith("pub:"):
            fields = line.split(":")
            bits, key_id, created = int(fields[2]), fields[4].upper(), fields[5]
        elif line.startswith("fpr:") and fingerprint is None:
            fingerprint = line.split(":")[9].upper()
        elif line.startswith("uid:") and uid is None:
            uid = line.split(":")[9]
    if not fingerprint or len(fingerprint) != 40:
        raise ToolError(f"could not read the key fingerprint from gpg output: {out.strip()[-200:]}")
    created_at = (
        datetime.fromtimestamp(int(created), tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        if created and created.isdigit()
        else None
    )
    return KeyInfo(
        fingerprint=fingerprint,
        key_id=(key_id or fingerprint[-16:]).upper(),
        user_id=uid,
        created_at=created_at,
        bits=bits,
    )


def signature_packets(data: bytes) -> SignaturePackets:
    """Key id and creation time of the signature inside an OpenPGP signed message (e.g. `signature-1`)."""
    with _gnupg_home() as home:
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(data)
            path = fh.name
        try:
            code, out, err = _run(["--list-packets", path], home)
        finally:
            Path(path).unlink(missing_ok=True)
    text = out + err
    keyid = _KEYID_RE.search(text)
    created = _CREATED_RE.search(text)
    if code != 0 or not keyid or not created:
        raise ToolError(f"gpg --list-packets failed (exit {code}): {text.strip()[-300:]}")
    ts = datetime.fromtimestamp(int(created.group(1)), tz=UTC)
    return SignaturePackets(key_id=keyid.group(1), created_at=ts.strftime("%Y-%m-%dT%H:%M:%SZ"))


# ----------------------------------------------------------------------------------------------
# cosign
# --------------------------------------------------------------------------------------------

COSIGN_TIMEOUT = 180
_PGP_KEYID_RE = re.compile(r"using \w+ key ([0-9A-F]{16})")


@dataclass(frozen=True)
class CosignResult:
    """Outcome of `cosign verify --key <pub> --rekor-threshold=0 <image>@sha256:...` (offline verification)."""

    ok: bool
    verified: int  # number of signatures that verified with the key
    references: list[str]  # docker-reference of each verified signature (by digest and by tag)
    error: str | None


@dataclass(frozen=True)
class GpgResult:
    """Outcome of `gpg --decrypt` of an OpenPGP signed message with the signer's public key imported."""

    ok: bool
    key_id: str | None  # key the tool reports as the signer
    content: bytes  # the signed payload (e.g. the atomic container signature JSON)
    error: str | None


def cosign_version() -> str | None:
    exe = shutil.which("cosign")
    if not exe:
        return None
    out = subprocess.run([exe, "version"], capture_output=True, text=True, check=False, timeout=30).stdout
    m = re.search(r"GitVersion:\s*(\S+)", out)
    return m.group(1) if m else (out.strip().splitlines()[0] if out.strip() else "unknown")


def cosign_verify(image_ref: str, public_key_pem: str, extra_args: list[str] | None = None) -> CosignResult:
    """Verify offline every cosign signature of ``image_ref`` (a `repo@sha256:...` reference) with one key."""
    exe = shutil.which("cosign")
    if not exe:
        return CosignResult(ok=False, verified=0, references=[], error="cosign is not installed")
    with tempfile.NamedTemporaryFile("w", suffix=".pub", delete=False) as fh:
        fh.write(public_key_pem.strip() + "\n")
        key_path = fh.name
    try:
        os.chmod(key_path, 0o600)
        proc = subprocess.run(
            [exe, "verify", "--key", key_path, "--rekor-threshold=0", *(extra_args or []), image_ref],
            capture_output=True,
            text=True,
            timeout=COSIGN_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return CosignResult(False, 0, [], f"cosign timed out after {COSIGN_TIMEOUT}s")
    finally:
        Path(key_path).unlink(missing_ok=True)
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout).strip().splitlines()[-1:] or [""]
        return CosignResult(False, 0, [], f"cosign exit {proc.returncode}: {tail[0]}")
    try:
        entries = json.loads(proc.stdout)
    except json.JSONDecodeError:
        entries = []
    entries = entries if isinstance(entries, list) else [entries]
    refs = [str(e.get("critical", {}).get("identity", {}).get("docker-reference", "")) for e in entries]
    return CosignResult(True, len(entries), refs, None)


def gpg_decrypt(message: bytes, public_key_armored: bytes) -> GpgResult:
    """Decrypt a signed message after importing the signer's public key into a throwaway keyring."""
    with _gnupg_home() as home:
        code, _, err = _run(["--import"], home, public_key_armored)
        if code != 0:
            return GpgResult(False, None, b"", f"gpg --import failed (exit {code}): {err.strip()[-200:]}")
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(message)
            path = fh.name
        try:
            code, out, err = _run(["--decrypt", path], home)
        finally:
            Path(path).unlink(missing_ok=True)
    good = "Good signature" in err
    m = _PGP_KEYID_RE.search(err)
    reason = "BAD signature" if "BAD signature" in err else (err.strip().splitlines() or [f"exit {code}"])[-1]
    # The content is returned even when the signature does not verify: the caller records the fact.
    return GpgResult(
        bool(code == 0 and good),
        m.group(1) if m else None,
        out.encode("utf-8"),
        None if good else reason.removeprefix("gpg: "),
    )


def version_info() -> dict[str, str | None]:
    """Versions of every tool the observer may call, for the cycle record."""
    return {"gpg": gpg_version(), "cosign": cosign_version()}
