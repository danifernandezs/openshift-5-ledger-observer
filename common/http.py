"""HTTPS with urllib (standard library only): timeout, retries, no secrets in errors.

Every function accepts an optional ``headers`` mapping (for registry tokens and media types).
Authorization headers are never included in error messages or logs.
The network call is injectable through ``Fetcher`` so tests can use recorded responses.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from typing import Any

USER_AGENT = "openshift-5-ledger-observer/0.1.0"
DEFAULT_TIMEOUT = 30
DEFAULT_RETRIES = 3
DEFAULT_BACKOFF = 1.5
ERROR_BODY_MAX = 500


class HttpError(RuntimeError):
    """A request failed after exhausting its retries, or with a non-retryable status.

    ``headers`` (lowercase names) is kept for the registry challenge flow (``www-authenticate`` on a 401);
    request headers are never part of the error.
    """

    def __init__(self, url: str, status: int | None, body: str = "", headers: Mapping[str, str] | None = None) -> None:
        self.url = url
        self.status = status
        self.body = body[:ERROR_BODY_MAX]
        self.headers = dict(headers or {})
        super().__init__(
            f"HTTP {status} {url}: {self.body}" if status is not None else f"network error {url}: {self.body}"
        )


def _request(
    url: str,
    method: str,
    headers: Mapping[str, str] | None,
    timeout: int,
    retries: int,
    backoff: float,
    data: bytes | None = None,
) -> tuple[bytes, dict[str, str]]:
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json", **(headers or {})}
    last: Exception | None = None
    for attempt in range(1, retries + 1):
        req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read(), {k.lower(): v for k, v in resp.getheaders()}
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", "replace")
            resp_headers = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
            # 4xx means the request itself is wrong (except 429, which is transient): do not retry.
            if 400 <= e.code < 500 and e.code != 429:
                raise HttpError(url, e.code, body, resp_headers) from e
            last = HttpError(url, e.code, body, resp_headers)
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            last = HttpError(url, None, str(e))
        if attempt < retries:
            time.sleep(backoff**attempt)
    raise HttpError(
        url, getattr(last, "status", None), getattr(last, "body", str(last)), getattr(last, "headers", None)
    )


def fetch_bytes(url: str, headers: Mapping[str, str] | None = None, **kw: Any) -> tuple[bytes, dict[str, str]]:
    """GET. Returns (body, response headers in lowercase)."""
    return _request(url, "GET", headers, **_opts(kw))


def fetch_json(url: str, headers: Mapping[str, str] | None = None, **kw: Any) -> Any:
    """GET and decode JSON."""
    body, _ = fetch_bytes(url, headers, **kw)
    return json.loads(body.decode("utf-8"))


def post_json(url: str, body: Any = None, headers: Mapping[str, str] | None = None, **kw: Any) -> Any:
    """POST a JSON body and decode the JSON response."""
    hdrs = {**(headers or {}), "Content-Type": "application/json"}
    raw, _ = _request(url, "POST", hdrs, data=json.dumps(body or {}).encode(), **_opts(kw))
    return json.loads(raw.decode("utf-8"))


def head(url: str, headers: Mapping[str, str] | None = None, **kw: Any) -> dict[str, str]:
    """HEAD. Returns response headers in lowercase (the JSON Accept default is dropped)."""
    hdrs = dict(headers or {})
    opts = _opts(kw)
    hdrs.pop("Accept", None)
    _, h = _request(url, "HEAD", hdrs, **opts)
    return h


def _opts(kw: dict[str, Any]) -> dict[str, Any]:
    """Per-call overrides: timeout, retries, backoff."""
    unknown = set(kw) - {"timeout", "retries", "backoff"}
    if unknown:
        raise TypeError(f"unknown options: {sorted(unknown)}")
    return {
        "timeout": kw.get("timeout", DEFAULT_TIMEOUT),
        "retries": kw.get("retries", DEFAULT_RETRIES),
        "backoff": kw.get("backoff", DEFAULT_BACKOFF),
    }


# Signature of the injectable network function used by the rest of the observer (default: fetch_json).
Fetcher = Callable[[str], Any]
