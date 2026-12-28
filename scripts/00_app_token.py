#!/usr/bin/env python3
"""Obtain a short-lived installation access token for the GitHub App (used by run.sh to push).

Nothing long-lived is ever written to disk. The App private key (a PEM file mounted read-only) signs a
JWT valid for a few minutes; that JWT is exchanged for an installation access token valid for one hour
and scoped to the repositories the App is installed on.

    GITHUB_APP_ID                App ID (Settings -> Developer settings -> GitHub Apps)
    GITHUB_APP_INSTALLATION_ID   Installation ID (settings/installations/<id>, or GET /app/installations)
    GITHUB_APP_PRIVATE_KEY_FILE  path to the downloaded private key (.pem), mounted read-only
    GITHUB_API_URL               default https://api.github.com

    python scripts/00_app_token.py             -> prints the token (capture it; never log it)
    python scripts/00_app_token.py --identity  -> prints the bot's commit identity: name, then noreply email
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import jwt

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import http  # noqa: E402

GITHUB_API_URL = os.environ.get("GITHUB_API_URL", "https://api.github.com")
JWT_LIFETIME_SECONDS = 9 * 60  # GitHub accepts at most 10 minutes
CLOCK_SKEW_SECONDS = 60


def _env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise RuntimeError(f"{name} is not set")
    return value


def app_jwt(app_id: str, private_key_pem: str) -> str:
    now = int(time.time())
    return jwt.encode(
        {"iat": now - CLOCK_SKEW_SECONDS, "exp": now + JWT_LIFETIME_SECONDS, "iss": app_id},
        private_key_pem,
        algorithm="RS256",
    )


def _auth_headers(app_id: str, key_path: Path) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {app_jwt(app_id, key_path.read_text(encoding='utf-8'))}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }


def installation_token() -> str:
    app_id, installation_id = _env("GITHUB_APP_ID"), _env("GITHUB_APP_INSTALLATION_ID")
    key_path = Path(_env("GITHUB_APP_PRIVATE_KEY_FILE"))
    data = http.post_json(
        f"{GITHUB_API_URL}/app/installations/{installation_id}/access_tokens", {}, _auth_headers(app_id, key_path)
    )
    token = data.get("token")
    if not token:
        raise RuntimeError("GitHub returned no installation token")
    return str(token)


def bot_identity(slug: str) -> tuple[str, str]:
    """(name, email) GitHub attributes to commits pushed with the App.

    The noreply address is `<bot user id>+<slug>[bot]@users.noreply.github.com`, where the numeric
    prefix is the id of the App's bot *user* (not the App id); with any other address GitHub leaves the
    commit unattributed.
    """
    bot = http.fetch_json(f"{GITHUB_API_URL}/users/{slug}%5Bbot%5D")
    user_id = bot.get("id")
    if not user_id:
        raise RuntimeError(f"GitHub returned no user id for {slug}[bot]")
    return f"{slug}[bot]", f"{user_id}+{slug}[bot]@users.noreply.github.com"


def identity() -> tuple[str, str]:
    app_id = _env("GITHUB_APP_ID")
    key_path = Path(_env("GITHUB_APP_PRIVATE_KEY_FILE"))
    app = http.fetch_json(f"{GITHUB_API_URL}/app", _auth_headers(app_id, key_path))
    slug = str(app.get("slug") or "")
    if not slug:
        raise RuntimeError("GitHub returned no slug for the App")
    return bot_identity(slug)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    try:
        if args[:1] == ["--identity"]:
            name, email = identity()
            print(name)
            print(email)
        elif args:
            print(f"error: unknown arguments {args}", file=sys.stderr)
            return 2
        else:
            print(installation_token())
    except (http.HttpError, OSError, RuntimeError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
