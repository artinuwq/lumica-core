"""Telegram Login по OpenID Connect (authorization code + PKCE)."""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
from functools import lru_cache
from urllib.parse import urlencode, urlsplit

import jwt
import requests

from lumica.services.bulk.links import public_base_url

ISSUER = "https://oauth.telegram.org"


def site_url() -> str:
    """Сайт поддержки живёт на том же домене, что и Mini App (PUBLIC_BASE_URL / WEBAPP_URL)."""
    parts = urlsplit(public_base_url())
    return f"{parts.scheme}://{parts.netloc}" if parts.netloc else ""


def enabled() -> bool:
    return bool(site_url() and os.getenv("TELEGRAM_OIDC_CLIENT_ID") and os.getenv("TELEGRAM_OIDC_CLIENT_SECRET"))


def redirect_uri() -> str:
    return f"{site_url()}/auth/telegram/callback"


def start() -> tuple[str, str, str]:
    """(адрес авторизации, state, code_verifier)."""
    state, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    query = urlencode({
        "client_id": os.environ["TELEGRAM_OIDC_CLIENT_ID"], "redirect_uri": redirect_uri(),
        "response_type": "code", "scope": "openid profile", "state": state,
        "code_challenge": challenge, "code_challenge_method": "S256",
    })
    return f"{ISSUER}/auth?{query}", state, verifier


@lru_cache(maxsize=1)
def _jwks() -> jwt.PyJWKClient:
    return jwt.PyJWKClient(f"{ISSUER}/.well-known/jwks.json", timeout=10)


def verify_id_token(token: str, key=None) -> dict:
    key = key or _jwks().get_signing_key_from_jwt(token).key
    return jwt.decode(token, key, algorithms=["RS256", "ES256"], issuer=ISSUER,
                      audience=os.environ["TELEGRAM_OIDC_CLIENT_ID"],
                      options={"require": ["exp", "iat", "iss", "aud"]})


def exchange(code: str, verifier: str) -> dict:
    client_id = os.environ["TELEGRAM_OIDC_CLIENT_ID"]
    response = requests.post(
        f"{ISSUER}/token", auth=(client_id, os.environ["TELEGRAM_OIDC_CLIENT_SECRET"]), timeout=15,
        data={"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri(),
              "client_id": client_id, "code_verifier": verifier},
    )
    response.raise_for_status()
    return verify_id_token(response.json()["id_token"])
