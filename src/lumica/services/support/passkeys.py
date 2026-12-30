"""WebAuthn/Passkeys для второго фактора администраторов сайта поддержки."""

from __future__ import annotations

import base64
import json
from urllib.parse import urlsplit

from . import oidc


class PasskeyError(ValueError):
    """Некорректная конфигурация или данные WebAuthn."""


def b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def b64url_decode(value: str) -> bytes:
    raw = str(value or "").strip()
    if not raw or len(raw) > 8192:
        raise PasskeyError("Некорректный идентификатор Passkey")
    try:
        return base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    except (ValueError, TypeError) as exc:
        raise PasskeyError("Некорректные данные Passkey") from exc


def relying_party() -> tuple[str, str]:
    """Возвращает (RP ID, origin) из фактической публичной конфигурации сайта."""
    parts = urlsplit(oidc.site_url())
    if (parts.scheme.lower() != "https" or not parts.hostname or parts.username or parts.password
            or parts.path not in ("", "/") or parts.query or parts.fragment):
        raise PasskeyError("Для Passkey нужен корректный публичный HTTPS-адрес сайта")
    origin = f"https://{parts.netloc.lower()}"
    return parts.hostname.lower(), origin


def _options_dict(options) -> dict:
    from webauthn.helpers import options_to_json

    return json.loads(options_to_json(options))


def registration_options(*, user_id: int, user_name: str, display_name: str,
                         existing_ids: list[str]) -> tuple[dict, str, str, str]:
    from webauthn import generate_registration_options
    from webauthn.helpers.structs import (
        AuthenticatorSelectionCriteria,
        PublicKeyCredentialDescriptor,
        ResidentKeyRequirement,
        UserVerificationRequirement,
    )

    rp_id, origin = relying_party()
    options = generate_registration_options(
        rp_id=rp_id,
        rp_name="Lumica",
        user_id=f"lumica-admin:{user_id}".encode("utf-8"),
        user_name=(user_name or f"admin-{user_id}")[:120],
        user_display_name=(display_name or user_name or f"Администратор {user_id}")[:120],
        exclude_credentials=[PublicKeyCredentialDescriptor(id=b64url_decode(item)) for item in existing_ids],
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        timeout=120000,
    )
    return _options_dict(options), b64url_encode(options.challenge), rp_id, origin


def authentication_options(*, credential_ids: list[str]) -> tuple[dict, str, str, str]:
    from webauthn import generate_authentication_options
    from webauthn.helpers.structs import PublicKeyCredentialDescriptor, UserVerificationRequirement

    rp_id, origin = relying_party()
    options = generate_authentication_options(
        rp_id=rp_id,
        allow_credentials=[PublicKeyCredentialDescriptor(id=b64url_decode(item)) for item in credential_ids],
        user_verification=UserVerificationRequirement.REQUIRED,
        timeout=120000,
    )
    return _options_dict(options), b64url_encode(options.challenge), rp_id, origin


def verify_registration(*, credential: dict, expected_challenge: str, rp_id: str, origin: str):
    from webauthn import base64url_to_bytes, verify_registration_response

    return verify_registration_response(
        credential=credential,
        expected_challenge=base64url_to_bytes(expected_challenge),
        expected_rp_id=rp_id,
        expected_origin=origin,
        require_user_verification=True,
    )


def verify_authentication(*, credential: dict, expected_challenge: str, rp_id: str, origin: str,
                           public_key: str, sign_count: int):
    from webauthn import base64url_to_bytes, verify_authentication_response

    return verify_authentication_response(
        credential=credential,
        expected_challenge=base64url_to_bytes(expected_challenge),
        expected_rp_id=rp_id,
        expected_origin=origin,
        credential_public_key=base64url_to_bytes(public_key),
        credential_current_sign_count=int(sign_count or 0),
        require_user_verification=True,
    )
