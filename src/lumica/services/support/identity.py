"""Единая идентичность: Support ID/Key, веб-сессии, вход через Telegram, привязка."""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone

from lumica.domain.models import (
    AccountClaim, AdminAuditLog, AdminMfa, AuthIdentity, AuthSession, SupportCredential, User, WebSession,
)
from lumica.services.panels.registry import decrypt_payload, encrypt_payload
from lumica.services.roles import load_role_bindings, role_allows

from . import security

SESSION_TTL = timedelta(days=7)
GUEST_TTL = timedelta(hours=12)
CLAIM_TTL = timedelta(hours=24)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def as_utc(value: datetime | None) -> datetime | None:
    if value is None or value.tzinfo:
        return value
    return value.replace(tzinfo=timezone.utc)


def is_admin(user: User | None) -> bool:
    """Роль определяет только сервер: запись в БД или ROLE_BINDINGS."""
    if user is None:
        return False
    bound = load_role_bindings().get(str(user.telegram_id or ""))
    return role_allows(user.role, "admin") or role_allows(bound, "admin")


def resolve_telegram_user(db, telegram_id: str, name: str | None, username: str | None) -> User:
    """Та же связка identity -> user, что и при входе из Mini App. Только для проверенного ID."""
    identity = db.query(AuthIdentity).filter_by(provider="telegram", provider_user_id=telegram_id).first()
    user = db.get(User, identity.user_id) if identity else None
    if user is None:
        user = db.query(User).filter(User.telegram_id == telegram_id).first()
    if user is None:
        user = User(telegram_id=telegram_id, name=name or username, username=username)
        db.add(user)
        db.flush()
    if identity is None:
        db.add(AuthIdentity(user_id=user.id, provider="telegram", provider_user_id=telegram_id))
    else:
        identity.user_id = user.id
    bound = load_role_bindings().get(telegram_id)
    if bound:
        user.role = bound
    db.flush()
    return user


def revoke_sessions(db, user_id: int, *, mini_app: bool = False) -> None:
    db.query(WebSession).filter(WebSession.user_id == user_id).delete()
    if mini_app:
        db.query(AuthSession).filter(AuthSession.user_id == user_id).delete()


def issue_credentials(db, user_id: int) -> tuple[str, str]:
    """Создаёт или перевыпускает ключ. Открытый ключ возвращается один раз."""
    key = security.random_code(5)
    row = db.query(SupportCredential).filter_by(user_id=user_id).first()
    if row is None:
        row = SupportCredential(user_id=user_id, support_id="LM-" + security.random_code(2), key_hash="")
        db.add(row)
    else:
        revoke_sessions(db, user_id)
    row.key_hash = security.hash_secret(key)
    row.key_enc = encrypt_payload({"support_key": key})
    db.flush()
    return row.support_id, key


def get_or_create_credentials(db, user_id: int) -> tuple[str, str]:
    """Возвращает действующие данные; старые записи без шифротекста безопасно перевыпускает."""
    row = db.query(SupportCredential).filter_by(user_id=user_id).first()
    if row is not None and row.key_enc:
        try:
            key = str(decrypt_payload(row.key_enc).get("support_key") or "")
        except (ValueError, KeyError, UnicodeError):
            key = ""
        if key and security.verify_secret(row.key_hash, key):
            return row.support_id, key
    # Ключ старых установок нельзя восстановить из хеша. Выпускаем новый один раз.
    return issue_credentials(db, user_id)


def check_credentials(db, support_id: str, key: str) -> User | None:
    row = db.query(SupportCredential).filter_by(support_id=security.normalize_code(support_id)).first()
    if not security.verify_secret(row.key_hash if row else None, security.normalize_code(key)):
        return None
    return db.get(User, row.user_id)


def create_session(db, *, method: str, user_id: int | None = None, ticket_id: int | None = None) -> str:
    token = secrets.token_urlsafe(32)
    db.query(WebSession).filter(WebSession.expires_at < utcnow()).delete()
    db.add(WebSession(
        token_hash=security.token_digest(token, "web"), user_id=user_id, guest_ticket_id=ticket_id,
        method=method, expires_at=utcnow() + (SESSION_TTL if user_id else GUEST_TTL),
    ))
    return token


def find_session(db, token: str | None) -> WebSession | None:
    if not token:
        return None
    row = db.query(WebSession).filter_by(token_hash=security.token_digest(token, "web")).first()
    if row is None or as_utc(row.expires_at) < utcnow():
        return None
    # После удаления пользователя внешний ключ обнуляется: такая сессия недействительна.
    return row if row.user_id or row.guest_ticket_id else None


def create_claim(db, user_id: int) -> str:
    db.query(AccountClaim).filter(AccountClaim.user_id == user_id, AccountClaim.used_at.is_(None)).delete()
    code = security.random_code(4)
    db.add(AccountClaim(user_id=user_id, code_hash=security.token_digest(code, "claim"),
                        expires_at=utcnow() + CLAIM_TTL))
    return code


def redeem_claim(db, code: str) -> User | None:
    digest = security.token_digest(security.normalize_code(code), "claim")
    row = db.query(AccountClaim).filter_by(code_hash=digest, used_at=None).first()
    if row is None or as_utc(row.expires_at) < utcnow():
        return None
    user = db.get(User, row.user_id)
    if user is None or is_admin(user):  # админский доступ кодом привязки не выдаётся
        return None
    row.used_at = utcnow()
    return user


def mfa_row(db, user_id: int) -> AdminMfa | None:
    return db.query(AdminMfa).filter_by(user_id=user_id).first()


def start_mfa(db, user_id: int) -> str:
    secret = security.new_totp_secret()
    row = mfa_row(db, user_id)
    if row is None:
        row = AdminMfa(user_id=user_id)
        db.add(row)
    row.secret_enc = encrypt_payload({"totp": secret})
    row.confirmed = False
    row.last_step = 0
    return secret


def verify_mfa(db, user_id: int, code: str) -> bool:
    row = mfa_row(db, user_id)
    if row is None:
        return False
    step = security.match_totp(decrypt_payload(row.secret_enc)["totp"], code, row.last_step)
    if step is None:
        return False
    row.last_step, row.confirmed = step, True
    return True


def audit(db, actor_id: int | None, action: str, target: str = "", ip: str = "", **details) -> None:
    db.add(AdminAuditLog(actor_user_id=actor_id, action=action, target=target, ip=ip, details=details or None))
