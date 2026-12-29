"""Argon2id, одноразовые секреты, TOTP (RFC 6238) и ограничение частоты запросов."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
import threading
import time

from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error, InvalidHashError

_hasher = PasswordHasher()  # Argon2id
_DUMMY_HASH = _hasher.hash("lumica-dummy-secret")
_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # без похожих 0/O, 1/I


def random_code(groups: int, size: int = 4) -> str:
    return "-".join("".join(secrets.choice(_ALPHABET) for _ in range(size)) for _ in range(groups))


def normalize_code(value: str) -> str:
    return "".join(str(value or "").split()).upper()


def hash_secret(value: str) -> str:
    return _hasher.hash(value)


def verify_secret(stored: str | None, value: str) -> bool:
    """Проверка с одинаковой стоимостью и для несуществующей записи."""
    try:
        _hasher.verify(stored or _DUMMY_HASH, value or "")
    except (Argon2Error, InvalidHashError):
        return False
    return stored is not None


def token_digest(value: str, purpose: str) -> str:
    """Для высокоэнтропийных случайных токенов (сессии, коды привязки)."""
    pepper = os.getenv("SESSION_PEPPER", "")
    return hmac.new(pepper.encode(), f"{purpose}:{value}".encode(), hashlib.sha256).hexdigest()


def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp_at(secret: str, step: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def match_totp(secret: str, code: str, last_step: int, now: float | None = None) -> int | None:
    """Номер совпавшего шага (±30 с) или None. Использованный код повторно не принимается."""
    current = int((time.time() if now is None else now) // 30)
    code = str(code or "").strip()
    for step in (current - 1, current, current + 1):
        if step > last_step and hmac.compare_digest(totp_at(secret, step), code):
            return step
    return None


class RateLimiter:
    """Скользящее окно в памяти процесса (веб-сервер Lumica однопроцессный)."""

    def __init__(self) -> None:
        self._hits: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int, window: int) -> bool:
        now = time.monotonic()
        with self._lock:
            if len(self._hits) > 10_000:
                self._hits = {k: v for k, v in self._hits.items() if v and now - v[-1] < 3600}
            hits = [t for t in self._hits.get(key, []) if now - t < window]
            allowed = len(hits) < limit
            if allowed:
                hits.append(now)
            self._hits[key] = hits
            return allowed
