"""Публичные адреса Bulk-подписки (общие для API, админки и бота)."""

from __future__ import annotations

import ipaddress
import os
from urllib.parse import urlsplit

ROUTE = "BulkSub"


def _is_local_host(host: str) -> bool:
    host = (host or "").lower()
    if host in {"localhost", "::1"} or host.endswith((".local", ".lan", ".internal", ".home.arpa")) or "." not in host:
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback


def _prefer_https(base: str) -> str:
    """Публичный адрес без явной настройки отдаём по https: приложения (iOS, новые Android)
    не принимают подписки по http://, а за nginx Flask видит http, даже если снаружи https."""
    parts = urlsplit(base)
    if parts.scheme == "http" and parts.hostname and not _is_local_host(parts.hostname):
        return "https://" + base.split("://", 1)[1]
    return base


def public_base_url(fallback: str = "") -> str:
    """База публичных ссылок: PUBLIC_BASE_URL, затем WEBAPP_URL (кроме заглушки example.com),
    затем переданный ``fallback`` (адрес запроса или значение бота; публичный http:// заменяется
    на https://). Явно заданные PUBLIC_BASE_URL/WEBAPP_URL не меняются."""
    for name in ("PUBLIC_BASE_URL", "WEBAPP_URL"):
        value = os.getenv(name, "").strip().rstrip("/")
        if value and "example.com" not in value:
            return value
    return _prefer_https(str(fallback or "").strip().rstrip("/"))


def bulk_urls(token: str, base: str) -> tuple[str, str]:
    """(основная ссылка, она же с принудительным форматом Xray).

    Основная ссылка одна на все приложения: формат выбирается по приложению, а для
    приложения, которое не определилось само, администратор может добавить ?format=xray."""
    url = f"{base.rstrip('/')}/{ROUTE}/{token}"
    return url, f"{url}?format=xray"


def insecure_link_warning(url: str) -> str | None:
    """Приложения (особенно iOS) не принимают подписки по http:// - подсказка админу."""
    parts = urlsplit(url or "")
    host = (parts.hostname or "").lower()
    if parts.scheme == "http" and host not in {"localhost", "127.0.0.1", "::1"}:
        return ("Ссылка начинается с http://: многие приложения не принимают такие подписки. "
                "Задай PUBLIC_BASE_URL=https://твой-домен (или проверь заголовок X-Forwarded-Proto в nginx).")
    return None
