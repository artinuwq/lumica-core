"""Публичные адреса Bulk-подписки (общие для API, админки и бота)."""

from __future__ import annotations

import os

ROUTE = "BulkSub"


def public_base_url(fallback: str = "") -> str:
    """База публичных ссылок: PUBLIC_BASE_URL, затем WEBAPP_URL (кроме заглушки example.com),
    затем переданный ``fallback`` (адрес текущего запроса или значение по умолчанию бота)."""
    for name in ("PUBLIC_BASE_URL", "WEBAPP_URL"):
        value = os.getenv(name, "").strip().rstrip("/")
        if value and "example.com" not in value:
            return value
    return str(fallback or "").strip().rstrip("/")


def bulk_urls(token: str, base: str) -> tuple[str, str]:
    """(основная ссылка, она же с принудительным форматом Xray).

    Основная ссылка одна на все приложения: формат выбирается по приложению, а для
    приложения, которое не определилось само, администратор может добавить ?format=xray."""
    url = f"{base.rstrip('/')}/{ROUTE}/{token}"
    return url, f"{url}?format=xray"
