"""Маскирование секретов (sub_id, UUID, пароли) для логов."""

from __future__ import annotations

from urllib.parse import urlsplit


def redact_url(url: str | None) -> str:
    """http(s)-адрес подписки без секретного хвоста: sub_id в пути и query скрыты."""
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        parts = urlsplit(raw)
    except ValueError:
        return "<invalid-url>"
    host = parts.hostname or ""
    port = f":{parts.port}" if parts.port else ""
    segments = [s for s in parts.path.split("/") if s]
    shown = "/".join(segments[:-1] + ["***"]) if segments else ""
    path = f"/{shown}" if shown else ""
    return f"{parts.scheme}://{host}{port}{path}"


def redact_link(link: str | None) -> str:
    """Ссылка подключения (vless://, trojan://...) без credentials: схема + host:port."""
    raw = str(link or "").strip()
    if "://" not in raw:
        return "<link>"
    scheme = raw.split("://", 1)[0].lower()
    if scheme == "vmess":
        return "vmess://***"
    try:
        parts = urlsplit(raw)
        host = parts.hostname or "?"
        port = f":{parts.port}" if parts.port else ""
    except ValueError:
        return f"{scheme}://***"
    return f"{scheme}://***@{host}{port}"
