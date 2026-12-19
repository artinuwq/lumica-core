"""Разбор и нормализация ссылок подключения для Bulk.

Ключ дедупликации включает протокол, host:port, credentials и ВСЕ параметры
транспорта/безопасности. Имя (#fragment / vmess ``ps``) в ключ не входит, поэтому
ссылки с разными credentials или параметрами никогда не склеиваются.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, quote, unquote, urlsplit, urlunsplit

_WS = re.compile(r"\s+")


@dataclass(frozen=True)
class NormalizedLink:
    key: str
    link: str
    scheme: str
    host: str
    port: int | None
    name: str


def normalize_name(value: str | None) -> str:
    return _WS.sub(" ", unquote(str(value or ""))).strip()


def decode_subscription_payload(raw_text: str) -> str:
    """Тело подписки -> текст со ссылками (поддерживает base64/urlsafe и plain)."""
    text = (raw_text or "").strip()
    if not text:
        return ""
    if "://" in text:
        return text
    compact = "".join(text.split())
    if not compact:
        return ""
    pad = len(compact) % 4
    if pad:
        compact += "=" * (4 - pad)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = decoder(compact.encode("utf-8"))
        except (binascii.Error, ValueError):
            continue
        as_text = decoded.decode("utf-8", errors="ignore").strip()
        if "://" in as_text:
            return as_text
    return text


def parse_subscription_payload(raw_text: str) -> list[str]:
    links: list[str] = []
    for line in decode_subscription_payload(raw_text).splitlines():
        item = line.strip()
        if item and "://" in item:
            links.append(item)
    return links


def _b64_json(payload: str) -> dict | None:
    compact = "".join(payload.split())
    compact += "=" * (-len(compact) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            data = json.loads(decoder(compact.encode("utf-8")).decode("utf-8"))
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        if isinstance(data, dict):
            return data
    return None


def _normalize_vmess(link: str) -> NormalizedLink | None:
    data = _b64_json(link.split("://", 1)[1])
    if data is None:
        return None
    name = normalize_name(data.get("ps"))
    core = {k: str(v).strip() for k, v in data.items() if k != "ps" and v not in (None, "")}
    host = str(core.get("add", "")).lower()
    try:
        port = int(core.get("port", ""))
    except ValueError:
        port = None
    key = "vmess|" + json.dumps(core, sort_keys=True, separators=(",", ":"))
    return NormalizedLink(key=key, link=link, scheme="vmess", host=host, port=port, name=name)


def normalize_link(link: str) -> NormalizedLink | None:
    """Нормализует одну ссылку; None, если разобрать нельзя."""
    raw = str(link or "").strip()
    if "://" not in raw:
        return None
    scheme = raw.split("://", 1)[0].lower()
    if scheme == "vmess":
        return _normalize_vmess(raw)
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    if not host:
        return None
    userinfo = unquote(parts.netloc.rsplit("@", 1)[0]) if "@" in parts.netloc else ""
    query = sorted(
        (k.lower(), v) for k, v in parse_qsl(parts.query, keep_blank_values=False) if v != ""
    )
    key = "|".join(
        [scheme, host, str(port or ""), userinfo, unquote(parts.path), repr(query)]
    )
    name = normalize_name(parts.fragment)
    clean = urlunsplit(
        (parts.scheme, parts.netloc, parts.path, parts.query, quote(name, safe="") if name else "")
    )
    return NormalizedLink(key=key, link=clean, scheme=scheme, host=host, port=port, name=name)
