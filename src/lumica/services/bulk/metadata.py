"""Метаданные мульти-подписки для Happ и INCY: трафик, срок, поддержка, описание."""

from __future__ import annotations

import base64
from datetime import timezone

from lumica.domain.models import Subscription, VpnAccount
from lumica.services.settings import SettingsManager

SUPPORT_URL_KEY = "subscription.support_url"
DESCRIPTION_KEY = "subscription.description"
DESCRIPTION_LIMIT = 200  # предел announce в Happ


def parse_userinfo(value: str) -> dict[str, int]:
    """upload/download из заголовка subscription-userinfo панели."""
    out: dict[str, int] = {}
    for part in str(value or "").split(";"):
        key, _, raw = part.partition("=")
        if key.strip() in ("upload", "download") and raw.strip().isdigit():
            out[key.strip()] = int(raw.strip())
    return out


def read_settings(db) -> dict[str, str]:
    manager = SettingsManager(db)
    return {
        "support_url": str(manager.get_value(SUPPORT_URL_KEY, "") or ""),
        "description": str(manager.get_value(DESCRIPTION_KEY, "") or ""),
    }


def save_settings(db, support_url: str, description: str) -> dict[str, str]:
    """ValueError с понятным текстом, если значения не подходят."""
    url, text = support_url.strip(), description.strip()
    if url and (not url.isascii() or any(c.isspace() for c in url) or len(url) > 500
                or not url.lower().startswith(("https://", "http://", "tg://"))):
        raise ValueError("Ссылка поддержки должна начинаться с https://, http:// или tg:// и быть без пробелов")
    if len(text) > DESCRIPTION_LIMIT:
        raise ValueError(f"Описание не длиннее {DESCRIPTION_LIMIT} символов")
    manager = SettingsManager(db)
    manager.set_setting(SUPPORT_URL_KEY, url)
    manager.set_setting(DESCRIPTION_KEY, text)
    return {"support_url": url, "description": text}


def _userinfo(db, user_id: int) -> str:
    sources: dict[tuple, dict] = {}  # один клиент панели считаем один раз
    for account in db.query(VpnAccount).filter(VpnAccount.user_id == user_id, VpnAccount.status == "active").all():
        meta = account.meta_json if isinstance(account.meta_json, dict) else {}
        if isinstance(meta.get("usage"), dict):
            sources[(meta.get("panel_id"), meta.get("sub_id"))] = meta["usage"]
    upload = sum(int(u.get("upload") or 0) for u in sources.values())
    download = sum(int(u.get("download") or 0) for u in sources.values())
    sub = db.query(Subscription).filter(Subscription.user_id == user_id).order_by(Subscription.id.desc()).first()
    expire = 0  # 0 = без срока
    if sub is not None and (sub.status or "").strip().lower() != "lifetime" and sub.access_until:
        until = sub.access_until
        if until.tzinfo is None:
            until = until.replace(tzinfo=timezone.utc)
        expire = int(until.timestamp())
    # total=0: общего лимита у пользователя в Lumica нет
    return f"upload={upload}; download={download}; total=0; expire={expire}"


def metadata_headers(db, user_id: int, user_agent: str) -> dict[str, str]:
    settings = read_settings(db)
    headers = {"subscription-userinfo": _userinfo(db, user_id)}
    if settings["support_url"]:
        headers["support-url"] = settings["support_url"]
    if settings["description"]:
        encoded = "base64:" + base64.b64encode(settings["description"].encode("utf-8")).decode("ascii")
        # INCY читает profile-description, Happ - announce
        headers["profile-description" if "incy" in (user_agent or "").lower() else "announce"] = encoded
    return headers
