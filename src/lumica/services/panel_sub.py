"""Адрес подписки панели 3x-ui: подписка живёт НЕ на порту панели, а на своём
(subPort) и по настраиваемому пути (subPath / subJsonPath), например
``https://host:2096/0HoI1subUFxnxBNj7eKGX/<subId>``.

Адрес берётся из настроек самой панели (автоматически) либо задаётся админом вручную;
ручной вариант не перезаписывается автоматикой.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import quote, urlparse

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SubPrefixes:
    classic: str | None = None   # "https://host:2096/<subPath>/" - дописывается subId
    json: str | None = None      # то же для JSON-подписки (если включена в панели)


def _truthy(value) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return bool(value)


def _norm_path(value, default: str) -> str:
    path = str(value or "").strip() or default
    if not path.startswith("/"):
        path = "/" + path
    if not path.endswith("/"):
        path += "/"
    return path


def _prefix(settings: dict, base_url: str, uri_key: str, path_key: str, default_path: str) -> str | None:
    uri = str(settings.get(uri_key) or "").strip()
    if urlparse(uri).scheme in {"http", "https"} and urlparse(uri).netloc:
        return uri.rstrip("/") + "/"          # «Reverse proxy URI» из настроек панели - как есть
    host = str(settings.get("subDomain") or "").strip() or (urlparse(str(base_url or "")).hostname or "")
    if not host:
        return None
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"                     # IPv6
    tls = bool(str(settings.get("subCertFile") or "").strip() and str(settings.get("subKeyFile") or "").strip())
    scheme = "https" if tls else "http"
    try:
        port = int(settings.get("subPort") or 0)
    except (TypeError, ValueError):
        port = 0
    netloc = host if (not port or port == (443 if tls else 80)) else f"{host}:{port}"
    return f"{scheme}://{netloc}{_norm_path(settings.get(path_key), default_path)}"


def parse_sub_settings(settings: dict, panel_base_url: str) -> SubPrefixes:
    """Префиксы подписки по настройкам панели; выключенная подписка даёт None."""
    classic = None
    if settings.get("subEnable") is None or _truthy(settings.get("subEnable")):
        classic = _prefix(settings, panel_base_url, "subURI", "subPath", "/sub/")
    js = None
    if _truthy(settings.get("subJsonEnable")):
        js = _prefix(settings, panel_base_url, "subJsonURI", "subJsonPath", "/json/")
    return SubPrefixes(classic, js)


def _clean_url_prefix(value) -> str | None:
    raw = str(value or "").strip()
    parsed = urlparse(raw)
    if not raw or parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return None
    return raw.rstrip("/") + "/"


def sub_prefixes(panel) -> SubPrefixes:
    data = getattr(panel, "sub_settings", None)
    if not isinstance(data, dict):
        return SubPrefixes()
    return SubPrefixes(_clean_url_prefix(data.get("classic")), _clean_url_prefix(data.get("json")))


def sub_prefixes_for_meta(db, meta: dict | None) -> SubPrefixes:
    """Префиксы панели, к которой привязано подключение (meta_json.panel_id)."""
    from lumica.domain.models import Panel

    panel_id = str((meta or {}).get("panel_id") or "").strip()
    panel = db.query(Panel).filter(Panel.id == panel_id).first() if panel_id else None
    return sub_prefixes(panel) if panel is not None else SubPrefixes()


def subscription_url(prefix: str | None, sub_id: str | None) -> str | None:
    sid = str(sub_id or "").strip()
    return f"{prefix}{quote(sid)}" if prefix and sid else None


def fetch_user_agent(panel) -> str | None:
    """User-Agent, с которым панель отдаёт подписку Lumica (найден проверкой источников)."""
    data = getattr(panel, "sub_settings", None)
    ua = str(data.get("fetch_user_agent") or "").strip() if isinstance(data, dict) else ""
    return ua or None


def set_fetch_user_agent(panel, ua: str | None) -> None:
    data = dict(panel.sub_settings) if isinstance(panel.sub_settings, dict) else {}
    if ua:
        data["fetch_user_agent"] = ua
    else:
        data.pop("fetch_user_agent", None)
    panel.sub_settings = data or None


def set_manual_sub_settings(panel, classic: str | None, json_prefix: str | None) -> None:
    """Ручной адрес; пустые значения снимают ручной режим (дальше работает автоматика)."""
    ua = fetch_user_agent(panel)
    c, j = _clean_url_prefix(classic), _clean_url_prefix(json_prefix)
    if not c and not j:
        panel.sub_settings = {"fetch_user_agent": ua} if ua else None
        return
    panel.sub_settings = {"manual": True, "classic": c, "json": j,
                          "checked_at": datetime.now(timezone.utc).isoformat(), "error": None,
                          **({"fetch_user_agent": ua} if ua else {})}


def refresh_panel_sub_settings(db, registry, panel) -> dict:
    """Читает настройки подписки из панели и сохраняет префиксы. Ручной адрес не трогает.
    При ошибке прежние значения сохраняются, добавляется короткая причина (без секретов)."""
    current = dict(panel.sub_settings) if isinstance(panel.sub_settings, dict) else {}
    if current.get("manual"):
        return current
    now = datetime.now(timezone.utc).isoformat()
    try:
        auth = registry.get_auth_payload(db, panel)
        provider = registry.get_provider(panel.provider)
        getter = getattr(provider, "sub_settings", None)
        if not callable(getter):
            raise RuntimeError("провайдер не поддерживает чтение настроек подписки")
        prefixes = parse_sub_settings(getter(panel, auth), panel.base_url)
        data = {"manual": False, "classic": prefixes.classic, "json": prefixes.json, "checked_at": now, "error": None}
        if current.get("fetch_user_agent"):
            data["fetch_user_agent"] = current["fetch_user_agent"]
    except Exception as exc:  # noqa: BLE001 - недоступная панель не должна ломать задачу
        logger.warning("sub settings: panel %s: %s", panel.id, type(exc).__name__)
        data = {**current, "manual": False, "checked_at": now,
                "error": f"{type(exc).__name__}: настройки подписки не получены"}
    panel.sub_settings = data
    return data
