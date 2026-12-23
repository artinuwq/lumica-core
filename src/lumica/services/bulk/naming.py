"""Имена серверов в Bulk-подписке: «🇩🇪 Германия • alho» (флаг + название • имя подключения).

Название и флаг берутся из региона панели. Имя подключения: дружелюбное имя, которое админ
задал подключению в Lumica, иначе remark подключения на панели, иначе имя из ссылки без
служебного префикса с именем клиента (3x-ui клеит ``<клиент>-<подключение>``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from urllib.parse import quote, unquote, urlsplit, urlunsplit

from lumica.domain.models import Panel, PanelInbound, Region
from lumica.services.bulk.builder import BulkEntry
from lumica.services.bulk.normalize import normalize_name

SEPARATOR = " • "
MAX_DISPLAY_NAME = 64
_SEP_CLASS = r"[-._@:~|/\s•·—–]"


def flag_emoji(code: str | None) -> str:
    value = str(code or "").strip().upper()
    # коды, которых нет в ISO, но которыми называют серверы (FL-1 - Финляндия)
    value = {"UK": "GB", "FL": "FI", "FIN": "FI"}.get(value, value)
    if len(value) == 2 and value.isascii() and value.isalpha():
        return "".join(chr(0x1F1E6 + ord(ch) - ord("A")) for ch in value)
    return ""


def server_title(panel: Panel | None, region: Region | None) -> str:
    """«🇩🇪 Германия»: флаг по коду региона, название региона (иначе имя панели)."""
    if panel is None:
        return ""
    name = (region.name if region is not None else "") or panel.name or ""
    flag = flag_emoji(region.code if region is not None else panel.region)
    return f"{flag} {name}".strip()


def friendly_name(title: str, connection: str) -> str:
    title, connection = (title or "").strip(), (connection or "").strip()
    return f"{title}{SEPARATOR}{connection}" if title and connection else (title or connection)


def clean_display_name(value) -> str | None:
    """Имя для подписки от админа: без лишних пробелов, не длиннее лимита; пусто = сбросить."""
    text = " ".join(str(value or "").split())
    return text[:MAX_DISPLAY_NAME] or None


def _email_regex(email: str) -> str:
    parts = [re.escape(p) for p in re.split(r"[-._@:~|/\s•·—–]+", email.strip()) if p]
    return rf"{_SEP_CLASS}*".join(parts)


def strip_client_name(fragment: str, emails) -> str:
    """Убирает имя клиента с начала или конца имени из ссылки; разделители любые (-, ., пробел...)."""
    text = normalize_name(fragment)
    for email in sorted({e for e in emails if e}, key=len, reverse=True):
        rx = _email_regex(email)
        if not rx:
            continue
        m = re.match(rf"^\s*{rx}\s*{_SEP_CLASS}\s*(.+)$", text, re.IGNORECASE)
        if m and m.group(1).strip():
            return m.group(1).strip()
        m = re.match(rf"^(.+?)\s*{_SEP_CLASS}\s*{rx}\s*$", text, re.IGNORECASE)
        if m and m.group(1).strip():
            return m.group(1).strip()
    return text


@dataclass(frozen=True)
class InboundInfo:
    port: int | None
    remark: str
    display_name: str
    clients: tuple[tuple[str, str], ...]   # (id клиента, email)


def _inbound_info(row: PanelInbound) -> InboundInfo:
    settings = row.settings if isinstance(row.settings, dict) else {}
    raw = settings.get("clients")
    clients = []
    for item in raw if isinstance(raw, list) else []:
        if isinstance(item, dict):
            clients.append((str(item.get("id") or item.get("password") or item.get("auth") or ""), str(item.get("email") or "")))
    return InboundInfo(row.port, str(row.remark or "").strip(), str(getattr(row, "display_name", "") or "").strip(),
                       tuple(clients))


def _link_user(link: str) -> str:
    try:
        return unquote(urlsplit(link).username or "")
    except ValueError:
        return ""


def match_inbound(inbounds: list[InboundInfo], entry: BulkEntry) -> InboundInfo | None:
    by_port = [i for i in inbounds if entry.port is not None and i.port == entry.port]
    if len(by_port) <= 1:
        return by_port[0] if by_port else None
    uuid = _link_user(entry.link)
    with_client = [i for i in by_port if uuid and any(cid == uuid for cid, _ in i.clients)]
    return with_client[0] if len(with_client) == 1 else None


def connection_label(entry: BulkEntry, inbounds: list[InboundInfo]) -> str:
    uuid = _link_user(entry.link)
    inbound = match_inbound(inbounds, entry)
    if inbound is not None and (inbound.display_name or inbound.remark):
        return inbound.display_name or inbound.remark
    emails = [email for i in inbounds for cid, email in i.clients if uuid and cid == uuid]
    return strip_client_name(entry.name, emails) or entry.host


def _with_fragment(link: str, name: str) -> str:
    try:
        parts = urlsplit(link)
    except ValueError:
        return link
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, quote(name, safe="")))


def name_entries(db, entries: list[BulkEntry]) -> list[BulkEntry]:
    """Дружелюбные имена для записей Bulk: и в `name`, и во фрагменте ссылки (#...).
    Если про панель ничего не известно, запись остаётся как есть."""
    panel_ids = {e.server_id for e in entries if e.server_id}
    if not panel_ids:
        return entries
    panels = {p.id: p for p in db.query(Panel).filter(Panel.id.in_(panel_ids)).all()}
    regions = {r.id: r for r in db.query(Region).all()}
    regions_by_code = {r.code.lower(): r for r in regions.values()}
    inbounds: dict[str, list[InboundInfo]] = {}
    for row in db.query(PanelInbound).filter(PanelInbound.panel_id.in_(panel_ids)).order_by(PanelInbound.id).all():
        inbounds.setdefault(row.panel_id, []).append(_inbound_info(row))
    out = []
    for entry in entries:
        panel = panels.get(entry.server_id)
        if panel is None:
            out.append(entry)
            continue
        region = regions.get(panel.region_id) or regions_by_code.get(str(panel.region or "").lower())
        name = friendly_name(server_title(panel, region), connection_label(entry, inbounds.get(panel.id, [])))
        out.append(replace(entry, name=name, link=_with_fragment(entry.link, name)) if name else entry)
    return out


def public_name_for_inbound(panel: Panel, region: Region | None, inbound: PanelInbound) -> str:
    info = _inbound_info(inbound)
    return friendly_name(server_title(panel, region), info.display_name or info.remark)
