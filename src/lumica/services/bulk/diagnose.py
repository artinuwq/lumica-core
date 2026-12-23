"""Почему подписка клиента на панели не отдаётся (HTTP 404): сверяем с тем, что панель
сообщила при последней синхронизации (клиенты хранятся в настройках подключений)."""

from __future__ import annotations

import time
from dataclasses import dataclass

from lumica.domain.models import PanelInbound


def mask_sub_id(value) -> str:
    """subId частично скрыт: хватает, чтобы сравнить с панелью, но не раскрывает ссылку."""
    text = str(value or "").strip()
    if not text:
        return "пусто"
    if len(text) <= 6:
        return f"*** ({len(text)} симв.)"
    return f"{text[:2]}…{text[-2:]} ({len(text)} симв.)"


@dataclass(frozen=True)
class ClientFacts:
    found: bool = False
    sub_ids: tuple[str, ...] = ()
    enabled: bool | None = None          # включён ли клиент хотя бы в одном подключении
    expired: bool | None = None
    inbound_enabled: bool | None = None  # включено ли хотя бы одно подключение клиента
    emails: tuple[str, ...] = ()         # имена клиента на панели (для запроса ссылок через API)


def client_facts(db, panel_id: str | None, identifier: str | None) -> ClientFacts:
    ident = str(identifier or "").strip()
    if not panel_id or not ident:
        return ClientFacts()
    now_ms = time.time() * 1000
    sub_ids: list[str] = []
    emails: list[str] = []
    enabled: list[bool] = []
    expired: list[bool] = []
    inbound_on: list[bool] = []
    for row in db.query(PanelInbound).filter(PanelInbound.panel_id == panel_id).all():
        settings = row.settings if isinstance(row.settings, dict) else {}
        clients = settings.get("clients")
        for client in clients if isinstance(clients, list) else []:
            if not isinstance(client, dict):
                continue
            if ident not in {str(client.get("id") or ""), str(client.get("email") or ""), str(client.get("password") or "")}:
                continue
            sid = str(client.get("subId") or client.get("subid") or "").strip()
            if sid and sid not in sub_ids:
                sub_ids.append(sid)
            email = str(client.get("email") or "").strip()
            if email and email not in emails:
                emails.append(email)
            enabled.append(bool(client.get("enable", True)))
            try:
                exp = float(client.get("expiryTime") or 0)
            except (TypeError, ValueError):
                exp = 0.0
            expired.append(0 < exp < now_ms)
            inbound_on.append(bool(row.enabled))
    if not enabled:
        return ClientFacts()
    return ClientFacts(True, tuple(sub_ids), any(enabled), all(expired), any(inbound_on), tuple(emails))


def failure_hint(meta_sub_id: str | None, facts: ClientFacts) -> str:
    """Короткая подсказка админу, почему источник не ответил (без секретов)."""
    mine = f"subId в Lumica: {mask_sub_id(meta_sub_id)}"
    if not facts.found:
        return f"{mine}; клиент не найден в подключениях панели (синхронизируй подключения или клиент удалён)"
    if facts.enabled is False:
        return f"{mine}; клиент отключён на панели (3x-ui не отдаёт подписку отключённых клиентов)"
    if facts.expired:
        return f"{mine}; срок клиента на панели истёк"
    if facts.inbound_enabled is False:
        return f"{mine}; подключение клиента отключено на панели"
    if not facts.sub_ids:
        return f"{mine}; у клиента на панели нет subId (подписка там не создана)"
    if str(meta_sub_id or "") not in facts.sub_ids:
        theirs = ", ".join(mask_sub_id(s) for s in facts.sub_ids)
        return f"{mine}; на панели у клиента другой subId: {theirs}"
    return f"{mine}; совпадает с панелью, клиент включён - проверь адрес подписки панели"
