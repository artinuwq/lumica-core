"""Сервис Bulk: сбор источников пользователя, кэш в БД, токен-ссылки."""

from __future__ import annotations

import hashlib
import logging
import os
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import datetime, timezone

import requests

from lumica.domain.models import BulkLink, BulkSourceCache, Panel, Subscription, VpnAccount
from lumica.services.bulk.builder import (
    BulkEntry,
    BulkResult,
    CachedSource,
    SourceSnapshot,
    build_bulk,
)
from lumica.services.bulk.normalize import parse_subscription_payload
from lumica.services.bulk.redact import redact_url
from lumica.services.panel_sub import sub_prefixes
from lumica.services.subscription_links import build_subscription_urls, panel_root

logger = logging.getLogger(__name__)

FETCH_CONNECT_TIMEOUT = 3.0   # недоступный адрес не должен держать нас по 8 секунд
FETCH_READ_TIMEOUT = 5.0
MAX_SOURCE_ATTEMPTS = 4       # адресов-кандидатов на источник за один проход
MAX_PARALLEL_SOURCES = 8
BACKGROUND_BUDGET_SECONDS = 40.0   # общий лимит времени фонового обновления одного пользователя


def public_budget_seconds() -> float:
    """Сколько секунд максимум ждём источники прямо во время запроса клиента (Happ и др.
    ждут ответа ограниченное время): остальное доберёт фоновая задача."""
    try:
        return max(1.0, float(os.getenv("BULK_REQUEST_BUDGET_SEC", "6")))
    except ValueError:
        return 6.0

# 12 символов без похожих (0 O o 1 l I): 56^12 ~ 2^70 вариантов.
TOKEN_ALPHABET = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
TOKEN_LENGTH = 12


def _verify_tls() -> bool:
    """Проверка сертификата при загрузке подписок. Отключается только явно (самоподписанный
    сертификат на панели): BULK_FETCH_VERIFY_TLS=0."""
    return os.getenv("BULK_FETCH_VERIFY_TLS", "1").strip().lower() not in {"0", "false", "no", "off"}


def fetch_subscription_detailed(
    url: str, *, timeout: float | tuple[float, float] = (FETCH_CONNECT_TIMEOUT, FETCH_READ_TIMEOUT)
) -> tuple[list[str] | None, str]:
    """(ссылки | None, причина сбоя). Причина короткая и без секретов - её видит админ."""
    try:
        response = requests.get(url, timeout=timeout, verify=_verify_tls())
        response.raise_for_status()
        links = parse_subscription_payload(response.text or "")
        return (links, "") if links else (None, "пустой ответ (в подписке нет ссылок)")
    except requests.exceptions.SSLError:
        return None, "ошибка сертификата (SSL)"
    except requests.exceptions.ConnectTimeout:
        return None, "таймаут соединения"
    except requests.exceptions.ReadTimeout:
        return None, "таймаут ответа"
    except requests.exceptions.ConnectionError:
        return None, "нет соединения"
    except requests.exceptions.HTTPError as exc:
        code = getattr(getattr(exc, "response", None), "status_code", None)
        return None, f"HTTP {code}" if code else "HTTP-ошибка"
    except Exception as exc:  # noqa: BLE001 - источник временно недоступен
        return None, type(exc).__name__


def fetch_subscription_links(
    url: str, *, timeout: float | tuple[float, float] = (FETCH_CONNECT_TIMEOUT, FETCH_READ_TIMEOUT)
) -> list[str] | None:
    """Ссылки из sub-URL; None при сбое (в лог - без секретов)."""
    links, reason = fetch_subscription_detailed(url, timeout=timeout)
    if links is None:
        logger.warning("bulk: source fetch failed for %s: %s", redact_url(url), reason)
    return links


def source_key(panel_id: str | None, sub_id: str) -> str:
    """Стабильный ключ источника без утечки sub_id."""
    return hashlib.sha256(f"{panel_id or ''}|{sub_id}".encode()).hexdigest()[:16]


def _utc(dt: datetime | None) -> datetime | None:
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _call_fetch(fetch, url: str, deadline: float | None) -> tuple[list[str] | None, str]:
    """Один запрос -> (ссылки, причина сбоя). У настоящего загрузчика таймаут не больше
    оставшегося времени; у подменённого (тесты) причины нет."""
    if fetch is fetch_subscription_links:
        timeout: float | tuple[float, float] = (FETCH_CONNECT_TIMEOUT, FETCH_READ_TIMEOUT)
        if deadline is not None:
            remaining = max(0.5, deadline - time.monotonic())
            timeout = (min(FETCH_CONNECT_TIMEOUT, remaining), min(FETCH_READ_TIMEOUT, remaining))
        links, reason = fetch_subscription_detailed(url, timeout=timeout)
        if links is None:
            logger.warning("bulk: source fetch failed for %s: %s", redact_url(url), reason)
        return links, reason
    links = fetch(url)
    return links, "" if links else "нет данных"


def _fetch_source(key, panel_id, candidates, fetch, deadline) -> SourceSnapshot:
    tried: list[str] = []
    reasons: list[str] = []
    links: list[str] | None = None
    used = None
    out_of_time = False
    for url in candidates[:MAX_SOURCE_ATTEMPTS]:
        if deadline is not None and deadline - time.monotonic() < 0.3:
            out_of_time = True
            break
        tried.append(url)
        got, reason = _call_fetch(fetch, url, deadline)
        if got:
            links, used = got, url
            break
        reasons.append(reason)
    if links:
        note = f"получено {len(links)} ссылок: {redact_url(used)}"
    elif tried:
        details = "; ".join(f"{redact_url(u)} - {r or 'нет ответа'}" for u, r in zip(tried, reasons))
        note = f"нет ответа (проверено адресов: {len(tried)}): {details}"
        if out_of_time:
            note += "; остальные не успели проверить (лимит времени)"
    elif out_of_time:
        note = "не успели проверить (лимит времени), повтор в фоне"
    else:
        note = "адрес подписки неизвестен (нет sub_id или настроек подписки панели)"
    return SourceSnapshot(key, panel_id, tuple(links or ()), ok=bool(links), note=note)


def collect_sources(db, user_id: int, fetch=fetch_subscription_links, *, budget: float | None = None) -> list[SourceSnapshot]:
    """По одному источнику на (панель, sub_id) активных VpnAccount пользователя.

    Источники опрашиваются параллельно и укладываются в ``budget`` секунд (если задан):
    раньше они шли по очереди, и недоступные адреса складывали таймауты."""
    accounts = (
        db.query(VpnAccount)
        .filter(VpnAccount.user_id == user_id, VpnAccount.status == "active")
        .order_by(VpnAccount.id)
        .all()
    )
    plans: list[tuple[str, str | None, list[str]]] = []
    seen: set[str] = set()
    for account in accounts:
        meta = account.meta_json if isinstance(account.meta_json, dict) else {}
        sub_id = str(meta.get("sub_id") or "").strip()
        if not sub_id:
            continue
        panel_id = str(meta.get("panel_id") or "") or None
        key = source_key(panel_id, sub_id)
        if key in seen:
            continue
        seen.add(key)
        extra_roots: list[str] = []
        prefixes: list[str] = []
        if panel_id:
            panel = db.query(Panel).filter(Panel.id == panel_id).first()
            root = panel_root(panel.base_url) if panel else None
            if root:
                extra_roots.append(root)
            if panel is not None and sub_prefixes(panel).classic:
                prefixes.append(sub_prefixes(panel).classic)
        candidates = build_subscription_urls(sub_id, meta.get("sub_url"), extra_roots=extra_roots, prefixes=prefixes)
        plans.append((key, panel_id, candidates))
    if not plans:
        return []
    deadline = time.monotonic() + budget if budget else None
    if len(plans) == 1:
        return [_fetch_source(*plans[0], fetch, deadline)]
    with ThreadPoolExecutor(max_workers=min(MAX_PARALLEL_SOURCES, len(plans))) as pool:
        futures = [pool.submit(_fetch_source, *plan, fetch, deadline) for plan in plans]
        return [f.result() for f in futures]   # порядок источников сохраняется


def _cache_rows(db, user_id: int) -> dict[str, BulkSourceCache]:
    rows = db.query(BulkSourceCache).filter(BulkSourceCache.user_id == user_id).order_by(BulkSourceCache.id).all()
    return {row.source_key: row for row in rows}


def refresh_user_bulk(
    db, user_id: int, *, fetch=fetch_subscription_links, now: float | None = None, budget: float | None = None
) -> BulkResult:
    now = now if now is not None else datetime.now(timezone.utc).timestamp()
    rows = _cache_rows(db, user_id)
    previous = {
        k: CachedSource(r.server_id, tuple(r.links or ()), _utc(r.fetched_at).timestamp(), int(r.failures or 0))
        for k, r in rows.items()
    }
    sources = collect_sources(db, user_id, fetch, budget=budget)
    result = build_bulk(sources, previous, now=now)
    current_keys = {s.source_key for s in sources}

    for key, row in rows.items():
        if key not in current_keys or key not in result.cache:
            db.delete(row)  # источник больше не принадлежит пользователю / истёк TTL
    for key, cached in result.cache.items():
        row = rows.get(key)
        if row is None:
            db.add(
                BulkSourceCache(
                    user_id=user_id,
                    source_key=key,
                    server_id=cached.server_id,
                    links=list(cached.links),
                    fetched_at=datetime.fromtimestamp(cached.fetched_at, timezone.utc),
                    failures=cached.failures,
                )
            )
        else:
            row.server_id = cached.server_id
            row.links = list(cached.links)
            row.fetched_at = datetime.fromtimestamp(cached.fetched_at, timezone.utc)
            row.failures = cached.failures
    db.flush()
    return result


def load_cached_entries(db, user_id: int) -> list[BulkEntry]:
    """Bulk из кэша без сетевых запросов."""
    rows = _cache_rows(db, user_id)
    entries: list[BulkEntry] = []
    seen: set[str] = set()
    for key, row in rows.items():
        part = build_bulk([SourceSnapshot(key, row.server_id, tuple(row.links or ()), True)], now=0).entries
        for entry in part:
            if entry.key in seen:
                continue
            seen.add(entry.key)
            entries.append(replace(entry, stale=int(row.failures or 0) > 0))
    return entries


@dataclass
class BulkOutcome:
    entries: list[BulkEntry]
    refreshed: bool = False      # кэш обновлялся прямо в этом запросе
    complete: bool = True        # все источники отвечают (нет устаревших и недоступных)


def get_bulk_outcome(
    db, user_id: int, *, fetch=fetch_subscription_links, refresh_if_empty: bool = True, budget: float | None = None
) -> BulkOutcome:
    """Из кэша; при пустом кэше (первый запрос) один раз обновляет с ограничением по времени."""
    entries = load_cached_entries(db, user_id)
    if entries:
        return BulkOutcome(entries, False, not any(e.stale for e in entries))
    if not refresh_if_empty:
        return BulkOutcome([], False, False)
    result = refresh_user_bulk(db, user_id, fetch=fetch, budget=budget)
    complete = not result.stale_sources and not result.dropped_sources and all(
        st["state"] == "ok" for st in result.status.values()
    )
    return BulkOutcome(result.entries, True, complete)


def get_bulk_entries(
    db, user_id: int, *, fetch=fetch_subscription_links, refresh_if_empty: bool = True, budget: float | None = None
) -> list[BulkEntry]:
    return get_bulk_outcome(db, user_id, fetch=fetch, refresh_if_empty=refresh_if_empty, budget=budget).entries


def _new_token(db) -> str:
    for _ in range(10):
        token = "".join(secrets.choice(TOKEN_ALPHABET) for _ in range(TOKEN_LENGTH))
        if not db.query(BulkLink.id).filter(BulkLink.token == token).first():
            return token
    raise RuntimeError("could not generate a unique bulk token")


def get_or_create_token(db, user_id: int) -> str:
    link = (
        db.query(BulkLink)
        .filter(BulkLink.user_id == user_id, BulkLink.revoked_at.is_(None))
        .order_by(BulkLink.id.desc())
        .first()
    )
    if link:
        return link.token
    link = BulkLink(user_id=user_id, token=_new_token(db))
    db.add(link)
    db.flush()
    return link.token


def rotate_token(db, user_id: int) -> str:
    now = datetime.now(timezone.utc)
    for link in db.query(BulkLink).filter(BulkLink.user_id == user_id, BulkLink.revoked_at.is_(None)).all():
        link.revoked_at = now
    link = BulkLink(user_id=user_id, token=_new_token(db))
    db.add(link)
    db.flush()
    return link.token


def find_user_by_token(db, token: str) -> int | None:
    token = str(token or "").strip()
    if not token or len(token) > 64:
        return None
    link = db.query(BulkLink).filter(BulkLink.token == token, BulkLink.revoked_at.is_(None)).first()
    if link is None:
        return None
    link.last_used_at = datetime.now(timezone.utc)
    return int(link.user_id)


def has_active_subscription(db, user_id: int) -> bool:
    """Те же условия, что у публичной ссылки (последняя подписка lifetime либо
    active и не истекла), но без побочных записей в БД - для бота и админки."""
    sub = (
        db.query(Subscription)
        .filter(Subscription.user_id == user_id)
        .order_by(Subscription.id.desc())
        .first()
    )
    if sub is None:
        return False
    status = (sub.status or "").strip().lower()
    if status == "lifetime":
        return True
    if status != "active":
        return False
    until = _utc(sub.access_until)
    return until is None or until >= datetime.now(timezone.utc)


def has_bulk_sources(db, user_id: int) -> bool:
    """Есть ли у пользователя хотя бы одно активное подключение со ссылкой подписки."""
    accounts = db.query(VpnAccount).filter(VpnAccount.user_id == user_id, VpnAccount.status == "active").all()
    return any(
        isinstance(a.meta_json, dict) and str(a.meta_json.get("sub_id") or "").strip() for a in accounts
    )
