"""Сервис Bulk: сбор источников пользователя, кэш в БД, токен-ссылки."""

from __future__ import annotations

import hashlib
import logging
import secrets
from dataclasses import replace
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

FETCH_TIMEOUT_SECONDS = 8
MAX_SOURCE_ATTEMPTS = 4   # адресов-кандидатов на источник за один проход (иначе долгие таймауты)

# 12 символов без похожих (0 O o 1 l I): 56^12 ~ 2^70 вариантов.
TOKEN_ALPHABET = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
TOKEN_LENGTH = 12


def fetch_subscription_links(url: str, *, timeout: float = FETCH_TIMEOUT_SECONDS) -> list[str] | None:
    """Ссылки из sub-URL; None при сетевой/HTTP-ошибке (в лог - без секретов)."""
    try:
        response = requests.get(url, timeout=timeout)
        response.raise_for_status()
        return parse_subscription_payload(response.text or "")
    except Exception as exc:  # noqa: BLE001 - источник временно недоступен
        logger.warning("bulk: source fetch failed for %s: %s", redact_url(url), type(exc).__name__)
        return None


def source_key(panel_id: str | None, sub_id: str) -> str:
    """Стабильный ключ источника без утечки sub_id."""
    return hashlib.sha256(f"{panel_id or ''}|{sub_id}".encode()).hexdigest()[:16]


def _utc(dt: datetime | None) -> datetime | None:
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def collect_sources(db, user_id: int, fetch=fetch_subscription_links) -> list[SourceSnapshot]:
    """По одному источнику на (панель, sub_id) активных VpnAccount пользователя."""
    accounts = (
        db.query(VpnAccount)
        .filter(VpnAccount.user_id == user_id, VpnAccount.status == "active")
        .order_by(VpnAccount.id)
        .all()
    )
    sources: list[SourceSnapshot] = []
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
        links: list[str] | None = None
        candidates = build_subscription_urls(sub_id, meta.get("sub_url"), extra_roots=extra_roots, prefixes=prefixes)
        tried = candidates[:MAX_SOURCE_ATTEMPTS]
        used = None
        for url in tried:
            got = fetch(url)
            if got:
                links, used = got, url
                break
        if links:
            note = f"получено {len(links)} ссылок: {redact_url(used)}"
        elif tried:
            note = f"нет ответа (проверено адресов: {len(tried)}): {', '.join(redact_url(u) for u in tried)}"
        else:
            note = "адрес подписки неизвестен (нет sub_id или настроек подписки панели)"
        sources.append(SourceSnapshot(key, panel_id, tuple(links or ()), ok=bool(links), note=note))
    return sources


def _cache_rows(db, user_id: int) -> dict[str, BulkSourceCache]:
    rows = db.query(BulkSourceCache).filter(BulkSourceCache.user_id == user_id).order_by(BulkSourceCache.id).all()
    return {row.source_key: row for row in rows}


def refresh_user_bulk(db, user_id: int, *, fetch=fetch_subscription_links, now: float | None = None) -> BulkResult:
    now = now if now is not None else datetime.now(timezone.utc).timestamp()
    rows = _cache_rows(db, user_id)
    previous = {
        k: CachedSource(r.server_id, tuple(r.links or ()), _utc(r.fetched_at).timestamp(), int(r.failures or 0))
        for k, r in rows.items()
    }
    sources = collect_sources(db, user_id, fetch)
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


def get_bulk_entries(
    db, user_id: int, *, fetch=fetch_subscription_links, refresh_if_empty: bool = True
) -> list[BulkEntry]:
    """Из кэша; при пустом кэше (первый запрос) один раз обновляет синхронно."""
    entries = load_cached_entries(db, user_id)
    if entries or not refresh_if_empty:
        return entries
    return refresh_user_bulk(db, user_id, fetch=fetch).entries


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
