"""Сборка Bulk из источников с кэшем последнего успешного снимка.

Правила:
- успешный источник заменяет свой снимок целиком;
- сбой (или пустой ответ) источника НЕ убирает его серверы: берётся прошлый
  снимок и записи помечаются stale; удаляются только после ``stale_ttl``;
- дубликаты (одинаковый ключ) схлопываются, разные credentials не объединяются.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from typing import Iterable

from lumica.services.bulk.normalize import NormalizedLink, normalize_link

DEFAULT_STALE_TTL_SECONDS = 24 * 3600


@dataclass(frozen=True)
class SourceSnapshot:
    """Результат одной попытки загрузки источника (sub-URL одного VpnAccount)."""

    source_key: str
    server_id: str | None
    links: tuple[str, ...] = ()
    ok: bool = True
    note: str = field(default="", compare=False)   # диагностика (адрес без секретов), в логику не входит
    used_sub_id: str | None = field(default=None, compare=False)   # subId, по которому подписка реально ответила
    usage: dict | None = field(default=None, compare=False)        # трафик клиента из subscription-userinfo


@dataclass(frozen=True)
class CachedSource:
    server_id: str | None
    links: tuple[str, ...]
    fetched_at: float
    failures: int = 0


@dataclass(frozen=True)
class BulkEntry:
    key: str
    link: str
    scheme: str
    host: str
    port: int | None
    name: str
    server_id: str | None
    source_keys: tuple[str, ...]
    stale: bool = False


@dataclass
class BulkResult:
    entries: list[BulkEntry] = field(default_factory=list)
    cache: dict[str, CachedSource] = field(default_factory=dict)
    stale_sources: list[str] = field(default_factory=list)
    dropped_sources: list[str] = field(default_factory=list)
    status: dict[str, dict] = field(default_factory=dict)   # source_key -> {server_id, state, note}


def build_bulk(
    sources: Iterable[SourceSnapshot],
    previous: dict[str, CachedSource] | None = None,
    *,
    now: float,
    stale_ttl: float = DEFAULT_STALE_TTL_SECONDS,
) -> BulkResult:
    previous = previous or {}
    result = BulkResult()
    seen: dict[str, int] = {}
    entries: list[BulkEntry] = []

    for src in sources:
        fresh = src.ok and bool(src.links)
        stale = False
        result.status[src.source_key] = {
            "server_id": src.server_id, "state": "ok" if fresh else "failed", "note": src.note}
        if fresh:
            links = tuple(src.links)
            result.cache[src.source_key] = CachedSource(src.server_id, links, now, 0)
        else:
            old = previous.get(src.source_key)
            if old is None or now - old.fetched_at > stale_ttl:
                result.dropped_sources.append(src.source_key)
                result.cache.pop(src.source_key, None)
                continue
            links = old.links
            stale = True
            result.status[src.source_key]["state"] = "stale"
            result.stale_sources.append(src.source_key)
            result.cache[src.source_key] = CachedSource(
                old.server_id, old.links, old.fetched_at, old.failures + 1
            )

        for raw in links:
            norm: NormalizedLink | None = normalize_link(raw)
            if norm is None:
                continue
            if norm.key in seen:
                idx = seen[norm.key]
                prev = entries[idx]
                if src.source_key not in prev.source_keys:
                    entries[idx] = BulkEntry(
                        **{
                            **prev.__dict__,
                            "source_keys": prev.source_keys + (src.source_key,),
                            "stale": prev.stale and stale,
                        }
                    )
                continue
            seen[norm.key] = len(entries)
            entries.append(
                BulkEntry(
                    key=norm.key,
                    link=norm.link,
                    scheme=norm.scheme,
                    host=norm.host,
                    port=norm.port,
                    name=norm.name,
                    server_id=src.server_id,
                    source_keys=(src.source_key,),
                    stale=stale,
                )
            )

    result.entries = entries
    return result


def apply_priority(entries: Iterable[BulkEntry], order: Iterable[str]) -> list[BulkEntry]:
    """Стабильно упорядочивает записи по приоритету серверов пользователя.

    ``order`` - panel_id: Primary первым, затем резервы. Записи одного сервера
    сохраняют взаимный порядок; серверы вне плана идут в конце как были.
    """
    rank = {panel_id: i for i, panel_id in enumerate(order)}
    items = list(entries)
    tail = len(rank)
    return sorted(items, key=lambda e: rank.get(e.server_id, tail)) if rank else items


def encode_bulk(entries: Iterable[BulkEntry]) -> str:
    """Классический формат подписки: base64 от списка URI (по одному в строке)."""
    body = "\n".join(e.link for e in entries)
    return base64.b64encode(body.encode("utf-8")).decode("ascii")
