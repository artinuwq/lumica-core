"""Сервис Bulk: сбор источников пользователя, кэш в БД, токен-ссылки."""

from __future__ import annotations

import hashlib
import logging
import os
import re
import secrets
import time
from urllib.parse import urlsplit
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from dataclasses import dataclass, replace
from datetime import datetime, timezone

import requests

from lumica.domain.models import BulkLink, BulkSourceCache, Panel, Subscription, VpnAccount
from lumica.services.bulk.metadata import parse_userinfo
from lumica.services.bulk.diagnose import ClientFacts, client_facts, failure_hint
from lumica.services.bulk.builder import (
    BulkEntry,
    BulkResult,
    CachedSource,
    SourceSnapshot,
    build_bulk,
)
from lumica.services.bulk.normalize import parse_subscription_payload
from lumica.services.bulk.redact import redact_url
from lumica.services.panel_sub import fetch_user_agent, set_fetch_user_agent, sub_prefixes
from lumica.services.panels.registry import PanelRegistry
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


def _http_reason(response, url: str) -> str:
    """«HTTP 404 (Server: nginx) «404 page not found»»: по ответу видно, кто именно сказал 404 -
    панель 3x-ui, nginx или что-то перед ними. Секретные части адреса из текста вырезаются."""
    code = getattr(response, "status_code", None)
    if not code:
        return "HTTP-ошибка"
    reason = f"HTTP {code}"
    server = str(getattr(response, "headers", {}).get("Server", "") or "").strip()[:30]
    reason += f" (Server: {server})" if server else " (заголовок Server не указан)"
    body = re.sub(r"<[^>]+>", " ", str(getattr(response, "text", "") or ""))
    body = " ".join(body.split())[:60]
    for part in [p for p in urlsplit(url).path.split("/") if len(p) >= 6]:
        body = body.replace(part, "***")
    return f"{reason} «{body}»" if body else f"{reason}, тело пустое"


def fetch_subscription_detailed(
    url: str,
    *,
    timeout: float | tuple[float, float] = (FETCH_CONNECT_TIMEOUT, FETCH_READ_TIMEOUT),
    user_agent: str | None = None,
    usage: dict | None = None,
) -> tuple[list[str] | None, str]:
    """(ссылки | None, причина сбоя). Причина короткая и без секретов - её видит админ."""
    try:
        kwargs = {"headers": {"User-Agent": user_agent}} if user_agent else {}
        response = requests.get(url, timeout=timeout, verify=_verify_tls(), **kwargs)
        response.raise_for_status()
        links = parse_subscription_payload(response.text or "")
        if links and usage is not None:
            usage.update(parse_userinfo((getattr(response, "headers", None) or {}).get("subscription-userinfo", "")))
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
        return None, _http_reason(getattr(exc, "response", None), url)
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


def _call_fetch(fetch, url: str, deadline: float | None, user_agent: str | None = None, usage: dict | None = None) -> tuple[list[str] | None, str]:
    """Один запрос -> (ссылки, причина сбоя). У настоящего загрузчика таймаут не больше
    оставшегося времени; у подменённого (тесты) причины нет."""
    if fetch is fetch_subscription_links:
        timeout: float | tuple[float, float] = (FETCH_CONNECT_TIMEOUT, FETCH_READ_TIMEOUT)
        if deadline is not None:
            remaining = max(0.5, deadline - time.monotonic())
            timeout = (min(FETCH_CONNECT_TIMEOUT, remaining), min(FETCH_READ_TIMEOUT, remaining))
        links, reason = fetch_subscription_detailed(url, timeout=timeout, user_agent=user_agent, usage=usage)
        if links is None:
            logger.warning("bulk: source fetch failed for %s: %s", redact_url(url), reason)
        return links, reason
    links = fetch(url)
    return links, "" if links else "нет данных"


def _panel_api_links(db, panel: Panel | None, facts: ClientFacts):
    """Запасной путь: функция, берущая ссылки клиента через API панели, или None.

    Отключённых и просроченных клиентов не берём - сама подписка их тоже не отдаёт.
    Всё, что читается из БД, читаем здесь: функция выполняется в отдельном потоке."""
    if panel is None or not facts.emails:
        return None
    if facts.enabled is False or facts.expired or facts.inbound_enabled is False:
        return None
    try:
        registry = PanelRegistry()
        auth = registry.get_auth_payload(db, panel)
        client = registry.get_provider(panel.provider)._client(panel, auth)
    except Exception as exc:  # noqa: BLE001 - без доступа к панели запасного пути просто нет
        logger.warning("bulk: panel %s: API недоступен (%s)", panel.id, type(exc).__name__)
        return None

    def load() -> list[str]:
        links: list[str] = []
        for email in facts.emails:
            payload = client.clients_links(email)
            items = payload.get("obj") if isinstance(payload, dict) else None
            for item in items if isinstance(items, list) else []:
                for link in str(item or "").splitlines():
                    link = link.strip()
                    if "://" in link and link not in links:
                        links.append(link)
        return links

    return load


def _call_panel_api(load, deadline: float | None) -> tuple[list[str] | None, str]:
    """Ссылки через API панели в пределах оставшегося времени; причина без секретов."""
    remaining = None if deadline is None else deadline - time.monotonic()
    if remaining is not None and remaining < 0.3:
        return None, "не успели проверить (лимит времени)"
    pool = ThreadPoolExecutor(max_workers=1)
    try:
        links = pool.submit(load).result(timeout=remaining)
    except FutureTimeout:
        return None, "таймаут"
    except Exception as exc:  # noqa: BLE001 - текст ошибки содержит секретный путь и имя клиента
        code = re.search(r"HTTP (\d{3})", str(exc))
        return None, f"HTTP {code.group(1)}" if code else type(exc).__name__
    finally:
        pool.shutdown(wait=False)
    return (links, "") if links else (None, "ссылок нет")


def _fetch_source(key, panel_id, candidates, hint, ua, api_links, fetch, deadline) -> SourceSnapshot:
    """candidates - [(url, subId)]; hint - почему может быть 404 (показывается только при сбое)."""
    tried: list[str] = []
    reasons: list[str] = []
    links: list[str] | None = None
    used = None
    used_sid = None
    out_of_time = False
    usage: dict = {}
    for url, sid in candidates[:MAX_SOURCE_ATTEMPTS]:
        if deadline is not None and deadline - time.monotonic() < 0.3:
            out_of_time = True
            break
        tried.append(url)
        got, reason = _call_fetch(fetch, url, deadline, ua, usage)
        if got:
            links, used, used_sid = got, url, sid
            break
        reasons.append(reason)
    api_reason = ""
    if not links and api_links is not None:
        links, api_reason = _call_panel_api(api_links, deadline)
    if links and used:
        note = f"получено {len(links)} ссылок: {redact_url(used)}"
    elif links:
        why = next((r for r in reasons if r), "адрес подписки неизвестен")
        note = f"получено {len(links)} ссылок через API панели (подписка не ответила: {why})"
    elif tried:
        details = "; ".join(f"{redact_url(u)} - {r or 'нет ответа'}" for u, r in zip(tried, reasons))
        note = f"нет ответа (проверено адресов: {len(tried)}): {details}"
        if out_of_time:
            note += "; остальные не успели проверить (лимит времени)"
        if hint:
            note += f"; {hint}"
    elif out_of_time:
        note = "не успели проверить (лимит времени), повтор в фоне"
    else:
        note = "адрес подписки неизвестен (нет sub_id или настроек подписки панели)"
    if api_reason:
        note += f"; API панели: {api_reason}"
    return SourceSnapshot(key, panel_id, tuple(links or ()), ok=bool(links), note=note, used_sub_id=used_sid, usage=usage or None)


def _interleave(lists: list[list[tuple[str, str]]]) -> list[tuple[str, str]]:
    """По кругу берём адреса у каждого subId, чтобы лимит попыток не съел вариант с другим subId."""
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for i in range(max((len(x) for x in lists), default=0)):
        for lst in lists:
            if i < len(lst) and lst[i][0] not in seen:
                seen.add(lst[i][0])
                out.append(lst[i])
    return out


def _build_plans(db, user_id: int):
    """(план источников, аккаунты по ключу). План: (key, panel_id, [(url, subId)], подсказка, User-Agent, запрос через API)."""
    accounts = (
        db.query(VpnAccount)
        .filter(VpnAccount.user_id == user_id, VpnAccount.status == "active")
        .order_by(VpnAccount.id)
        .all()
    )
    plans: list[tuple] = []
    by_key: dict[str, list[VpnAccount]] = {}
    for account in accounts:
        meta = account.meta_json if isinstance(account.meta_json, dict) else {}
        sub_id = str(meta.get("sub_id") or "").strip()
        if not sub_id:
            continue
        panel_id = str(meta.get("panel_id") or "") or None
        key = source_key(panel_id, sub_id)
        if key in by_key:
            by_key[key].append(account)
            continue
        by_key[key] = [account]
        extra_roots: list[str] = []
        prefixes: list[str] = []
        ua = None
        panel = None
        if panel_id:
            panel = db.query(Panel).filter(Panel.id == panel_id).first()
            root = panel_root(panel.base_url) if panel else None
            if root:
                extra_roots.append(root)
            if panel is not None and sub_prefixes(panel).classic:
                prefixes.append(sub_prefixes(panel).classic)
            ua = fetch_user_agent(panel) if panel is not None else None
        facts = client_facts(db, panel_id, account.identifier)
        sids = [x for x in facts.sub_ids if x != sub_id] + [sub_id]      # отличающийся subId с панели - первым
        lists = [
            [(u, sid) for u in build_subscription_urls(
                sid, meta.get("sub_url") if sid == sub_id else None, extra_roots=extra_roots, prefixes=prefixes)]
            for sid in sids
        ]
        plans.append((key, panel_id, _interleave(lists), failure_hint(sub_id, facts), ua,
                      _panel_api_links(db, panel, facts)))
    return plans, by_key


def collect_sources(db, user_id: int, fetch=fetch_subscription_links, *, budget: float | None = None) -> list[SourceSnapshot]:
    """По одному источнику на (панель, sub_id) активных VpnAccount пользователя.

    Источники опрашиваются параллельно и укладываются в ``budget`` секунд (если задан).
    Если на панели у клиента другой subId, чем сохранён в Lumica, пробуем оба; сработавший
    subId (подтверждён рабочей ссылкой) записываем в аккаунт - ссылка исправляется сама."""
    plans, by_key = _build_plans(db, user_id)
    if not plans:
        return []
    deadline = time.monotonic() + budget if budget else None
    if len(plans) == 1:
        results = [_fetch_source(*plans[0], fetch, deadline)]
    else:
        with ThreadPoolExecutor(max_workers=min(MAX_PARALLEL_SOURCES, len(plans))) as pool:
            futures = [pool.submit(_fetch_source, *plan, fetch, deadline) for plan in plans]
            results = [f.result() for f in futures]   # порядок источников сохраняется
    for snap in results:
        fixed = snap.used_sub_id
        for account in by_key.get(snap.source_key, []):
            meta = dict(account.meta_json or {})
            if snap.ok and fixed and fixed != meta.get("sub_id"):
                logger.info("bulk: subId аккаунта %s исправлен по данным панели (подтверждён рабочей ссылкой)", account.id)
                account.meta_json = meta = {**meta, "sub_id": fixed}
            if snap.usage and snap.usage != meta.get("usage"):
                account.meta_json = {**meta, "usage": snap.usage}
    return results


# Кем представляться панели при проверке: часть панелей/файрволов пускает только «похожие на приложение» запросы.
PROBE_USER_AGENTS: tuple[tuple[str, str | None], ...] = (
    ("как сейчас (python-requests)", None),
    ("Mozilla/5.0", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"),
    ("Happ", "Happ/2.15.0"),
    ("v2rayN", "v2rayN/7.0.0"),
)


def probe_user_sources(db, user_id: int, fetch_detailed=None) -> list[dict]:
    """Проверка источников клиента: первый адрес каждого источника пробуем с разными
    User-Agent. Если «как сейчас» не работает, а другой вариант работает - запоминаем его
    для панели (дальше Lumica обращается так). Секретные части адреса не показываются."""
    fetch_detailed = fetch_detailed or fetch_subscription_detailed
    plans, _ = _build_plans(db, user_id)
    panels = {p.id: p for p in db.query(Panel).all()}

    def run(plan_idx: int, variant_idx: int):
        url = plans[plan_idx][2][0][0] if plans[plan_idx][2] else None
        name, ua = PROBE_USER_AGENTS[variant_idx]
        if not url:
            return plan_idx, variant_idx, name, None, "адрес неизвестен", 0
        started = time.monotonic()
        links, reason = fetch_detailed(url, timeout=(FETCH_CONNECT_TIMEOUT, FETCH_READ_TIMEOUT), user_agent=ua)
        return plan_idx, variant_idx, name, links, reason, int((time.monotonic() - started) * 1000)

    jobs = [(i, v) for i in range(len(plans)) for v in range(len(PROBE_USER_AGENTS))]
    out: dict[int, list] = {i: [] for i in range(len(plans))}
    if jobs:
        with ThreadPoolExecutor(max_workers=min(8, len(jobs))) as pool:
            for plan_idx, variant_idx, name, links, reason, ms in pool.map(lambda j: run(*j), jobs):
                out[plan_idx].append({"variant": variant_idx, "name": name, "ok": bool(links),
                                      "reason": "" if links else reason, "ms": ms})
    report = []
    for i, plan in enumerate(plans):
        variants = sorted(out[i], key=lambda v: v["variant"])
        adopted = None
        panel = panels.get(plan[1])
        if variants and not variants[0]["ok"] and panel is not None:
            working = next((v for v in variants[1:] if v["ok"]), None)
            if working is not None:
                adopted = working["name"]
                set_fetch_user_agent(panel, PROBE_USER_AGENTS[working["variant"]][1])
        elif variants and variants[0]["ok"] and panel is not None and fetch_user_agent(panel):
            set_fetch_user_agent(panel, None)       # без подмены всё работает - подмена не нужна
        report.append({
            "server_id": plan[1], "url": redact_url(plan[2][0][0]) if plan[2] else "",
            "variants": [{k: v for k, v in item.items() if k != "variant"} for item in variants],
            "adopted": adopted,
        })
    return report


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
