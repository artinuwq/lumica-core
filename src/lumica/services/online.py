"""Кто из пользователей сейчас в сети (хотя бы на одном сервере) и когда был в сети."""

from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait

from lumica.domain.models import Panel, VpnAccount
from lumica.services.bulk.diagnose import client_facts

logger = logging.getLogger(__name__)

CACHE_SECONDS = 20
WAIT_SECONDS = 6   # зависшая панель не должна задерживать список


class OnlineCache:
    def __init__(self, registry):
        self.registry = registry
        self._lock = threading.Lock()
        self._until = 0.0
        self._online: dict[str, set[str]] = {}
        self._last: dict[str, dict[str, int]] = {}

    def _fetch(self, db) -> tuple[dict[str, set[str]], dict[str, dict[str, int]]]:
        calls = []
        for panel in self.registry.get_active_panels(db):
            try:
                provider = self.registry.get_provider(panel.provider)
                auth = self.registry.get_auth_payload(db, panel)
            except Exception as exc:  # noqa: BLE001
                logger.warning("онлайн: панель %s пропущена: %s", panel.id, type(exc).__name__)
                continue
            db.expunge(panel)   # объект уходит в другой поток, без обращений к сессии
            calls.append((panel.id, provider, panel, auth))
        if not calls:
            return {}, {}
        pool = ThreadPoolExecutor(max_workers=min(16, 2 * len(calls)))
        futures = {pool.submit(provider.online_clients, panel, auth): ("online", panel_id)
                   for panel_id, provider, panel, auth in calls}
        futures.update({pool.submit(provider.last_online, panel, auth): ("last", panel_id)
                        for panel_id, provider, panel, auth in calls if hasattr(provider, "last_online")})
        done, _ = wait(futures, timeout=WAIT_SECONDS)
        pool.shutdown(wait=False, cancel_futures=True)
        found: dict[str, set[str]] = {}
        last: dict[str, dict[str, int]] = {}
        for future in done:
            kind, panel_id = futures[future]
            try:
                if kind == "online":
                    found[panel_id] = set(future.result())
                else:
                    last[panel_id] = dict(future.result())
            except Exception as exc:  # noqa: BLE001
                logger.warning("онлайн: панель %s не ответила (%s): %s", panel_id, kind, type(exc).__name__)
        return found, last

    def user_ids(self, session_factory) -> list[int]:
        return self.status(session_factory)[0]

    def _refresh(self, session_factory) -> None:
        """Опрашивает панели, если кэш устарел. Вызывать только под self._lock."""
        if time.monotonic() >= self._until:
            with session_factory() as db:
                self._online, self._last = self._fetch(db)
            self._until = time.monotonic() + CACHE_SECONDS

    def _refresh_in_background(self, session_factory) -> None:
        if time.monotonic() < self._until or not self._lock.acquire(blocking=False):
            return  # кэш свежий или панели уже опрашиваются

        def run() -> None:
            try:
                self._refresh(session_factory)
            except Exception:  # noqa: BLE001
                logger.exception("онлайн: фоновое обновление не удалось")
            finally:
                self._lock.release()

        threading.Thread(target=run, daemon=True).start()

    def status(self, session_factory, wait_fresh: bool = True) -> tuple[list[int], dict[int, int]]:
        """(кто в сети, {пользователь: когда был в сети последний раз, мс})."""
        if wait_fresh:
            with self._lock:
                self._refresh(session_factory)
        else:
            self._refresh_in_background(session_factory)
        online, last = self._online, self._last
        result: set[int] = set()
        seen: dict[int, int] = {}
        with session_factory() as db:
            for account in db.query(VpnAccount).filter(VpnAccount.status == "active"):
                meta = account.meta_json if isinstance(account.meta_json, dict) else {}
                panel_id = str(meta.get("panel_id") or "")
                names = online.get(panel_id) or set()
                times = last.get(panel_id) or {}
                if not names and not times:
                    continue
                emails = client_facts(db, panel_id, account.identifier).emails
                mine = {str(account.identifier or ""), *emails}
                if names & mine:
                    result.add(account.user_id)
                latest = max((times.get(name, 0) for name in mine), default=0)
                if latest > seen.get(account.user_id, 0):
                    seen[account.user_id] = latest
        return sorted(result), seen
