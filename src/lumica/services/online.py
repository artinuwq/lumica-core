"""Кто из пользователей сейчас в сети: хотя бы на одном сервере."""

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

    def _fetch(self, db) -> dict[str, set[str]]:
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
            return {}
        pool = ThreadPoolExecutor(max_workers=min(8, len(calls)))
        futures = {pool.submit(provider.online_clients, panel, auth): panel_id
                   for panel_id, provider, panel, auth in calls}
        done, _ = wait(futures, timeout=WAIT_SECONDS)
        pool.shutdown(wait=False, cancel_futures=True)
        found: dict[str, set[str]] = {}
        for future in done:
            try:
                found[futures[future]] = set(future.result())
            except Exception as exc:  # noqa: BLE001
                logger.warning("онлайн: панель %s не ответила: %s", futures[future], type(exc).__name__)
        return found

    def user_ids(self, session_factory) -> list[int]:
        with self._lock:
            if time.monotonic() >= self._until:
                with session_factory() as db:
                    self._online = self._fetch(db)
                self._until = time.monotonic() + CACHE_SECONDS
            online = self._online
        result: set[int] = set()
        with session_factory() as db:
            for account in db.query(VpnAccount).filter(VpnAccount.status == "active"):
                meta = account.meta_json if isinstance(account.meta_json, dict) else {}
                panel_id = str(meta.get("panel_id") or "")
                names = online.get(panel_id)
                if not names or account.user_id in result:
                    continue
                emails = client_facts(db, panel_id, account.identifier).emails
                if names.intersection({str(account.identifier or ""), *emails}):
                    result.add(account.user_id)
        return sorted(result)
