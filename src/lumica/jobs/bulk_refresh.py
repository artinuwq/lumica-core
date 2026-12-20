"""Фоновое обновление Bulk-подписок: у каждого пользователя изолированно."""

from __future__ import annotations

import logging

from lumica.domain.models import VpnAccount
from lumica.infra.db import SessionLocal
from lumica.services.bulk.service import BACKGROUND_BUDGET_SECONDS, fetch_subscription_links, refresh_user_bulk

logger = logging.getLogger(__name__)


def run_bulk_refresh(session_factory=None, fetch=fetch_subscription_links) -> int:
    """Возвращает число успешно обновлённых пользователей."""
    factory = session_factory or SessionLocal
    with factory() as db:
        user_ids = [
            row[0]
            for row in db.query(VpnAccount.user_id).filter(VpnAccount.status == "active").distinct().all()
        ]
    done = 0
    for user_id in user_ids:
        with factory() as db:
            try:
                refresh_user_bulk(db, user_id, fetch=fetch, budget=BACKGROUND_BUDGET_SECONDS)
                db.commit()
                done += 1
            except Exception as exc:  # noqa: BLE001 - один пользователь не валит остальных
                db.rollback()
                logger.warning("bulk: refresh failed for user %s: %s", user_id, type(exc).__name__)
    return done
