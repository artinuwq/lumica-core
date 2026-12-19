"""Периодическое распределение пользователей по серверам."""

from __future__ import annotations

import logging

from lumica.infra.db import SessionLocal
from lumica.services.distribution.service import AssignmentSummary, run_assignment

logger = logging.getLogger(__name__)


def run_user_assignment(session_factory=None) -> AssignmentSummary:
    factory = session_factory or SessionLocal
    with factory() as db:
        try:
            summary = run_assignment(db)
            db.commit()
        except Exception:
            db.rollback()
            raise
    if summary.users_changed:
        logger.info(
            "assignment: changed=%d assigned=%d moved=%d reordered=%d",
            summary.users_changed, summary.assigned, summary.moved, summary.reordered,
        )
    return summary
