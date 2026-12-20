"""Периодическое чтение настроек подписки панелей (subPort, subPath, subJsonPath...)."""

from __future__ import annotations

import logging

from lumica.domain.models import Panel
from lumica.infra.db import SessionLocal
from lumica.services.panel_sub import refresh_panel_sub_settings
from lumica.services.panels import PanelRegistry

logger = logging.getLogger(__name__)


def run_sub_settings_refresh(registry: PanelRegistry | None = None, session_factory=None) -> int:
    """Возвращает число панелей, у которых настройки получены успешно."""
    registry = registry or PanelRegistry()
    factory = session_factory or SessionLocal
    ok = 0
    with factory() as db:
        for panel in db.query(Panel).filter(Panel.is_active == 1).order_by(Panel.id).all():
            data = refresh_panel_sub_settings(db, registry, panel)
            if data.get("classic") and not data.get("error"):
                ok += 1
        db.commit()
    return ok
