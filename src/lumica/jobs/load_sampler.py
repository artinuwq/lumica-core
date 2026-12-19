"""Замеры нагрузки панелей 3x-ui (не зависит от Telegram-мониторинга)."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from lumica.domain.models import Panel, ServerLoadSample
from lumica.infra.db import SessionLocal
from lumica.jobs.panel_monitor import _resource_percent, _to_float
from lumica.services.panels import PanelRegistry

logger = logging.getLogger(__name__)

RETENTION = timedelta(days=7)


def _int(value) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def sample_from_snapshot(snapshot: dict, panel_id: str, now: datetime) -> ServerLoadSample:
    status = snapshot.get("status") if isinstance(snapshot, dict) else None
    if not isinstance(status, dict):
        return ServerLoadSample(panel_id=panel_id, sampled_at=now, ok=False)
    net = status.get("netIO") if isinstance(status.get("netIO"), dict) else {}
    online = snapshot.get("online_clients")
    return ServerLoadSample(
        panel_id=panel_id,
        sampled_at=now,
        ok=True,
        cpu_pct=_to_float(status.get("cpu")),
        mem_pct=_resource_percent(status.get("mem")),
        net_up_bps=_to_float(net.get("up")),
        net_down_bps=_to_float(net.get("down")),
        tcp_count=_int(status.get("tcpCount")),
        udp_count=_int(status.get("udpCount")),
        online_clients=len(online) if isinstance(online, list) else None,
    )


def run_load_sampling(registry: PanelRegistry | None = None, session_factory=None, now: datetime | None = None) -> int:
    """Пишет по одному замеру на активную панель; сбой панели - это тоже замер (ok=False)."""
    registry = registry or PanelRegistry()
    factory = session_factory or SessionLocal
    now = now or datetime.now(timezone.utc)
    written = 0
    with factory() as db:
        for panel in db.query(Panel).filter(Panel.is_active == 1).order_by(Panel.id).all():
            try:
                auth = registry.get_auth_payload(db, panel)
                provider = registry.get_provider(panel.provider)
                getter = getattr(provider, "monitoring_snapshot", None)
                snapshot = getter(panel, auth) if callable(getter) else {}
            except Exception as exc:  # noqa: BLE001 - недоступная панель = неудачный замер
                registry.invalidate_panel(panel.id)
                logger.warning("load sample failed for panel %s: %s", panel.id, type(exc).__name__)
                snapshot = {}
            db.add(sample_from_snapshot(snapshot, panel.id, now))
            written += 1
        db.query(ServerLoadSample).filter(ServerLoadSample.sampled_at < now - RETENTION).delete()
        db.commit()
    return written
