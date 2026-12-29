"""Сбор списков HWID-устройств с панелей 3x-ui и удаление устройств из них."""

from __future__ import annotations

import logging

from lumica.domain.models import Panel, VpnAccount
from lumica.infra.db import SessionLocal
from lumica.services.bulk.diagnose import client_facts
from lumica.services.devices import DeviceError, regroup, upsert_record

logger = logging.getLogger(__name__)


def _targets(db, user_id: int | None = None, active_only: bool = True) -> list[tuple[int, str, str]]:
    """(пользователь, панель, имя клиента): по одному запросу на подписку панели."""
    found: dict[tuple[int, str, str], str] = {}
    query = db.query(VpnAccount)
    if active_only:
        query = query.filter(VpnAccount.status == "active")
    if user_id is not None:
        query = query.filter(VpnAccount.user_id == user_id)
    for account in query.order_by(VpnAccount.id):
        meta = account.meta_json if isinstance(account.meta_json, dict) else {}
        panel_id = str(meta.get("panel_id") or "")
        if not panel_id:
            continue
        emails = client_facts(db, panel_id, account.identifier).emails
        email = emails[0] if emails else str(account.identifier or "").strip()
        if email:
            sub_id = str(meta.get("sub_id") or "") or email
            found.setdefault((account.user_id, panel_id, sub_id), email)
    return [(user_id, panel_id, email) for (user_id, panel_id, _), email in found.items()]


def purge_panel_hwid(db, registry, record) -> None:
    """Убирает устройство из панели, иначе следующий сбор вернёт его в список."""
    panel = db.query(Panel).filter(Panel.id == record.source).first()
    if panel is None:
        return  # панели больше нет - сбор из неё ничего не вернёт
    active = {email for _, panel_id, email in _targets(db, record.user_id) if panel_id == record.source}
    every = {email for _, panel_id, email in _targets(db, record.user_id, active_only=False)
             if panel_id == record.source}
    for email in sorted(active | every):
        try:
            provider = registry.get_provider(panel.provider)
            auth = registry.get_auth_payload(db, panel)
            for row in provider.list_client_hwids(panel, auth, email):
                if str(row.get("fingerprint") or "") != record.fingerprint:
                    continue
                if row.get("blocked"):
                    raise DeviceError(f"{panel.name}: устройство заблокировано в панели, сначала разблокируйте")
                provider.delete_client_hwid(panel, auth, email, int(row["id"]))
        except DeviceError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.warning("устройства: не удалить из панели %s: %s", panel.id, str(exc)[:200])
            # отключённого клиента на панели может уже не быть - это не мешает удалению
            if email in active:
                raise DeviceError(f"{panel.name}: панель не дала удалить устройство") from exc


def run_device_sync(registry, session_factory=None) -> int:
    """Возвращает число обработанных записей. Недоступная панель не мешает остальным."""
    factory = session_factory or SessionLocal
    with factory() as db:
        targets = _targets(db)
    broken: set[str] = set()
    touched: set[int] = set()
    total = 0
    for user_id, panel_id, email in targets:
        if panel_id in broken:
            continue
        with factory() as db:
            panel = db.query(Panel).filter(Panel.id == panel_id).first()
            if panel is None:
                continue
            try:
                provider = registry.get_provider(panel.provider)
                rows = provider.list_client_hwids(panel, registry.get_auth_payload(db, panel), email)
                for row in rows:
                    if not row.get("fingerprint"):
                        continue
                    upsert_record(
                        db, user_id=user_id, source=panel_id, hwid_fingerprint=str(row["fingerprint"]),
                        user_agent=row.get("userAgent"), device_os=row.get("deviceOs"),
                        os_version=row.get("osVersion"), device_model=row.get("deviceModel"),
                        first_seen=int(row.get("firstSeen") or 0), last_seen=int(row.get("lastSeen") or 0))
                    total += 1
                    touched.add(user_id)
                db.commit()
            except Exception as exc:  # noqa: BLE001
                db.rollback()
                broken.add(panel_id)
                logger.warning("устройства: панель %s не отдала список: %s", panel_id, str(exc)[:200])
    for user_id in touched:
        with factory() as db:
            regroup(db, user_id)
            db.commit()
    return total
