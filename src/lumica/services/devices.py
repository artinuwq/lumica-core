"""Учёт устройств по HWID.

Сырые записи (DeviceRecord) - что пришло от панели или в мультиподписку. Устройство
(Device) объединяет записи одного пользователя:
  * один отпечаток HWID - всегда одно устройство;
  * разные приложения - только если совпали модель и версия ОС и кандидат ровно один
    с каждой стороны. Если внешний IP известен у обоих, он должен совпасть в пределах
    суток; панель IP не отдаёт, тогда достаточно пересечения по времени активности.
Ручное разделение запоминается (DeviceSplit) и автоматикой не отменяется."""

from __future__ import annotations

import hashlib
import ipaddress
import time
from itertools import combinations

from lumica.domain.models import Device, DeviceRecord, DeviceSplit

BULK_SOURCE = "bulk"
IP_WINDOW_MS = 24 * 3600 * 1000
MAX_IPS = 10
_GENERIC_MODELS = {"", "unknown", "android", "iphone", "ipad", "mac", "pc"}


class DeviceError(ValueError):
    pass


def fingerprint(hwid: str | None) -> str | None:
    """Тот же отпечаток, что показывает 3x-ui: первые 12 символов SHA-256."""
    raw = str(hwid or "").strip()
    if len(raw) < 6:
        return None
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def app_name(user_agent: str | None) -> str:
    head = str(user_agent or "").strip().split("/", 1)[0]
    return head.split(" ", 1)[0].lower()[:32]


def public_ip(value: str | None) -> str | None:
    """Только внешние адреса: 127.0.0.1 и адреса локальной сети за прокси склеили бы всех."""
    try:
        address = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return None
    return str(address) if address.is_global else None


def upsert_record(db, *, user_id: int, source: str, hwid_fingerprint: str, user_agent: str,
                  device_os: str, os_version: str, device_model: str,
                  first_seen: int, last_seen: int, ip: str | None = None) -> DeviceRecord:
    row = db.query(DeviceRecord).filter_by(
        user_id=user_id, source=source, fingerprint=hwid_fingerprint).first()
    if row is None:
        row = DeviceRecord(user_id=user_id, source=source, fingerprint=hwid_fingerprint,
                           first_seen=first_seen, last_seen=last_seen, ips={})
        db.add(row)
    newer = last_seen >= row.last_seen
    row.first_seen = min(row.first_seen, first_seen)
    row.last_seen = max(row.last_seen, last_seen)
    for field, value in (("user_agent", user_agent), ("device_os", device_os),
                         ("os_version", os_version), ("device_model", device_model)):
        value = str(value or "").strip()[:512]
        if value and (newer or not getattr(row, field)):
            setattr(row, field, value)
    row.app = app_name(row.user_agent)
    if ip:
        ips = {**(row.ips or {}), ip: last_seen}
        row.ips = dict(sorted(ips.items(), key=lambda item: item[1], reverse=True)[:MAX_IPS])
    db.flush()
    return row


def model_name(value: str | None) -> str:
    """Некоторые приложения повторяют производителя: «TECNO TECNO KJ7» -> «TECNO KJ7»."""
    words: list[str] = []
    for word in str(value or "").split():
        if not words or words[-1].lower() != word.lower():
            words.append(word)
    return " ".join(words)


def _signature(records) -> tuple[str, str, str] | None:
    latest = max(records, key=lambda r: r.last_seen)
    model = model_name(latest.device_model).lower()
    version = (latest.os_version or "").strip().lower()
    if model in _GENERIC_MODELS or model.startswith(("windows", "linux")) or not version:
        return None
    return model, (latest.device_os or "").strip().lower(), version


def _shared_ip(first, second) -> bool:
    for a in first:
        for b in second:
            for ip, seen in (a.ips or {}).items():
                other = (b.ips or {}).get(ip)
                if other is not None and abs(seen - other) <= IP_WINDOW_MS:
                    return True
    return False


def _same_place_or_time(first, second) -> bool:
    if any(r.ips for r in first) and any(r.ips for r in second):
        return _shared_ip(first, second)
    started = max(min(r.first_seen for r in first), min(r.first_seen for r in second))
    ended = min(max(r.last_seen for r in first), max(r.last_seen for r in second))
    return started - ended <= IP_WINDOW_MS


def _by_device(db, user_id: int) -> dict[int, list[DeviceRecord]]:
    groups: dict[int, list[DeviceRecord]] = {}
    for row in db.query(DeviceRecord).filter(DeviceRecord.user_id == user_id).order_by(DeviceRecord.id):
        if row.device_id is not None:
            groups.setdefault(row.device_id, []).append(row)
    return groups


def _split_pairs(db, user_id: int) -> set[tuple[str, str]]:
    return {(s.fingerprint_a, s.fingerprint_b)
            for s in db.query(DeviceSplit).filter(DeviceSplit.user_id == user_id)}


def _move(db, records, target_id: int) -> None:
    sources = {r.device_id for r in records} - {target_id}
    for row in records:
        row.device_id = target_id
    db.flush()
    for device_id in sources:
        if device_id and not db.query(DeviceRecord.id).filter(DeviceRecord.device_id == device_id).first():
            db.query(Device).filter(Device.id == device_id).delete(synchronize_session=False)


def regroup(db, user_id: int) -> None:
    """Раскладывает новые записи по устройствам и объединяет очевидные пары."""
    rows = db.query(DeviceRecord).filter(DeviceRecord.user_id == user_id).order_by(DeviceRecord.id).all()
    known = {r.fingerprint: r.device_id for r in rows if r.device_id is not None}
    for row in rows:
        if row.device_id is not None:
            continue
        if row.fingerprint not in known:
            device = Device(user_id=user_id, auto_merged=False)
            db.add(device)
            db.flush()
            known[row.fingerprint] = device.id
        row.device_id = known[row.fingerprint]
    db.flush()

    groups = _by_device(db, user_id)
    apps = {key: {r.app for r in records if r.app} for key, records in groups.items()}
    signatures = {key: _signature(records) for key, records in groups.items()}
    candidates: dict[int, list[int]] = {key: [] for key in groups}
    for a, b in combinations(sorted(groups), 2):
        if signatures[a] and signatures[a] == signatures[b] and apps[a] and apps[b] and not apps[a] & apps[b]:
            candidates[a].append(b)
            candidates[b].append(a)
    splits = _split_pairs(db, user_id)
    for a in sorted(groups):
        if len(candidates[a]) != 1:
            continue
        b = candidates[a][0]
        if b <= a or candidates[b] != [a] or not _same_place_or_time(groups[a], groups[b]):
            continue
        if any(tuple(sorted((x.fingerprint, y.fingerprint))) in splits
               for x in groups[a] for y in groups[b]):
            continue
        _move(db, groups[b], a)
        db.query(Device).filter(Device.id == a).update({Device.auto_merged: True})
    db.flush()


def merge(db, device_ids: list[int]) -> int:
    ids = sorted(set(device_ids))
    devices = db.query(Device).filter(Device.id.in_(ids)).all()
    if len(ids) < 2 or len(devices) != len(ids):
        raise DeviceError("выберите минимум два существующих устройства")
    if len({d.user_id for d in devices}) != 1:
        raise DeviceError("объединить можно только устройства одного пользователя")
    user_id = devices[0].user_id
    records = db.query(DeviceRecord).filter(DeviceRecord.device_id.in_(ids)).all()
    prints = {r.fingerprint for r in records}
    for split in db.query(DeviceSplit).filter(DeviceSplit.user_id == user_id).all():
        if split.fingerprint_a in prints and split.fingerprint_b in prints:
            db.delete(split)
    _move(db, records, ids[0])
    db.query(Device).filter(Device.id == ids[0]).update({Device.auto_merged: False})
    db.flush()
    return ids[0]


def split(db, device_id: int) -> None:
    device = db.query(Device).filter(Device.id == device_id).first()
    if device is None:
        raise DeviceError("устройство не найдено")
    records = db.query(DeviceRecord).filter(DeviceRecord.device_id == device_id).all()
    prints = sorted({r.fingerprint for r in records})
    if len(prints) < 2:
        raise DeviceError("у устройства один HWID, разделять нечего")
    existing = _split_pairs(db, device.user_id)
    for a, b in combinations(prints, 2):
        if (a, b) not in existing:
            db.add(DeviceSplit(user_id=device.user_id, fingerprint_a=a, fingerprint_b=b))
    device.auto_merged = False
    for hwid_print in prints[1:]:
        fresh = Device(user_id=device.user_id, auto_merged=False)
        db.add(fresh)
        db.flush()
        for row in records:
            if row.fingerprint == hwid_print:
                row.device_id = fresh.id
    db.flush()


def remove_records(db, records: list[DeviceRecord], purge) -> list[str]:
    """Удаляет сырые записи до следующего появления устройства.

    purge(record) убирает устройство из панели. Если он не смог, запись остаётся,
    а причина возвращается в списке ошибок. Ручные разделения (DeviceSplit) сохраняются."""
    removable: list[DeviceRecord] = []
    errors: list[str] = []
    # сначала все походы в панели, потом запись в БД: не держим её занятой во время сети
    for row in records:
        try:
            if row.source != BULK_SOURCE:
                purge(row)
            removable.append(row)
        except DeviceError as exc:
            errors.append(str(exc))
    if removable:
        user_id = removable[0].user_id
        for row in removable:
            db.delete(row)
        db.flush()
        _rebuild(db, user_id)
    return list(dict.fromkeys(errors))


def _rebuild(db, user_id: int) -> None:
    """Убирает опустевшие устройства и заново ищет пары для объединения."""
    groups = _by_device(db, user_id)
    for device in db.query(Device).filter(Device.user_id == user_id).all():
        prints = {r.fingerprint for r in groups.get(device.id, [])}
        if not prints:
            db.delete(device)
        elif len(prints) < 2:
            device.auto_merged = False
    db.flush()
    regroup(db, user_id)


def record_bulk_request(db, user_id: int, headers, remote_addr: str | None) -> bool:
    """Запрос мультиподписки. Без X-HWID (браузер, старые приложения) ничего не пишем."""
    hwid_print = fingerprint(headers.get("X-HWID"))
    if not hwid_print:
        return False
    forwarded = (headers.get("X-Forwarded-For") or "").split(",")[-1]
    ip = public_ip(headers.get("X-Real-IP")) or public_ip(forwarded) or public_ip(remote_addr)
    now = int(time.time() * 1000)
    upsert_record(db, user_id=user_id, source=BULK_SOURCE, hwid_fingerprint=hwid_print,
                  user_agent=headers.get("User-Agent"), device_os=headers.get("X-Device-OS"),
                  os_version=headers.get("X-Ver-OS"), device_model=headers.get("X-Device-Model"),
                  first_seen=now, last_seen=now, ip=ip)
    regroup(db, user_id)
    return True
