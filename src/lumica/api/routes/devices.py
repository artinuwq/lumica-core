"""Админка: устройства в карточке клиента."""

from __future__ import annotations

from flask import jsonify, request

from lumica.domain.models import Device, DeviceRecord, Panel, User
from lumica.jobs.device_sync import purge_panel_hwid
from lumica.services import devices as device_service


def register_device_routes(app, deps):
    session_factory = deps["SessionLocal"]
    auth_context = deps["_auth_context"]
    registry = deps["panel_registry"]

    def _load(db, user_id):
        users = {u.id: str(u.name or u.username or f"#{u.id}") for u in db.query(User)}
        servers = {p.id: p.name for p in db.query(Panel)}
        servers[device_service.BULK_SOURCE] = "Мультиподписка"
        records = db.query(DeviceRecord).filter(DeviceRecord.user_id == user_id).order_by(
            DeviceRecord.last_seen.desc()).all()
        return users, servers, records

    def _record(row, users, servers):
        return {
            "id": row.id, "device_id": row.device_id, "user_id": row.user_id,
            "user_name": users.get(row.user_id, f"#{row.user_id}"),
            "server": servers.get(row.source, row.source), "fingerprint": row.fingerprint,
            "app": row.app, "user_agent": row.user_agent, "os": row.device_os,
            "os_version": row.os_version, "model": device_service.model_name(row.device_model),
            "first_seen": row.first_seen, "last_seen": row.last_seen,
        }

    @app.get("/api/admin/devices")
    def admin_devices():
        _, err = auth_context(require_role="admin")
        if err:
            return err
        user_id = request.args.get("user_id", type=int)
        if user_id is None:
            return jsonify({"ok": False, "error": "user_id is required"}), 400
        with session_factory() as db:
            users, servers, records = _load(db, user_id)
            auto = {d.id: d.auto_merged for d in db.query(Device).filter(Device.user_id == user_id)}
            raw = [_record(r, users, servers) for r in records]
        grouped: dict[int, list[dict]] = {}
        for item in raw:
            if item["device_id"] is not None:
                grouped.setdefault(item["device_id"], []).append(item)
        result = []
        for device_id, items in grouped.items():
            latest = items[0]   # записи уже отсортированы по последнему появлению
            result.append({
                "id": device_id, "user_id": latest["user_id"], "user_name": latest["user_name"],
                "model": latest["model"], "os": latest["os"], "os_version": latest["os_version"],
                "apps": sorted({i["app"] for i in items if i["app"]}),
                "servers": sorted({i["server"] for i in items}),
                "hwid_count": len({i["fingerprint"] for i in items}),
                "record_count": len(items), "auto_merged": bool(auto.get(device_id)),
                "first_seen": min(i["first_seen"] for i in items),
                "last_seen": latest["last_seen"],
            })
        return jsonify({"ok": True, "devices": result, "records": raw})

    def _change(action):
        _, err = auth_context(require_role="admin")
        if err:
            return err
        with session_factory() as db:
            try:
                action(db)
            except device_service.DeviceError as exc:
                db.rollback()
                return jsonify({"ok": False, "error": str(exc)}), 400
            db.commit()
        return jsonify({"ok": True})

    @app.post("/api/admin/devices/merge")
    def admin_devices_merge():
        ids = (request.get_json(silent=True) or {}).get("device_ids")
        if not isinstance(ids, list) or not all(isinstance(i, int) for i in ids):
            return jsonify({"ok": False, "error": "device_ids must be a list of integers"}), 400
        return _change(lambda db: device_service.merge(db, ids))

    @app.post("/api/admin/devices/<int:device_id>/split")
    def admin_devices_split(device_id: int):
        return _change(lambda db: device_service.split(db, device_id))

    def _remove(*criteria):
        _, err = auth_context(require_role="admin")
        if err:
            return err
        with session_factory() as db:
            records = db.query(DeviceRecord).filter(*criteria).all()
            if not records:
                return jsonify({"ok": False, "error": "устройство не найдено"}), 404
            errors = device_service.remove_records(
                db, records, lambda row: purge_panel_hwid(db, registry, row))
            db.commit()  # то, что удалилось, остаётся удалённым даже при ошибке другой панели
        if errors:
            return jsonify({"ok": False, "error": "Удалено не всё. " + "; ".join(errors)}), 502
        return jsonify({"ok": True})

    @app.delete("/api/admin/devices/<int:device_id>")
    def admin_devices_delete(device_id: int):
        return _remove(DeviceRecord.device_id == device_id)

    @app.delete("/api/admin/devices/records/<int:record_id>")
    def admin_devices_record_delete(record_id: int):
        return _remove(DeviceRecord.id == record_id)
