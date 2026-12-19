"""Bulk-подписка: токен-ссылка для клиентов (Incy/Happ) и управление из mini app."""

from __future__ import annotations

import json
import os

from flask import Response, jsonify, request
from lumica.domain.models import User
from lumica.services.bulk.links import bulk_urls, public_base_url

from lumica.services.bulk import apply_priority, encode_bulk
from lumica.services.bulk.xray_config import XraySettings, build_xray_subscription
from lumica.services.distribution.service import annotate_connections, priority_plan
from lumica.services.bulk.service import (
    find_user_by_token,
    get_bulk_entries,
    get_or_create_token,
    rotate_token,
)

UPDATE_INTERVAL_HOURS = os.getenv("BULK_PROFILE_UPDATE_HOURS", "6").strip() or "6"


def register_bulk_routes(app, deps):
    session_factory = deps["SessionLocal"]
    auth_context = deps["_auth_context"]
    active_subscription = deps["_active_subscription"]
    fetch = deps.get("bulk_fetch")  # переопределяется в тестах

    def _urls(token: str) -> tuple[str, str]:
        return bulk_urls(token, public_base_url(request.host_url))

    def _servers(entries, plan):
        servers = [
            {"name": e.name, "host": e.host, "port": e.port, "protocol": e.scheme,
             "server_id": e.server_id, "stale": e.stale}
            for e in entries
        ]
        annotate_connections(servers, plan, key="server_id")
        return servers

    def _entries(db, user_id):
        """Записи Bulk в порядке персонального плана (Primary первым) и сам план."""
        entries = get_bulk_entries(db, user_id, **({"fetch": fetch} if fetch else {}))
        plan = priority_plan(db, user_id)
        return apply_priority(entries, plan.order), plan

    def _serve(token: str, as_xray: bool):
        with session_factory() as db:
            user_id = find_user_by_token(db, token)
            if user_id is None or not active_subscription(db, user_id):
                return Response("Not found", status=404, mimetype="text/plain")
            entries, plan = _entries(db, user_id)
            db.commit()
        if as_xray:
            build = build_xray_subscription(entries, plan.order, XraySettings.from_env())
            response = Response(json.dumps(build.configs, ensure_ascii=False), mimetype="application/json")
        else:
            response = Response(encode_bulk(entries), mimetype="text/plain")
        if plan.version:
            response.headers["X-Lumica-Plan-Version"] = plan.version
        response.headers["Cache-Control"] = "no-store"
        response.headers["profile-update-interval"] = UPDATE_INTERVAL_HOURS
        response.headers["profile-title"] = "Lumica"
        return response

    @app.get("/sub/bulk/<token>")
    def bulk_subscription(token: str):
        # Классический список ссылок; ?format=xray-json - полные конфиги Xray (Incy/Happ).
        fmt = (request.args.get("format") or "").strip().lower()
        return _serve(token, as_xray=fmt in {"xray", "xray-json", "json"})

    @app.get("/sub/bulk/<token>/xray")
    def bulk_subscription_xray(token: str):
        return _serve(token, as_xray=True)

    @app.get("/api/vpn/bulk")
    def bulk_info():
        auth, err = auth_context()
        if err:
            return err
        with session_factory() as db:
            if not active_subscription(db, auth["user_id"]):
                return jsonify({"ok": False, "error": "Active subscription required"}), 403
            token = get_or_create_token(db, auth["user_id"])
            entries, plan = _entries(db, auth["user_id"])
            db.commit()
        url, xray_url = _urls(token)
        servers = _servers(entries, plan)
        return jsonify(
            {
                "ok": True,
                "url": url,
                "xray_url": xray_url,
                "plan_version": plan.version,
                "count": len(entries),
                "stale_count": sum(1 for e in entries if e.stale),
                "servers": servers,
            }
        )

    @app.post("/api/vpn/bulk/rotate")
    def bulk_rotate():
        auth, err = auth_context()
        if err:
            return err
        with session_factory() as db:
            if not active_subscription(db, auth["user_id"]):
                return jsonify({"ok": False, "error": "Active subscription required"}), 403
            token = rotate_token(db, auth["user_id"])
            db.commit()
        url, xray_url = _urls(token)
        return jsonify({"ok": True, "url": url, "xray_url": xray_url})

    # --- админка: ссылка Bulk выбранного клиента (скопировать / перевыпустить) ---

    @app.get("/api/admin/users/<int:user_id>/bulk")
    def admin_user_bulk(user_id: int):
        _, err = auth_context(require_role="admin")
        if err:
            return err
        with session_factory() as db:
            if db.query(User.id).filter(User.id == user_id).first() is None:
                return jsonify({"ok": False, "error": "User not found"}), 404
            token = get_or_create_token(db, user_id)
            entries, plan = _entries(db, user_id)
            active = bool(active_subscription(db, user_id))
            db.commit()
        url, xray_url = _urls(token)
        skipped = build_xray_subscription(entries, plan.order, XraySettings.from_env()).skipped
        return jsonify(
            {
                "ok": True,
                "url": url,
                "xray_url": xray_url,
                "active": active,
                "plan_version": plan.version,
                "count": len(entries),
                "stale_count": sum(1 for e in entries if e.stale),
                "servers": _servers(entries, plan),
                "xray_skipped": skipped,
            }
        )

    @app.post("/api/admin/users/<int:user_id>/bulk/rotate")
    def admin_user_bulk_rotate(user_id: int):
        _, err = auth_context(require_role="admin")
        if err:
            return err
        with session_factory() as db:
            if db.query(User.id).filter(User.id == user_id).first() is None:
                return jsonify({"ok": False, "error": "User not found"}), 404
            token = rotate_token(db, user_id)
            db.commit()
        url, xray_url = _urls(token)
        return jsonify({"ok": True, "url": url, "xray_url": xray_url})
