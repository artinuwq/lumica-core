"""Админка: статус «в сети» для списка пользователей."""

from __future__ import annotations

from flask import jsonify

from lumica.services.online import OnlineCache


def register_online_routes(app, deps):
    session_factory = deps["SessionLocal"]
    auth_context = deps["_auth_context"]
    cache = OnlineCache(deps["panel_registry"])

    @app.get("/api/admin/online")
    def admin_online():
        _, err = auth_context(require_role="admin")
        if err:
            return err
        return jsonify({"ok": True, "user_ids": cache.user_ids(session_factory)})
