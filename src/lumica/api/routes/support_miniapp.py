"""Раздел «Поддержка» и «Центр Lumica» в Mini App (сессия Mini App и её CSRF)."""

from __future__ import annotations

import html
import os
import re

from flask import jsonify

from lumica.domain.models import SupportCredential
from lumica.services.support import identity, oidc


def register_support_miniapp_routes(app, deps, limiter) -> None:
    session_local, auth_context = deps["SessionLocal"], deps["_auth_context"]

    @app.get("/api/support/info")
    def support_info():
        auth, err = auth_context()
        if err:
            return err
        with session_local() as db:
            row = db.query(SupportCredential).filter_by(user_id=auth["user_id"]).first()
        return jsonify({"ok": True, "support_id": row.support_id if row else None,
                        "site_url": f"{oidc.site_url()}/login" if oidc.site_url() else "/support",
                        "telegram_url": os.getenv("SUPPORT_URL", "https://t.me/NovenWrk")})

    @app.post("/api/support/credentials")
    def support_credentials():
        auth, err = auth_context()
        if err:
            return err
        if not limiter.allow(f"rotate:{auth['user_id']}", 5, 3600):
            return jsonify({"ok": False, "error": "Слишком часто. Попробуйте позже"}), 429
        with session_local() as db:
            support_id, key = identity.issue_credentials(db, auth["user_id"])
            db.commit()
        response = jsonify({"ok": True, "support_id": support_id, "support_key": key})
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/api/support/center")
    def support_center():
        _, err = auth_context()
        if err:
            return err
        from lumica.bot.menus import servers_status_text

        with session_local() as db:
            status = servers_status_text(db) or "Данные о серверах пока недоступны."
        return jsonify({"ok": True, "status": html.unescape(re.sub(r"<[^>]+>", "", status))})
