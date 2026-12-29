"""Административная панель поддержки (/api/web/admin/*)."""

from __future__ import annotations

from datetime import timedelta
from urllib.parse import quote

from flask import Blueprint, g, jsonify, request
from sqlalchemy import or_

from lumica.domain.models import (
    AdminAuditLog, Subscription, SupportCredential, SupportTicket, User, VpnAccount,
)
from lumica.services.support import identity, oidc, security, tickets

from .support_web import api, client_ip, fail

STEP_UP_TTL = timedelta(minutes=5)


def register_support_admin_routes(app, limiter: security.RateLimiter) -> None:
    bp = Blueprint("support_admin", __name__, url_prefix="/api/web")

    def log(db, action: str, target: str, **details) -> None:
        identity.audit(db, g.user.id, action, target, client_ip(), **details)

    def fresh_mfa() -> bool:
        return identity.utcnow() - identity.as_utc(g.session.mfa_at) <= STEP_UP_TTL

    # ---------------------------------------------------------------- MFA
    @bp.post("/mfa/setup")
    @api(limiter, auth="user")
    def mfa_setup(db):
        if not identity.is_admin(g.user):
            return fail("Недостаточно прав", 403)
        row = identity.mfa_row(db, g.user.id)
        if (row and row.confirmed) or g.session.method != "telegram":
            return fail("Настройка доступна только после входа через Telegram. "
                        "Иначе выполните scripts/support_mfa.py на сервере", 403)
        try:
            secret = identity.start_mfa(db, g.user.id)
        except RuntimeError:
            return fail("На сервере не задан PANEL_SECRET_KEY", 503)
        db.commit()
        uri = f"otpauth://totp/{quote('Lumica Support')}:{g.user.id}?secret={secret}&issuer=Lumica"
        return jsonify({"ok": True, "secret": secret, "uri": uri})

    @bp.post("/mfa/verify")
    @api(limiter, auth="user")
    def mfa_verify(db):
        if not identity.is_admin(g.user):
            return fail("Недостаточно прав", 403)
        if not limiter.allow(f"mfa:{g.user.id}", 6, 300):
            return fail("Слишком много попыток. Подождите 5 минут", 429)
        row = identity.mfa_row(db, g.user.id)
        # Неподтверждённый секрет мог быть создан только из Telegram-сессии или с сервера.
        if not identity.verify_mfa(db, g.user.id, (request.get_json(silent=True) or {}).get("code")):
            return fail("Неверный код" if row else "Сначала настройте приложение-аутентификатор", 401)
        g.session.mfa_at = identity.utcnow()
        identity.audit(db, g.user.id, "admin.mfa_passed", "", client_ip())
        db.commit()
        return jsonify({"ok": True})

    # ---------------------------------------------------------------- обращения
    @bp.get("/admin/tickets")
    @api(limiter, auth="admin")
    def list_tickets(db):
        query = db.query(SupportTicket)
        status = request.args.get("status", "")
        if status in tickets.STATUSES:
            query = query.filter(SupportTicket.status == status)
        rows = query.order_by(SupportTicket.updated_at.desc(), SupportTicket.id.desc()).limit(200).all()
        return jsonify({"ok": True, "tickets": [tickets.summary(t) for t in rows],
                        "statuses": tickets.STATUSES, "priorities": tickets.PRIORITIES})

    @bp.get("/admin/tickets/<int:ticket_id>")
    @api(limiter, auth="admin")
    def show(db, ticket_id: int):
        ticket = db.get(SupportTicket, ticket_id)
        if ticket is None:
            return fail("Обращение не найдено", 404)
        log(db, "ticket.view", tickets.number(ticket))
        db.commit()
        return jsonify({"ok": True, "ticket": tickets.detail(db, ticket, for_admin=True),
                        "statuses": tickets.STATUSES, "priorities": tickets.PRIORITIES})

    @bp.post("/admin/tickets/<int:ticket_id>/messages")
    @api(limiter, auth="admin")
    def reply(db, ticket_id: int):
        ticket = db.get(SupportTicket, ticket_id)
        if ticket is None:
            return fail("Обращение не найдено", 404)
        tickets.add_message(db, ticket, request.form.get("body"), "admin", g.user.id,
                            request.files.getlist("files"))
        log(db, "ticket.reply", tickets.number(ticket))
        db.commit()
        tickets.notify_guest(ticket, oidc.site_url())
        return jsonify({"ok": True})

    @bp.post("/admin/tickets/<int:ticket_id>")
    @api(limiter, auth="admin")
    def update(db, ticket_id: int):
        ticket = db.get(SupportTicket, ticket_id)
        if ticket is None:
            return fail("Обращение не найдено", 404)
        body = request.get_json(silent=True) or {}
        changes = {}
        for field, allowed in (("status", tickets.STATUSES), ("priority", tickets.PRIORITIES)):
            if field in body:
                if body[field] not in allowed:
                    return fail(f"Недопустимое значение: {field}")
                changes[field] = body[field]
                setattr(ticket, field, body[field])
        log(db, "ticket.update", tickets.number(ticket), **changes)
        db.commit()
        return jsonify({"ok": True})

    # ---------------------------------------------------------------- пользователи
    @bp.get("/admin/users")
    @api(limiter, auth="admin")
    def search(db):
        raw = request.args.get("q", "").strip()[:64]
        if not raw:
            return jsonify({"ok": True, "users": []})
        by_support = db.query(SupportCredential.user_id).filter(
            SupportCredential.support_id == security.normalize_code(raw))
        conditions = [User.telegram_id == raw, User.id.in_(by_support),
                      User.username.ilike(raw.lstrip("@"))]
        if raw.isdigit() and len(raw) <= 12:
            conditions.append(User.id == int(raw))
        rows = db.query(User).filter(or_(*conditions)).limit(20).all()
        return jsonify({"ok": True, "users": [
            {"id": u.id, "name": u.name, "username": u.username, "telegram_id": u.telegram_id} for u in rows]})

    @bp.get("/admin/users/<int:user_id>")
    @api(limiter, auth="admin")
    def card(db, user_id: int):
        user = db.get(User, user_id)
        if user is None:
            return fail("Пользователь не найден", 404)
        credential = db.query(SupportCredential).filter_by(user_id=user.id).first()
        subs = db.query(Subscription).filter_by(user_id=user.id).order_by(Subscription.id.desc()).all()
        clients = db.query(VpnAccount).filter_by(user_id=user.id).order_by(VpnAccount.id).all()
        rows = db.query(SupportTicket).filter_by(user_id=user.id).order_by(SupportTicket.id.desc()).all()
        log(db, "user.view", f"user:{user.id}")
        db.commit()
        return jsonify({
            "ok": True,
            "user": {"id": user.id, "name": user.name, "username": user.username,
                     "telegram_id": user.telegram_id, "support_id": credential.support_id if credential else None,
                     "is_admin": identity.is_admin(user)},
            "subscriptions": [{"id": s.id, "status": s.status, "frozen": bool(s.is_frozen),
                               "until": s.access_until.isoformat() if s.access_until else None} for s in subs],
            "clients": [{"id": c.id, "label": c.label, "protocol": c.protocol, "status": c.status} for c in clients],
            "tickets": [tickets.summary(t) for t in rows],
        })

    def sensitive(action):
        """Действия с доступом к чужому аккаунту: свежая MFA и не для админов."""
        def view(db, user_id: int):
            if not fresh_mfa():
                return fail("Подтвердите действие кодом", 403, step_up=True)
            user = db.get(User, user_id)
            if user is None:
                return fail("Пользователь не найден", 404)
            if identity.is_admin(user):
                return fail("Для администраторов это действие недоступно", 403)
            return action(db, user)
        view.__name__ = action.__name__
        return view

    def claim_code(db, user: User):
        code = identity.create_claim(db, user.id)
        log(db, "user.claim_issued", f"user:{user.id}")
        db.commit()
        return jsonify({"ok": True, "code": code})

    def revoke(db, user: User):
        identity.revoke_sessions(db, user.id, mini_app=True)
        db.query(SupportCredential).filter_by(user_id=user.id).delete()
        log(db, "user.access_revoked", f"user:{user.id}")
        db.commit()
        return jsonify({"ok": True})

    for name, action in (("claim-code", claim_code), ("revoke", revoke)):
        bp.add_url_rule(f"/admin/users/<int:user_id>/{name}", f"user_{action.__name__}",
                        api(limiter, auth="admin")(sensitive(action)), methods=["POST"])

    @bp.get("/admin/log")
    @api(limiter, auth="admin")
    def audit_log(db):
        rows = db.query(AdminAuditLog).order_by(AdminAuditLog.id.desc()).limit(200).all()
        return jsonify({"ok": True, "entries": [
            {"actor": r.actor_user_id, "action": r.action, "target": r.target, "details": r.details, "ip": r.ip,
             "created_at": r.created_at.isoformat() if r.created_at else None} for r in rows]})

    app.register_blueprint(bp)
