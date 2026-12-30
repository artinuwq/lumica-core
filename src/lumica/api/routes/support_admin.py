"""Административная панель поддержки (/api/web/admin/*)."""

from __future__ import annotations

from datetime import timedelta
import logging
from urllib.parse import quote

from flask import Blueprint, g, jsonify, request
from sqlalchemy import or_

from lumica.domain.models import (
    AdminAuditLog, AdminPasskey, Subscription, SupportCredential, SupportTicket, User, VpnAccount, WebSession,
)
from lumica.services.support import identity, oidc, passkeys, security, tickets

from .support_web import MFA_TTL, api, client_ip, fail

logger = logging.getLogger(__name__)

STEP_UP_TTL = timedelta(minutes=5)


def register_support_admin_routes(app, limiter: security.RateLimiter) -> None:
    bp = Blueprint("support_admin", __name__, url_prefix="/api/web")

    def log(db, action: str, target: str, **details) -> None:
        identity.audit(db, g.user.id, action, target, client_ip(), **details)

    def fresh_mfa() -> bool:
        passed = identity.as_utc(g.session.mfa_at)
        return bool(passed and identity.utcnow() - passed <= STEP_UP_TTL)

    def mfa_passed() -> bool:
        passed = identity.as_utc(g.session.mfa_at)
        return bool(passed and identity.utcnow() - passed <= MFA_TTL)

    def factor_state(db):
        totp = identity.mfa_row(db, g.user.id)
        keys = db.query(AdminPasskey).filter_by(user_id=g.user.id).all()
        return bool(totp and totp.confirmed), keys

    def passkey_management_allowed(db) -> bool:
        """Первый фактор можно зарегистрировать только после Telegram; далее нужна MFA-сессия."""
        totp_enabled, keys = factor_state(db)
        if not totp_enabled and not keys and g.session.method == "telegram":
            return True
        return mfa_passed()

    def take_challenge(db, purpose: str) -> str | None:
        challenge = g.session.webauthn_challenge
        now = identity.utcnow()
        if not challenge or g.session.webauthn_purpose != purpose:
            return None
        # Атомарно сжигаем challenge до проверки: повторная/параллельная отправка
        # того же WebAuthn-ответа не должна пройти повторно.
        affected = db.query(WebSession).filter(
            WebSession.id == g.session.id,
            WebSession.webauthn_challenge == challenge,
            WebSession.webauthn_purpose == purpose,
            WebSession.webauthn_expires_at >= now,
        ).update({
            WebSession.webauthn_challenge: None,
            WebSession.webauthn_purpose: None,
            WebSession.webauthn_expires_at: None,
        }, synchronize_session=False)
        return challenge if affected == 1 else None

    # ---------------------------------------------------------------- MFA
    @bp.post("/mfa/setup")
    @api(limiter, auth="user")
    def mfa_setup(db):
        if not identity.is_admin(g.user):
            return fail("Недостаточно прав", 403)
        row = identity.mfa_row(db, g.user.id)
        if row and row.confirmed:
            return fail("Приложение-аутентификатор уже настроено", 409)
        totp_enabled, passkey_rows = factor_state(db)
        has_existing_factor = totp_enabled or bool(passkey_rows)
        if (has_existing_factor and not mfa_passed()) or (not has_existing_factor and g.session.method != "telegram"):
            return fail("Сначала подтвердите существующий фактор или войдите через Telegram для первой настройки", 403)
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

    # ---------------------------------------------------------------- Passkey / WebAuthn
    @bp.post("/mfa/passkey/register/options")
    @api(limiter, auth="user")
    def passkey_register_options(db):
        if not identity.is_admin(g.user):
            return fail("Недостаточно прав", 403)
        if not passkey_management_allowed(db):
            return fail("Сначала подтвердите вход через TOTP или Passkey", 403)
        if not limiter.allow(f"passkey-register:{g.user.id}", 5, 300):
            return fail("Слишком много попыток. Подождите 5 минут", 429)
        keys = db.query(AdminPasskey).filter_by(user_id=g.user.id).all()
        try:
            options, challenge, _, _ = passkeys.registration_options(
                user_id=g.user.id,
                user_name=g.user.username or f"admin-{g.user.id}",
                display_name=g.user.name or g.user.username or f"Администратор {g.user.id}",
                existing_ids=[key.credential_id for key in keys],
            )
        except passkeys.PasskeyError as exc:
            return fail(str(exc), 503)
        except Exception:
            logger.exception("Unable to create WebAuthn registration options for admin %s", g.user.id)
            return fail("Не удалось подготовить регистрацию Passkey", 503)
        g.session.webauthn_challenge = challenge
        g.session.webauthn_purpose = "register"
        g.session.webauthn_expires_at = identity.utcnow() + timedelta(minutes=5)
        db.commit()
        return jsonify({"ok": True, "options": options})

    @bp.post("/mfa/passkey/register/verify")
    @api(limiter, auth="user")
    def passkey_register_verify(db):
        if not identity.is_admin(g.user):
            return fail("Недостаточно прав", 403)
        if not passkey_management_allowed(db):
            return fail("Сначала подтвердите вход через TOTP или Passkey", 403)
        if not limiter.allow(f"passkey-register-verify:{g.user.id}", 8, 300):
            return fail("Слишком много попыток. Подождите 5 минут", 429)
        challenge = take_challenge(db, "register")
        db.commit()
        if not challenge:
            return fail("Запрос регистрации истёк. Начните заново", 400)
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return fail("Некорректный ответ Passkey", 400)
        credential = body.get("credential")
        if not isinstance(credential, dict) or credential.get("type") != "public-key":
            return fail("Некорректный ответ Passkey", 400)
        credential_id = str(credential.get("id") or "")
        if not credential_id or len(credential_id) > 1024:
            return fail("Некорректный идентификатор Passkey", 400)
        if db.query(AdminPasskey).filter_by(credential_id=credential_id).first():
            return fail("Этот Passkey уже зарегистрирован", 409)
        try:
            rp_id, origin = passkeys.relying_party()
            verified = passkeys.verify_registration(
                credential=credential, expected_challenge=challenge, rp_id=rp_id, origin=origin,
            )
        except Exception:
            logger.exception("WebAuthn registration verification failed for admin %s", g.user.id)
            return fail("Passkey не прошёл проверку. Попробуйте зарегистрировать его ещё раз", 401)
        response_data = credential.get("response") or {}
        if not isinstance(response_data, dict):
            return fail("Некорректный ответ Passkey", 400)
        allowed_transports = {"usb", "nfc", "ble", "internal", "hybrid", "smart-card"}
        raw_transports = body.get("transports") or []
        if not isinstance(raw_transports, list):
            raw_transports = []
        transports = [value for value in raw_transports
                      if isinstance(value, str) and value in allowed_transports]
        label = str(body.get("name") or "Passkey").strip()[:120] or "Passkey"
        totp_enabled, existing_keys = factor_state(db)
        was_first_factor = not totp_enabled and not existing_keys
        device_type = getattr(verified.credential_device_type, "value", verified.credential_device_type)
        key = AdminPasskey(
            user_id=g.user.id,
            credential_id=passkeys.b64url_encode(verified.credential_id),
            public_key=passkeys.b64url_encode(verified.credential_public_key),
            sign_count=int(verified.sign_count or 0),
            transports=transports,
            device_type=str(device_type) if device_type is not None else None,
            backed_up=bool(verified.credential_backed_up),
            name=label,
        )
        db.add(key)
        if was_first_factor:
            # Регистрация требует user verification (PIN/биометрия); для первой привязки
            # после проверенного Telegram-входа это и есть завершение MFA-настройки.
            g.session.mfa_at = identity.utcnow()
        identity.audit(db, g.user.id, "admin.passkey_registered", label, client_ip())
        try:
            db.commit()
        except Exception:
            db.rollback()
            return fail("Не удалось сохранить Passkey. Возможно, он уже привязан", 409)
        return jsonify({"ok": True, "name": label, "mfa_passed": was_first_factor})

    @bp.post("/mfa/passkey/auth/options")
    @api(limiter, auth="user")
    def passkey_auth_options(db):
        if not identity.is_admin(g.user):
            return fail("Недостаточно прав", 403)
        if not limiter.allow(f"passkey-auth:{g.user.id}", 6, 300):
            return fail("Слишком много попыток. Подождите 5 минут", 429)
        keys = db.query(AdminPasskey).filter_by(user_id=g.user.id).all()
        if not keys:
            return fail("У администратора пока нет зарегистрированных Passkey", 404)
        try:
            options, challenge, _, _ = passkeys.authentication_options(
                credential_ids=[key.credential_id for key in keys],
            )
        except passkeys.PasskeyError as exc:
            return fail(str(exc), 503)
        except Exception:
            logger.exception("Unable to create WebAuthn authentication options for admin %s", g.user.id)
            return fail("Не удалось подготовить проверку Passkey", 503)
        g.session.webauthn_challenge = challenge
        g.session.webauthn_purpose = "authenticate"
        g.session.webauthn_expires_at = identity.utcnow() + timedelta(minutes=5)
        db.commit()
        return jsonify({"ok": True, "options": options})

    @bp.post("/mfa/passkey/auth/verify")
    @api(limiter, auth="user")
    def passkey_auth_verify(db):
        if not identity.is_admin(g.user):
            return fail("Недостаточно прав", 403)
        if not limiter.allow(f"passkey-auth-verify:{g.user.id}", 8, 300):
            return fail("Слишком много попыток. Подождите 5 минут", 429)
        challenge = take_challenge(db, "authenticate")
        db.commit()
        if not challenge:
            return fail("Запрос проверки истёк. Начните заново", 400)
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return fail("Некорректный ответ Passkey", 400)
        credential = body.get("credential")
        if not isinstance(credential, dict) or credential.get("type") != "public-key":
            return fail("Некорректный ответ Passkey", 400)
        credential_id = str(credential.get("id") or "")
        if not credential_id or len(credential_id) > 1024:
            return fail("Некорректный идентификатор Passkey", 400)
        key = db.query(AdminPasskey).filter_by(
            user_id=g.user.id, credential_id=credential_id,
        ).first()
        if key is None:
            return fail("Этот Passkey не зарегистрирован для администратора", 401)
        try:
            rp_id, origin = passkeys.relying_party()
            verified = passkeys.verify_authentication(
                credential=credential, expected_challenge=challenge, rp_id=rp_id, origin=origin,
                public_key=key.public_key, sign_count=key.sign_count,
            )
        except Exception:
            logger.exception("WebAuthn authentication verification failed for admin %s", g.user.id)
            return fail("Passkey не прошёл проверку", 401)
        key.sign_count = int(verified.new_sign_count or 0)
        key.last_used_at = identity.utcnow()
        g.session.mfa_at = identity.utcnow()
        identity.audit(db, g.user.id, "admin.passkey_passed", key.name, client_ip())
        db.commit()
        return jsonify({"ok": True})

    @bp.get("/admin/passkeys")
    @api(limiter, auth="admin")
    def list_passkeys(db):
        keys = db.query(AdminPasskey).filter_by(user_id=g.user.id).order_by(AdminPasskey.created_at.desc()).all()
        totp_enabled, _ = factor_state(db)
        return jsonify({"ok": True, "totp_enabled": totp_enabled, "passkeys": [
            {"id": key.id, "name": key.name, "created_at": key.created_at.isoformat() if key.created_at else None,
             "last_used_at": key.last_used_at.isoformat() if key.last_used_at else None,
             "device_type": key.device_type, "backed_up": bool(key.backed_up)} for key in keys
        ]})

    @bp.post("/admin/passkeys/<int:key_id>/delete")
    @api(limiter, auth="user")
    def delete_passkey(db, key_id: int):
        if not identity.is_admin(g.user) or not mfa_passed():
            return fail("Подтвердите вход перед изменением Passkey", 403)
        key = db.query(AdminPasskey).filter_by(id=key_id, user_id=g.user.id).first()
        if key is None:
            return fail("Passkey не найден", 404)
        totp_enabled, keys = factor_state(db)
        if len(keys) <= 1 and not totp_enabled:
            return fail("Нельзя удалить последний способ входа. Сначала добавьте другой Passkey или настройте TOTP", 409)
        name = key.name
        db.delete(key)
        identity.audit(db, g.user.id, "admin.passkey_deleted", name, client_ip())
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
