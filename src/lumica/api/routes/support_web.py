"""Сайт поддержки: страницы и пользовательское API (/api/web/*)."""

from __future__ import annotations

import hmac
import secrets
import logging
import os
from datetime import timedelta
from functools import wraps
from pathlib import Path

from flask import Blueprint, g, jsonify, make_response, redirect, request, send_file

from lumica.domain.models import AdminPasskey, SupportAttachment, SupportCredential, SupportMessage, SupportTicket, User, WebSession
from lumica.infra.db import SessionLocal
from lumica.services.support import identity, passkeys, oidc, security, tickets

log = logging.getLogger(__name__)
COOKIE = "lumica_web"
OIDC_COOKIE = "lumica_oidc"
PAGES_DIR = Path(__file__).resolve().parents[4] / "frontend" / "support"
MFA_TTL = timedelta(hours=12)


def fail(message: str, status: int = 400, **extra):
    return jsonify({"ok": False, "error": message, **extra}), status


def client_ip() -> str:
    """X-Forwarded-For учитывается только за доверенным прокси."""
    hops = int(os.getenv("SUPPORT_TRUSTED_PROXY_HOPS", "0") or 0)
    chain = [p.strip() for p in request.headers.get("X-Forwarded-For", "").split(",") if p.strip()]
    if hops > 0 and len(chain) >= hops:
        return chain[-hops]
    return request.remote_addr or "?"


def _cookie_secure() -> bool:
    return os.getenv("COOKIE_SECURE", "1").strip().lower() in {"1", "true", "yes", "on"}

PASSKEY_COOKIE = "lumica_passkey"
PASSKEY_LOGIN_TTL = timedelta(minutes=5)


def set_cookie(response, name: str, value: str, max_age: int) -> None:
    response.set_cookie(name, value, httponly=True, secure=_cookie_secure(), samesite="Lax",
                        max_age=max_age, path="/")


def csrf_for(token: str) -> str:
    return security.token_digest(token, "web-csrf")


def support_page():
    response = make_response(send_file(PAGES_DIR / "index.html", max_age=0))
    response.headers.update({
        "Cache-Control": "no-store",
        "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; base-uri 'none'; "
                                   "frame-ancestors 'none'; form-action 'self'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "same-origin",
    })
    if _cookie_secure():
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


def current(db):
    """(сессия, пользователь) по cookie; любая часть может быть None."""
    session = identity.find_session(db, request.cookies.get(COOKIE))
    user = db.get(User, session.user_id) if session and session.user_id else None
    return session, user


def api(limiter: security.RateLimiter, *, auth: str = "session"):
    """auth: public | session | user | admin. Для изменяющих запросов проверяет CSRF.

    Обработчик получает db, а g.session и g.user заполняются здесь.
    """

    def decorate(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if not limiter.allow(f"all:{client_ip()}", 300, 60):
                return fail("Слишком много запросов. Подождите минуту", 429)
            if (request.content_length or 0) > (tickets.MAX_FILES + 1) * tickets.MAX_FILE_BYTES:
                return fail("Запрос слишком большой", 413)
            with SessionLocal() as db:
                g.session, g.user = current(db)
                if request.method != "GET":
                    # Чужой сайт не может выставить этот заголовок без разрешения CORS.
                    if request.headers.get("X-Requested-With") != "lumica-support":
                        return fail("Запрос отклонён", 403)
                    if auth != "public":
                        expected = csrf_for(request.cookies.get(COOKIE, ""))
                        if not hmac.compare_digest(request.headers.get("X-CSRF-Token", ""), expected):
                            return fail("Обновите страницу и повторите", 403)
                if auth != "public" and g.session is None:
                    return fail("Войдите, чтобы продолжить", 401)
                if auth in ("user", "admin") and g.user is None:
                    return fail("Войдите в аккаунт", 401)
                if auth == "admin":
                    if not identity.is_admin(g.user):
                        return fail("Недостаточно прав", 403)
                    passed = identity.as_utc(g.session.mfa_at)
                    if not passed or identity.utcnow() - passed > MFA_TTL:
                        return fail("Подтвердите вход кодом", 403, mfa_required=True)
                try:
                    return view(db, *args, **kwargs)
                except tickets.TicketError as exc:
                    db.rollback()
                    return fail(str(exc))

        return wrapper

    return decorate


def register_support_web_routes(app, limiter: security.RateLimiter) -> None:
    bp = Blueprint("support_web", __name__)

    def signed_in(db, user: User, method: str, extra: dict | None = None):
        token = identity.create_session(db, method=method, user_id=user.id)
        if method == "passkey":
            # Passkey с проверкой пользователя (PIN/биометрия) заменяет и вход, и MFA.
            db.flush()
            identity.find_session(db, token).mfa_at = identity.utcnow()
        db.commit()
        response = jsonify({"ok": True, "redirect": "/admin" if identity.is_admin(user) else "/tickets",
                            **(extra or {})})
        set_cookie(response, COOKIE, token, int(identity.SESSION_TTL.total_seconds()))
        return response

    # ---------------------------------------------------------------- страницы
    @bp.get("/login")
    @bp.get("/support")
    @bp.get("/tickets/new")
    def public_page():
        return support_page()

    @bp.get("/tickets")
    @bp.get("/tickets/<int:ticket_id>")
    def tickets_page(ticket_id: int | None = None):
        with SessionLocal() as db:
            session, _ = current(db)
            return support_page() if session else redirect("/login")

    @bp.get("/admin_panel")
    @bp.get("/admin_panel/<path:section>")
    def admin_page(section: str = ""):
        with SessionLocal() as db:
            _, user = current(db)
            if user is None:
                return redirect("/login")
            return support_page() if identity.is_admin(user) else redirect("/tickets")

    # ---------------------------------------------------------------- вход
    @bp.get("/api/web/session")
    @api(limiter, auth="public")
    def session_info(db):
        data = {"ok": True, "authenticated": bool(g.session), "telegram_login": oidc.enabled(), "user": None,
                "telegram_support": os.getenv("SUPPORT_URL", "https://t.me/NovenWrk")}
        if g.session:
            data["csrf_token"] = csrf_for(request.cookies[COOKIE])
            data["guest_ticket_id"] = g.session.guest_ticket_id
        if g.user:
            admin = identity.is_admin(g.user)
            data["user"] = {"id": g.user.id, "name": g.user.name or g.user.username or f"#{g.user.id}"}
            data["is_admin"] = admin
            if admin:
                row = identity.mfa_row(db, g.user.id)
                passkey_count = db.query(AdminPasskey).filter_by(user_id=g.user.id).count()
                passed = identity.as_utc(g.session.mfa_at)
                has_totp = bool(row and row.confirmed)
                has_factor = has_totp or passkey_count > 0
                mfa_passed = bool(passed and identity.utcnow() - passed <= MFA_TTL)
                initial_telegram_setup = not has_factor and g.session.method == "telegram"
                data["mfa"] = {
                    "passed": mfa_passed,
                    "enrolled": has_factor,
                    "totp_enrolled": has_totp,
                    "totp_pending": bool(row and not row.confirmed),
                    "can_enroll": initial_telegram_setup or mfa_passed,
                    "passkey_count": passkey_count,
                    "can_enroll_passkey": initial_telegram_setup or mfa_passed,
                }
        return jsonify(data)

    @bp.post("/api/web/login")
    @api(limiter, auth="public")
    def login(db):
        body = request.get_json(silent=True) or {}
        support_id = security.normalize_code(body.get("support_id"))[:32]
        if not (limiter.allow(f"login-ip:{client_ip()}", 10, 300)
                and limiter.allow(f"login-id:{support_id}", 8, 900)):
            return fail("Слишком много попыток. Подождите 15 минут", 429)
        user = identity.check_credentials(db, support_id, str(body.get("support_key") or "")[:64])
        if user is None:
            return fail("Неверный Support ID или Support Key", 401)
        return signed_in(db, user, "support_key")

    # Вход по Passkey без предварительной сессии: ключ сам определяет администратора.
    # Challenge лежит в служебной WebSession без пользователя (find_session такие не принимает).
    @bp.post("/api/web/login/passkey/options")
    @api(limiter, auth="public")
    def passkey_login_options(db):
        if not limiter.allow(f"passkey-login:{client_ip()}", 10, 300):
            return fail("Слишком много попыток. Подождите 5 минут", 429)
        try:
            options, challenge, _, _ = passkeys.authentication_options(credential_ids=[])
        except passkeys.PasskeyError as exc:
            return fail(str(exc), 503)
        token = secrets.token_urlsafe(32)
        now = identity.utcnow()
        db.query(WebSession).filter(WebSession.expires_at < now).delete()
        db.add(WebSession(
            token_hash=security.token_digest(token, "web"), method="passkey_login",
            webauthn_challenge=challenge, webauthn_purpose="login",
            webauthn_expires_at=now + PASSKEY_LOGIN_TTL, expires_at=now + PASSKEY_LOGIN_TTL,
        ))
        db.commit()
        response = jsonify({"ok": True, "options": options})
        set_cookie(response, PASSKEY_COOKIE, token, int(PASSKEY_LOGIN_TTL.total_seconds()))
        return response

    @bp.post("/api/web/login/passkey/verify")
    @api(limiter, auth="public")
    def passkey_login_verify(db):
        if not limiter.allow(f"passkey-login-verify:{client_ip()}", 10, 300):
            return fail("Слишком много попыток. Подождите 5 минут", 429)
        token = request.cookies.get(PASSKEY_COOKIE, "")
        row = db.query(WebSession).filter_by(
            token_hash=security.token_digest(token, "web"), webauthn_purpose="login",
        ).first() if token else None
        if row is None or identity.as_utc(row.webauthn_expires_at) < identity.utcnow():
            return fail("Запрос входа истёк. Начните заново", 400)
        challenge = row.webauthn_challenge
        # Атомарно сжигаем challenge до проверки: повторная отправка не пройдёт.
        burned = db.query(WebSession).filter_by(id=row.id).delete()
        db.commit()
        if burned != 1:
            return fail("Запрос входа истёк. Начните заново", 400)
        body = request.get_json(silent=True)
        credential = body.get("credential") if isinstance(body, dict) else None
        if not isinstance(credential, dict) or credential.get("type") != "public-key":
            return fail("Некорректный ответ Passkey", 400)
        credential_id = str(credential.get("id") or "")[:1025]
        key = db.query(AdminPasskey).filter_by(credential_id=credential_id).first()
        user = db.get(User, key.user_id) if key else None
        if user is None or not identity.is_admin(user):
            return fail("Этот Passkey не подходит для входа", 401)
        try:
            rp_id, origin = passkeys.relying_party()
            verified = passkeys.verify_authentication(
                credential=credential, expected_challenge=challenge, rp_id=rp_id, origin=origin,
                public_key=key.public_key, sign_count=key.sign_count,
            )
        except Exception:
            log.warning("passkey login failed", exc_info=True)
            return fail("Passkey не прошёл проверку", 401)
        key.sign_count = int(verified.new_sign_count or 0)
        key.last_used_at = identity.utcnow()
        identity.audit(db, user.id, "admin.passkey_login", key.name, client_ip())
        response = signed_in(db, user, "passkey")
        response.delete_cookie(PASSKEY_COOKIE, path="/")
        return response

    @bp.post("/api/web/claim")
    @api(limiter, auth="public")
    def claim(db):
        if not limiter.allow(f"claim:{client_ip()}", 5, 900):
            return fail("Слишком много попыток. Подождите 15 минут", 429)
        user = identity.redeem_claim(db, (request.get_json(silent=True) or {}).get("code"))
        if user is None:
            return fail("Код неверен или уже использован", 401)
        support_id, key = identity.issue_credentials(db, user.id)
        return signed_in(db, user, "claim", {"support_id": support_id, "support_key": key})

    @bp.post("/api/web/logout")
    @api(limiter)
    def logout(db):
        db.delete(g.session)
        db.commit()
        response = jsonify({"ok": True})
        response.delete_cookie(COOKIE, path="/")
        return response

    @bp.get("/auth/telegram/start")
    def telegram_start():
        if not oidc.enabled():
            return redirect("/login")
        url, state, verifier = oidc.start()
        response = redirect(url)
        set_cookie(response, OIDC_COOKIE, f"{state}.{verifier}", 600)
        return response

    @bp.get("/auth/telegram/callback")
    def telegram_callback():
        state, _, verifier = request.cookies.get(OIDC_COOKIE, "").partition(".")
        code = request.args.get("code", "")
        if not (oidc.enabled() and code and state and hmac.compare_digest(state, request.args.get("state", ""))):
            return redirect("/login?error=telegram")
        try:
            claims = oidc.exchange(code, verifier)
            telegram_id = str(int(claims["id"]))
        except Exception:  # сеть, подпись, формат ответа
            log.warning("telegram login failed", exc_info=True)
            return redirect("/login?error=telegram")
        with SessionLocal() as db:
            user = identity.resolve_telegram_user(
                db, telegram_id, claims.get("name"), claims.get("preferred_username"))
            token = identity.create_session(db, method="telegram", user_id=user.id)
            target = "/admin" if identity.is_admin(user) else "/tickets"
            db.commit()
        response = redirect(target)
        set_cookie(response, COOKIE, token, int(identity.SESSION_TTL.total_seconds()))
        response.delete_cookie(OIDC_COOKIE, path="/")
        return response

    # ---------------------------------------------------------------- обращения
    def own_ticket(db, ticket_id: int) -> SupportTicket | None:
        ticket = db.get(SupportTicket, ticket_id)
        if ticket is None:
            return None
        if g.user is not None and ticket.user_id == g.user.id:
            return ticket
        return ticket if g.session.guest_ticket_id == ticket.id else None

    @bp.get("/api/web/tickets")
    @api(limiter, auth="user")
    def list_tickets(db):
        rows = (db.query(SupportTicket).filter(SupportTicket.user_id == g.user.id)
                .order_by(SupportTicket.updated_at.desc(), SupportTicket.id.desc()).limit(200).all())
        return jsonify({"ok": True, "tickets": [tickets.summary(t) for t in rows]})

    @bp.post("/api/web/tickets")
    @api(limiter, auth="public")
    def create(db):
        user = g.user
        if user is not None:
            if not hmac.compare_digest(request.headers.get("X-CSRF-Token", ""),
                                       csrf_for(request.cookies.get(COOKIE, ""))):
                return fail("Обновите страницу и повторите", 403)
            allowed = limiter.allow(f"ticket-user:{user.id}", 10, 3600)
        else:
            allowed = limiter.allow(f"ticket-ip:{client_ip()}", 3, 3600)
        if not allowed:
            return fail("Слишком много обращений. Попробуйте позже", 429)
        ticket = tickets.create_ticket(db, request.form, request.files.getlist("files"),
                                       user_id=user.id if user else None)
        data = {"ok": True, "id": ticket.id, "number": tickets.number(ticket)}
        if user is not None:
            db.commit()
            return jsonify(data)
        code = security.random_code(4)
        ticket.guest_code_hash = security.hash_secret(code)
        token = identity.create_session(db, method="guest", ticket_id=ticket.id)
        db.commit()
        response = jsonify({**data, "access_code": code})
        set_cookie(response, COOKIE, token, int(identity.GUEST_TTL.total_seconds()))
        return response

    @bp.post("/api/web/guest/open")
    @api(limiter, auth="public")
    def guest_open(db):
        body = request.get_json(silent=True) or {}
        ticket_id = tickets.parse_number(body.get("number"))
        if not (limiter.allow(f"guest-ip:{client_ip()}", 10, 900)
                and limiter.allow(f"guest-ticket:{ticket_id}", 10, 900)):
            return fail("Слишком много попыток. Подождите 15 минут", 429)
        ticket = db.get(SupportTicket, ticket_id) if ticket_id else None
        if not security.verify_secret(ticket.guest_code_hash if ticket else None,
                                      security.normalize_code(body.get("code"))[:64]):
            return fail("Неверный номер или код", 401)
        token = identity.create_session(db, method="guest", ticket_id=ticket.id)
        db.commit()
        response = jsonify({"ok": True, "redirect": f"/tickets/{ticket.id}"})
        set_cookie(response, COOKIE, token, int(identity.GUEST_TTL.total_seconds()))
        return response

    @bp.get("/api/web/tickets/<int:ticket_id>")
    @api(limiter)
    def show(db, ticket_id: int):
        ticket = own_ticket(db, ticket_id)
        if ticket is None:
            return fail("Обращение не найдено", 404)
        return jsonify({"ok": True, "ticket": tickets.detail(db, ticket)})

    @bp.post("/api/web/tickets/<int:ticket_id>/messages")
    @api(limiter)
    def reply(db, ticket_id: int):
        ticket = own_ticket(db, ticket_id)
        if ticket is None:
            return fail("Обращение не найдено", 404)
        if not limiter.allow(f"msg:{g.session.id}", 20, 600):
            return fail("Слишком часто. Подождите несколько минут", 429)
        author = "user" if g.user is not None and ticket.user_id == g.user.id else "guest"
        tickets.add_message(db, ticket, request.form.get("body"), author,
                            g.user.id if g.user else None, request.files.getlist("files"))
        db.commit()
        return jsonify({"ok": True})

    @bp.get("/api/web/attachments/<int:attachment_id>")
    @api(limiter)
    def attachment(db, attachment_id: int):
        row = db.get(SupportAttachment, attachment_id)
        message = db.get(SupportMessage, row.message_id) if row else None
        ticket = db.get(SupportTicket, message.ticket_id) if message else None
        admin = bool(
            ticket and g.user and identity.is_admin(g.user) and g.session.mfa_at
            and identity.utcnow() - identity.as_utc(g.session.mfa_at) <= MFA_TTL)
        if ticket is None or not (admin or own_ticket(db, ticket.id)):
            return fail("Файл не найден", 404)
        path = tickets.upload_dir() / row.storage_name
        if not path.is_file():
            return fail("Файл не найден", 404)
        response = send_file(path, mimetype=row.content_type, download_name=row.filename,
                             as_attachment=not row.content_type.startswith("image/"), max_age=0)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
        response.headers["Cache-Control"] = "private, no-store"
        return response

    app.register_blueprint(bp)


__all__ = ["register_support_web_routes", "support_page", "api", "fail", "client_ip"]
