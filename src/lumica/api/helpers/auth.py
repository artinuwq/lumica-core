from __future__ import annotations

from datetime import timedelta

from lumica.services.support import identity as web_identity, security as web_security

from lumica.services.access import access_subscription
from lumica.services.distribution.service import priority_view

def build_auth_helpers(deps):
    # Transitional dependency injection: helpers still depend on
    # legacy names while extraction to service classes continues.
    globals().update(deps)

    def _active_subscription(db, user_id: int) -> Subscription | None:
        sub = access_subscription(db, user_id)
        if not sub:
            return None
        status = (sub.status or "").strip().lower()
        if status == "lifetime":
            # Lifetime subscriptions must not have an expiration timestamp.
            if sub.access_until is not None:
                sub.access_until = None
                db.commit()
            return sub
        if status != "active":
            return None
        access_until = _as_utc(sub.access_until)
        if access_until and access_until < utcnow():
            sub.status = "expired"
            db.commit()
            return None
        return sub

    def _latest_subscription(db, user_id: int) -> Subscription | None:
        return (
            db.query(Subscription)
            .filter(Subscription.user_id == user_id)
            .order_by(Subscription.id.desc())
            .first()
        )

    def _extract_connections_limit(user: User) -> int | None:
        profile = user.profile_data if isinstance(user.profile_data, dict) else {}
        raw = profile.get("connections_limit")
        if raw is None:
            raw = profile.get("connection_limit")
        try:
            limit = int(raw) if raw is not None else None
        except (ValueError, TypeError):
            return None
        if limit is None or limit < 0:
            return None
        return limit

    def _serialize_admin_user_overview(db, user: User) -> dict:
        # Keep active/expired status in sync when needed.
        _active_subscription(db, user.id)
        subscription = _latest_subscription(db, user.id)

        accounts = (
            db.query(VpnAccount)
            .filter(VpnAccount.user_id == user.id)
            .order_by(VpnAccount.updated_at.desc(), VpnAccount.id.desc())
            .all()
        )
        active_connections = [a for a in accounts if (a.status or "").lower() == "active"]
        connections_limit = _extract_connections_limit(user)
        available_connections = (
            max(connections_limit - len(active_connections), 0)
            if connections_limit is not None
            else None
        )

        from lumica.domain.models import Group as _Group

        def _display_name(person) -> str:
            return str(person.name or person.username or f"#{person.id}")

        group_info = None
        if user.group_id:
            own_group = db.query(_Group).filter(_Group.id == user.group_id).first()
            if own_group:
                group_admin = (
                    db.query(User).filter(User.id == own_group.admin_user_id).first()
                    if own_group.admin_user_id
                    else None
                )
                group_info = {
                    "id": own_group.id,
                    "name": own_group.name,
                    "admin_user_id": own_group.admin_user_id,
                    "admin_name": _display_name(group_admin) if group_admin else None,
                    "is_admin": own_group.admin_user_id == user.id,
                    "admin_subscription": None,
                }
                admin_subscription = (
                    _latest_subscription(db, own_group.admin_user_id) if own_group.admin_user_id else None
                )
                if admin_subscription:
                    # Участник группы платит через администратора: показываем его срок и цену.
                    group_info["admin_subscription"] = {
                        "status": admin_subscription.status,
                        "access_until": admin_subscription.access_until.isoformat()
                        if admin_subscription.access_until
                        else None,
                        "price_amount": str(admin_subscription.price_amount)
                        if admin_subscription.price_amount is not None
                        else None,
                        "billing_day": admin_subscription.billing_day,
                    }

        administered_groups = []
        for admin_group in db.query(_Group).filter(_Group.admin_user_id == user.id).order_by(_Group.id.asc()).all():
            member_rows = []
            for member in db.query(User).filter(User.group_id == admin_group.id).order_by(User.id.asc()).all():
                if member.id == user.id:
                    continue
                own_sub = _latest_subscription(db, member.id)
                # Без своей записи участник живёт по подписке администратора
                # (то же правило, что на странице участника).
                member_sub = own_sub or _latest_subscription(db, user.id)
                # Привязанные клиенты 3x-ui - в интерфейсе это «Подписки».
                connections_count = sum(
                    1
                    for (status,) in db.query(VpnAccount.status).filter(VpnAccount.user_id == member.id)
                    if (status or "").lower() == "active"
                )
                member_rows.append(
                    {
                        "id": member.id,
                        "name": member.name,
                        "username": member.username,
                        "telegram_id": member.telegram_id,
                        "subscription_status": member_sub.status if member_sub else None,
                        "is_frozen": bool(member_sub.is_frozen) if member_sub else False,
                        "connections_count": connections_count,
                    }
                )
            administered_groups.append({"id": admin_group.id, "name": admin_group.name, "members": member_rows})

        return {
            "server_priority": priority_view(db, user.id),
            "group": group_info,
            "administered_groups": administered_groups,
            "user": {
                "id": user.id,
                "telegram_id": user.telegram_id,
                "username": user.username,
                "name": user.name,
                "role": user.role,
                "group_id": user.group_id,
                "subscription_type": (
                    user.profile_data.get("subscription_type")
                    if isinstance(user.profile_data, dict)
                    else None
                ),
            },
            "subscription": None
            if not subscription
            else {
                "id": subscription.id,
                "status": subscription.status,
                "access_until": subscription.access_until.isoformat() if subscription.access_until else None,
                "price_amount": str(subscription.price_amount) if subscription.price_amount is not None else None,
                "billing_day": subscription.billing_day,
                "billing_details": subscription.billing_details,
                "notes": subscription.notes,
                "is_frozen": bool(subscription.is_frozen),
                "vpn_account_ids": [link.vpn_account_id for link in subscription.vpn_account_links],
            },
            "connections": {
                "active": len(active_connections),
                "total": len(accounts),
                "limit": connections_limit,
                "available": available_connections,
            },
        }

    def _auth_context(require_role: str | None = None):
        # Desktop Admin Web uses its own HttpOnly `lumica_web` session. It is
        # accepted only when the request explicitly opts into the web-admin
        # channel and the administrator has completed MFA recently. Telegram
        # Mini App requests keep using the original `session` cookie path.
        if request.headers.get("X-Lumica-Web-Admin") == "1":
            if require_role != "admin":
                return None, (jsonify({"ok": False, "error": "Forbidden"}), 403)
            web_token = request.cookies.get("lumica_web")
            if not web_token:
                return None, (jsonify({"ok": False, "error": "Unauthorized"}), 401)
            with SessionLocal() as db:
                web_session = web_identity.find_session(db, web_token)
                if web_session is None or not web_session.user_id:
                    return None, (jsonify({"ok": False, "error": "Session expired"}), 401)
                user = db.query(User).filter(User.id == web_session.user_id).first()
                if user is None or not web_identity.is_admin(user):
                    return None, (jsonify({"ok": False, "error": "Forbidden"}), 403)
                passed_at = web_identity.as_utc(web_session.mfa_at)
                if not passed_at or utcnow() - passed_at > timedelta(hours=12):
                    return None, (jsonify({"ok": False, "error": "Подтвердите вход", "mfa_required": True}), 403)
                return {
                    "user_id": user.id,
                    "role": user.role,
                    "telegram_id": user.telegram_id,
                    "username": user.username,
                    "name": user.name,
                }, None

        raw_token = request.cookies.get(session_cookie_name)
        if not raw_token:
            return None, (jsonify({"ok": False, "error": "Unauthorized"}), 401)

        token_hash = _token_hash(raw_token)
        with SessionLocal() as db:
            auth_session = db.query(AuthSession).filter(AuthSession.session_token == token_hash).first()
            if not auth_session:
                return None, (jsonify({"ok": False, "error": "Unauthorized"}), 401)
            expires_at = _as_utc(auth_session.expires_at)
            if not expires_at or expires_at < utcnow():
                db.delete(auth_session)
                db.commit()
                return None, (jsonify({"ok": False, "error": "Session expired"}), 401)

            user = db.query(User).filter(User.id == auth_session.user_id).first()
            if not user:
                return None, (jsonify({"ok": False, "error": "Unauthorized"}), 401)
            if not _role_allows(user.role, require_role):
                return None, (jsonify({"ok": False, "error": "Forbidden"}), 403)

            return {
                "user_id": user.id,
                "role": user.role,
                "telegram_id": user.telegram_id,
                "username": user.username,
                "name": user.name,
            }, None

    def _session_csrf_hash(auth_session: AuthSession) -> str:
        session_data = _safe_json(auth_session.init_data)
        value = session_data.get("csrf_hash")
        return value if isinstance(value, str) else ""

    def _verify_csrf_request():
        if request.method not in csrf_protected_methods:
            return None
        if request.path in csrf_exempt_paths:
            return None
        # У сайта поддержки своя cookie и своя CSRF-проверка (routes/support_web.py).
        if request.path.startswith("/api/web/"):
            return None

        if request.headers.get("X-Lumica-Web-Admin") == "1":
            web_token = request.cookies.get("lumica_web")
            request_csrf_token = request.headers.get("X-CSRF-Token", "")
            if request.headers.get("X-Requested-With") != "lumica-support":
                return jsonify({"ok": False, "error": "Запрос отклонён"}), 403
            if not web_token:
                return jsonify({"ok": False, "error": "Unauthorized"}), 401
            if not request_csrf_token:
                return jsonify({"ok": False, "error": "CSRF token missing"}), 403
            with SessionLocal() as db:
                web_session = web_identity.find_session(db, web_token)
                if web_session is None or not web_session.user_id:
                    return jsonify({"ok": False, "error": "Session expired"}), 401
            expected_csrf = web_security.token_digest(web_token, "web-csrf")
            if not hmac.compare_digest(request_csrf_token, expected_csrf):
                return jsonify({"ok": False, "error": "Invalid CSRF token"}), 403
            return None

        raw_token = request.cookies.get(session_cookie_name)
        if not raw_token:
            return jsonify({"ok": False, "error": "Unauthorized"}), 401

        token_hash = _token_hash(raw_token)
        request_csrf_token = request.headers.get("X-CSRF-Token", "")
        if not request_csrf_token:
            return jsonify({"ok": False, "error": "CSRF token missing"}), 403

        with SessionLocal() as db:
            auth_session = db.query(AuthSession).filter(AuthSession.session_token == token_hash).first()
            if not auth_session:
                return jsonify({"ok": False, "error": "Unauthorized"}), 401

            expires_at = _as_utc(auth_session.expires_at)
            if not expires_at or expires_at < utcnow():
                db.delete(auth_session)
                db.commit()
                return jsonify({"ok": False, "error": "Session expired"}), 401

            stored_csrf_hash = _session_csrf_hash(auth_session)
            if not stored_csrf_hash:
                return jsonify({"ok": False, "error": "CSRF token is not initialized"}), 403

        if not hmac.compare_digest(_csrf_hash(request_csrf_token), stored_csrf_hash):
            return jsonify({"ok": False, "error": "Invalid CSRF token"}), 403
        return None

    def _new_session(db, user: User, init_data: str):
        raw_token = secrets.token_urlsafe(32)
        raw_csrf_token = secrets.token_urlsafe(32)
        expires_at = utcnow() + timedelta(days=session_ttl_days)
        token_hash = _token_hash(raw_token)
        csrf_hash = _csrf_hash(raw_csrf_token)
        try:
            parsed_init_data = dict(parse_qsl(init_data, keep_blank_values=True)) if init_data else {}
        except ValueError:
            parsed_init_data = {}
        auth_date = None
        raw_auth_date = parsed_init_data.get("auth_date")
        if raw_auth_date is not None:
            try:
                auth_date = int(raw_auth_date)
            except (ValueError, TypeError):
                auth_date = None
        init_data_sha256 = hashlib.sha256(init_data.encode("utf-8")).hexdigest() if init_data else ""
        session_meta = {
            "csrf_hash": csrf_hash,
            "telegram_id": str(user.telegram_id or ""),
            "username": str(user.username or ""),
            "auth_date": auth_date,
            "init_data_sha256": init_data_sha256,
        }

        db.query(AuthSession).filter(AuthSession.expires_at < utcnow()).delete()
        db.add(
            AuthSession(
                user_id=user.id,
                init_data=session_meta,
                session_token=token_hash,
                expires_at=expires_at,
            )
        )
        db.commit()
        return raw_token, raw_csrf_token

    return {
        "_active_subscription": _active_subscription,
        "_latest_subscription": _latest_subscription,
        "_extract_connections_limit": _extract_connections_limit,
        "_serialize_admin_user_overview": _serialize_admin_user_overview,
        "_auth_context": _auth_context,
        "_session_csrf_hash": _session_csrf_hash,
        "_verify_csrf_request": _verify_csrf_request,
        "_new_session": _new_session,
    }

__all__ = ["build_auth_helpers"]
