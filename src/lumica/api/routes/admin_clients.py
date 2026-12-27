"""Клиент одним запросом: POST /api/admin/clients и PATCH /api/admin/clients/<id>.

Два этапа:
1. База (данные, роль, подписка, участники семьи) - одна транзакция: либо всё, либо ничего.
2. Действия на панелях (отвязка, привязка, заморозка) - после commit. Их нельзя откатить
   вместе с базой, поэтому ошибки возвращаются списком failures.
"""

from __future__ import annotations

from flask import jsonify, request

from lumica.domain.models import Group, User, VpnAccount
from lumica.infra.db import SessionLocal
from lumica.services import subscription_updates, user_provisioning
from lumica.services.distribution.service import set_manual_priority
from lumica.services.user_audit import record_user_event

SUBSCRIPTION_KEYS = (
    "extend_months", "status", "price_amount", "access_until", "billing_day", "billing_details",
    "notes", "vpn_account_ids", "connections_limit", "subscription_type", "group_id",
)
IDENTITY_KEYS = ("name", "username", "telegram_id")


class _Abort(Exception):
    def __init__(self, message: str, code: int = 400):
        super().__init__(message)
        self.code = code


def _check_shape(body, *, nested: bool = False) -> None:
    if not isinstance(body, dict):
        raise _Abort("ожидается JSON-объект")
    for key in ("bindings", "unbind", "members"):
        if key in body and not isinstance(body[key], list):
            raise _Abort(f"{key} должен быть списком")
    if not all(isinstance(item, dict) for item in body.get("bindings", [])):
        raise _Abort("каждый элемент bindings должен быть объектом")
    if nested and body.get("members"):
        raise _Abort("у участника семьи не может быть своих участников")
    for member in body.get("members", []):
        _check_shape(member, nested=True)


def register_admin_client_routes(app, *, deps, apply_identity, bind_client, bind_panel_client,
                                 unbind_client, set_frozen):
    def _role(value) -> str:
        role = str(value or "").strip().lower()
        if role not in deps["ROLE_PRIORITY"]:
            raise _Abort("role is invalid")
        return role

    def _subscription(db, auth, user, body, notices, *, is_new):
        payload = {key: body[key] for key in SUBSCRIPTION_KEYS if key in body}
        if not payload:
            return
        before = subscription_updates.snapshot(deps["_admin_latest_subscription"](db, user.id))
        error = deps["_apply_admin_subscription_payload"](db, user, payload)
        if error:
            response, code = error
            raise _Abort(response.get_json().get("error") or "invalid subscription", code)
        db.flush()
        if is_new:
            return
        after = subscription_updates.snapshot(deps["_admin_latest_subscription"](db, user.id))
        notices.append((user, before, after))
        record_user_event(
            db, actor_user_id=auth["user_id"], subject_user_id=user.id, action="subscription_updated",
            changes={k: ("updated" if k == "billing_details" else v) for k, v in payload.items()},
        )

    def _create_or_attach(db, auth, body, notices):
        """Новый клиент или (если передан user_id) подписка уже известному пользователю."""
        if body.get("user_id"):
            try:
                user = db.query(User).filter(User.id == int(body["user_id"])).first()
            except (TypeError, ValueError):
                raise _Abort("user_id must be an integer")
            if not user:
                raise _Abort("User not found", 404)
            _subscription(db, auth, user, body, notices, is_new=False)
            return user
        username = body.get("username")
        if username not in (None, "") and not str(username).strip().startswith("@"):
            raise _Abort("username должен начинаться с @")
        try:
            user = user_provisioning.create_preprovisioned_user(
                db,
                telegram_id=body.get("telegram_id"),
                username=username,
                phone=body.get("phone"),
                name=body.get("name"),
                role=_role(body.get("role") or "user"),
                allow_placeholder=bool(body.get("allow_placeholder", False)),
            )
        except user_provisioning.UserProvisioningError as exc:
            raise _Abort(str(exc))
        _subscription(db, auth, user, body, notices, is_new=True)
        record_user_event(
            db, actor_user_id=auth["user_id"], subject_user_id=user.id, action="user_created",
            changes={"telegram_id": user.telegram_id, "username": user.username, "name": user.name,
                     "subscription_type": body.get("subscription_type", "personal")},
        )
        return user

    def _add_members(db, auth, owner, members, notices):
        if not members:
            return []
        group = db.query(Group).filter(Group.id == owner.group_id).first() if owner.group_id else None
        if not group or group.admin_user_id != owner.id:
            raise _Abort("участников можно добавить только администратору семьи")
        created = []
        for index, member in enumerate(members):
            try:
                body = {**member, "subscription_type": "family_member", "group_id": group.id}
                created.append((_create_or_attach(db, auth, body, notices), member))
            except _Abort as exc:
                raise _Abort(f"members[{index}]: {exc}", exc.code)
        return created

    def _call(failures, warnings, label, action):
        """Выполняет действие на панели и собирает его ошибку, не роняя весь запрос."""
        try:
            response = app.make_response(action())
            data = response.get_json(silent=True) or {}
        except Exception as exc:
            app.logger.exception("client panel action failed: %s", label)
            failures.append({"item": label, "error": str(exc)})
            return
        if data.get("warning"):
            warnings.append(data["warning"])
        if response.status_code >= 400 or not data.get("ok"):
            details = "; ".join(str(f.get("error")) for f in data.get("failures") or [])
            failures.append({"item": label, "error": data.get("error") or details or "ошибка"})

    def _panel_actions(auth, user_id, body, failures, warnings):
        for binding_id in body.get("unbind", []):
            def _unbind(binding_id=binding_id):
                with SessionLocal() as db:
                    owned = db.query(VpnAccount).filter(
                        VpnAccount.id == int(binding_id), VpnAccount.user_id == user_id).first()
                if not owned:
                    return jsonify({"ok": False, "error": "Binding not found"}), 404
                return unbind_client({"binding_id": binding_id})
            _call(failures, warnings, f"отвязка {binding_id}", _unbind)

        for binding in body.get("bindings", []):
            label = binding.get("label") or binding.get("email") or binding.get("client_identifier") or "подписка"
            if binding.get("server_name"):
                label = f'{label} ({binding["server_name"]})'
            if binding.get("panel_id"):
                data = {**binding, "email": binding.get("email") or binding.get("client_identifier")}
                _call(failures, warnings, label, lambda d=data: bind_panel_client(auth, user_id, d))
            else:
                data = {**binding, "user_id": user_id}
                _call(failures, warnings, label, lambda d=data: bind_client(auth, d))

        if "frozen" in body:
            _call(failures, warnings, "заморозка", lambda: set_frozen(auth, user_id, bool(body["frozen"])))

    def _save(user_id: int | None):
        auth, err = deps["_auth_context"](require_role="admin")
        if err:
            return err
        body = request.get_json(silent=True)
        notices: list = []
        try:
            _check_shape(body)
            with SessionLocal() as db:
                if user_id is None:
                    user = _create_or_attach(db, auth, body, notices)
                else:
                    user = db.query(User).filter(User.id == user_id).first()
                    if not user:
                        raise _Abort("User not found", 404)
                    if any(key in body for key in IDENTITY_KEYS):
                        error = apply_identity(db, auth, user, body)
                        if error:
                            response, code = error
                            raise _Abort(response.get_json()["error"], code)
                    if "role" in body:
                        role = _role(body["role"])
                        if role != user.role:
                            record_user_event(
                                db, actor_user_id=auth["user_id"], subject_user_id=user.id,
                                action="user_role_changed", changes={"from": user.role, "to": role})
                            user.role = role
                    _subscription(db, auth, user, body, notices, is_new=False)
                    if "server_order" in body:
                        order = body["server_order"]
                        if order is not None and not (
                                isinstance(order, list) and all(isinstance(i, str) for i in order)):
                            raise _Abort("server_order должен быть списком id серверов или null")
                        try:
                            set_manual_priority(db, user.id, order)
                        except ValueError as exc:
                            raise _Abort(str(exc), 409)
                        record_user_event(
                            db, actor_user_id=auth["user_id"], subject_user_id=user.id,
                            action="server_priority_changed", changes={"order": order})
                members = _add_members(db, auth, user, body.get("members", []), notices)
                saved_id = user.id
                targets = [(saved_id, body)] + [(member.id, data) for member, data in members]
                db.commit()
                for changed, before, after in notices:
                    subscription_updates.notify_subscription_updated(db, changed, before, after)
        except _Abort as exc:
            return jsonify({"ok": False, "error": str(exc)}), exc.code

        failures: list = []
        warnings: list = []
        for target_id, data in targets:
            _panel_actions(auth, target_id, data, failures, warnings)

        with SessionLocal() as db:
            user = db.query(User).filter(User.id == saved_id).first()
            result = {
                "ok": True,
                "user": {"id": user.id, "telegram_id": user.telegram_id, "username": user.username,
                         "name": user.name, "role": user.role, "group_id": user.group_id},
                "member_ids": [target_id for target_id, _ in targets[1:]],
                "overview": deps["_serialize_admin_user_overview"](db, user),
                "failures": failures,
                "warnings": warnings,
            }
        return jsonify(result), (201 if user_id is None else 200)

    @app.post("/api/admin/clients")
    def admin_client_create():
        return _save(None)

    @app.patch("/api/admin/clients/<int:user_id>")
    def admin_client_update(user_id: int):
        return _save(user_id)
