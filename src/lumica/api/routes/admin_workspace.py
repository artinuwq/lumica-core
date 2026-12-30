"""Desktop admin workspace routes. Kept separate from the Telegram Mini App."""

from __future__ import annotations

import mimetypes
import os
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
from flask import Response, jsonify, make_response, render_template, request, stream_with_context

from lumica.services.payments import add_calendar_month

from lumica.domain.models import (
    PaymentRequest,
    Panel,
    ServerLoadSample,
    Subscription,
    User,
    UserAuditEvent,
)

logger = logging.getLogger(__name__)


TRAFFIC_PERIODS = {"1h": (timedelta(hours=1), 12), "24h": (timedelta(hours=24), 48), "7d": (timedelta(days=7), 56)}


def bucket_traffic(rows, since, step: timedelta, count: int) -> list[dict]:
    """Сумма по серверам средних скоростей в каждом интервале; без замеров - None (байт/с)."""
    buckets = [{} for _ in range(count)]
    for panel_id, at, up, down in rows:
        if at.tzinfo is None:
            at = at.replace(tzinfo=timezone.utc)
        index = min(int((at - since) / step), count - 1)
        if index >= 0:
            buckets[index].setdefault(panel_id, []).append((up or 0, down or 0))
    points = []
    for index, panels in enumerate(buckets):
        point = {"at": (since + step * index).isoformat(), "up": None, "down": None}
        if panels:
            for key, column in (("up", 0), ("down", 1)):
                point[key] = sum(sum(v[column] for v in values) / len(values) for values in panels.values())
        points.append(point)
    return points


def register_admin_workspace_routes(app, deps) -> None:
    auth_context = deps["_auth_context"]
    session_factory = deps["SessionLocal"]

    @app.get("/admin")
    @app.get("/admin/<path:section>")
    def admin_workspace_page(section: str = ""):
        response = make_response(render_template("admin/index.html"))
        response.headers.update({
            "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
            "Pragma": "no-cache",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "same-origin",
            "Content-Security-Policy": (
                "default-src 'self'; img-src 'self' data: blob:; style-src 'self'; "
                "script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; "
                "frame-ancestors 'none'; form-action 'self'"
            ),
        })
        if request.is_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    @app.get("/api/admin/panels/<panel_id>/history")
    def admin_panel_history(panel_id: str):
        _, err = auth_context(require_role="admin")
        if err:
            return err
        period = (request.args.get("period") or "24h").strip().lower()
        durations = {"1h": timedelta(hours=1), "24h": timedelta(hours=24), "7d": timedelta(days=7)}
        if period not in durations:
            return jsonify({"ok": False, "error": "period must be 1h, 24h or 7d"}), 400
        with session_factory() as db:
            if db.query(Panel.id).filter(Panel.id == panel_id).first() is None:
                return jsonify({"ok": False, "error": "Panel not found"}), 404
            since = datetime.now(timezone.utc) - durations[period]
            rows = (
                db.query(ServerLoadSample)
                .filter(ServerLoadSample.panel_id == panel_id, ServerLoadSample.sampled_at >= since)
                .order_by(ServerLoadSample.sampled_at.desc())
                .limit(1500)
                .all()
            )
            rows.reverse()
            return jsonify({
                "ok": True,
                "period": period,
                "samples": [{
                    "sampled_at": row.sampled_at.isoformat() if row.sampled_at else None,
                    "ok": bool(row.ok),
                    "cpu_pct": row.cpu_pct,
                    "mem_pct": row.mem_pct,
                    "net_up_bps": row.net_up_bps,
                    "net_down_bps": row.net_down_bps,
                    "tcp_count": row.tcp_count,
                    "udp_count": row.udp_count,
                    "online_clients": row.online_clients,
                } for row in rows],
            })

    @app.get("/api/admin/traffic")
    def admin_traffic():
        _, err = auth_context(require_role="admin")
        if err:
            return err
        period = request.args.get("period") or "24h"
        if period not in TRAFFIC_PERIODS:
            return jsonify({"ok": False, "error": "period must be 1h, 24h or 7d"}), 400
        duration, count = TRAFFIC_PERIODS[period]
        since = datetime.now(timezone.utc) - duration
        with session_factory() as db:
            rows = db.query(
                ServerLoadSample.panel_id, ServerLoadSample.sampled_at,
                ServerLoadSample.net_up_bps, ServerLoadSample.net_down_bps,
            ).filter(ServerLoadSample.sampled_at >= since, ServerLoadSample.ok.is_(True)).all()
        return jsonify({"ok": True, "points": bucket_traffic(rows, since, duration / count, count)})

    def _payment_request_payload(db, rows: list[PaymentRequest]) -> list[dict]:
        payer_ids = {row.payer_user_id for row in rows}
        subscription_ids: set[int] = set()
        for row in rows:
            values = row.subscription_ids if isinstance(row.subscription_ids, list) else [row.subscription_id]
            for value in values:
                try:
                    subscription_ids.add(int(value))
                except (TypeError, ValueError):
                    continue
        users = {u.id: u for u in db.query(User).filter(User.id.in_(payer_ids | {0})).all()}
        subscriptions = {
            s.id: s for s in db.query(Subscription).filter(Subscription.id.in_(subscription_ids or {0})).all()
        }
        owners = {
            u.id: u for u in db.query(User).filter(
                User.id.in_({s.user_id for s in subscriptions.values()} or {0})
            ).all()
        }
        result = []
        for row in rows:
            payer = users.get(row.payer_user_id)
            ids = row.subscription_ids if isinstance(row.subscription_ids, list) else [row.subscription_id]
            covered = []
            for raw_id in ids:
                try:
                    subscription = subscriptions.get(int(raw_id))
                except (TypeError, ValueError):
                    subscription = None
                if not subscription:
                    continue
                owner = owners.get(subscription.user_id)
                covered.append({
                    "id": subscription.id,
                    "user_id": subscription.user_id,
                    "user_name": (owner.name or owner.username or f"#{owner.id}") if owner else f"#{subscription.user_id}",
                    "status": subscription.status,
                    "access_until": subscription.access_until.isoformat() if subscription.access_until else None,
                })
            result.append({
                "id": row.id,
                "payer_user_id": row.payer_user_id,
                "payer_name": (payer.name or payer.username or f"#{payer.id}") if payer else f"#{row.payer_user_id}",
                "payer_username": payer.username if payer else None,
                "payer_telegram_id": payer.telegram_id if payer else None,
                "amount": str(row.amount) if row.amount is not None else None,
                "status": row.status,
                "created_at": row.created_at.isoformat() if row.created_at else None,
                "reviewed_at": row.reviewed_at.isoformat() if row.reviewed_at else None,
                "reviewed_by": row.reviewed_by,
                "has_receipt": bool(row.receipt_file_id),
                "subscriptions": covered,
                "operator_message_available": bool(row.operator_chat_id and row.operator_message_id),
            })
        return result

    @app.get("/api/admin/payment-requests")
    def admin_payment_requests():
        _, err = auth_context(require_role="admin")
        if err:
            return err
        status_filter = (request.args.get("status") or "").strip().lower()
        with session_factory() as db:
            query = db.query(PaymentRequest).order_by(PaymentRequest.created_at.desc(), PaymentRequest.id.desc())
            if status_filter:
                query = query.filter(PaymentRequest.status == status_filter)
            rows = query.limit(250).all()
            return jsonify({"ok": True, "data": _payment_request_payload(db, rows)})

    @app.get("/api/admin/payment-requests/<int:request_id>/receipt")
    def admin_payment_request_receipt(request_id: int):
        _, err = auth_context(require_role="admin")
        if err:
            return err
        with session_factory() as db:
            item = db.query(PaymentRequest).filter(PaymentRequest.id == request_id).first()
            if item is None:
                return jsonify({"ok": False, "error": "Заявка не найдена"}), 404
            file_id = item.receipt_file_id
        if not file_id:
            return jsonify({"ok": False, "error": "Вложение отсутствует"}), 404

        token = (os.getenv("TELEGRAM_BOT_TOKEN") or "").strip()
        if not token:
            return jsonify({"ok": False, "error": "TELEGRAM_BOT_TOKEN не настроен"}), 503

        session = requests.Session()
        session.trust_env = os.getenv("TELEGRAM_USE_SYSTEM_PROXY", "0").strip().lower() in {"1", "true", "yes", "on"}
        try:
            meta_response = session.get(
                f"https://api.telegram.org/bot{token}/getFile",
                params={"file_id": file_id}, timeout=(10, 30),
            )
            meta_response.raise_for_status()
            meta = meta_response.json()
            if not meta.get("ok"):
                raise RuntimeError(str(meta.get("description") or "Telegram getFile failed"))
            file_info = meta.get("result") or {}
            file_path = str(file_info.get("file_path") or "").strip()
            file_size = int(file_info.get("file_size") or 0)
            if not file_path:
                raise RuntimeError("Telegram не вернул путь к файлу")
            if file_size > 20 * 1024 * 1024:
                session.close()
                return jsonify({"ok": False, "error": "Файл превышает лимит облачного Telegram Bot API (20 МБ)"}), 413
            download = session.get(
                f"https://api.telegram.org/file/bot{token}/{file_path}",
                stream=True, timeout=(10, 120),
            )
            download.raise_for_status()
        except Exception as exc:
            session.close()
            logger.warning("Receipt download failed for payment request %s (%s)", request_id, type(exc).__name__)
            return jsonify({"ok": False, "error": "Не удалось получить вложение из Telegram"}), 502

        content_type = mimetypes.guess_type(file_path)[0] or "application/octet-stream"
        filename = Path(file_path).name.replace('"', "").replace("\r", "").replace("\n", "") or f"receipt-{request_id}"

        def chunks():
            try:
                for chunk in download.iter_content(chunk_size=64 * 1024):
                    if chunk:
                        yield chunk
            finally:
                download.close()
                session.close()

        response = Response(stream_with_context(chunks()), mimetype=content_type)
        response.headers.update({
            "Content-Disposition": f'inline; filename="{filename}"',
            "Cache-Control": "private, no-store",
            "Pragma": "no-cache",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; sandbox",
        })
        return response

    def _record_payment_request_event(db, actor_id: int, item: PaymentRequest, action: str, changes: dict | None = None):
        db.add(UserAuditEvent(
            actor_user_id=actor_id,
            subject_user_id=item.payer_user_id,
            action=action,
            changes={"payment_request_id": item.id, **(changes or {})},
        ))

    def _edit_operator_keyboard(item: PaymentRequest, *, confirmed: bool = False) -> None:
        token = (os.getenv("TELEGRAM_BOT_TOKEN") or "").strip()
        if not token or not item.operator_chat_id or not item.operator_message_id:
            return
        keyboard = {"inline_keyboard": []}
        if confirmed:
            keyboard = {"inline_keyboard": [[
                {"text": "Продлить на месяц", "callback_data": f"payment:extend:{item.id}"},
                {"text": "Пропустить", "callback_data": f"payment:skip:{item.id}"},
            ]]}
        try:
            requests.post(
                f"https://api.telegram.org/bot{token}/editMessageReplyMarkup",
                json={"chat_id": item.operator_chat_id, "message_id": item.operator_message_id, "reply_markup": keyboard},
                timeout=8,
            )
        except requests.RequestException:
            logger.warning("Could not sync payment request %s keyboard to Telegram", item.id, exc_info=True)

    @app.post("/api/admin/payment-requests/<int:request_id>/confirm")
    def admin_payment_request_confirm(request_id: int):
        auth, err = auth_context(require_role="admin")
        if err:
            return err
        with session_factory() as db:
            item = db.query(PaymentRequest).filter(PaymentRequest.id == request_id).first()
            if item is None:
                return jsonify({"ok": False, "error": "Заявка не найдена"}), 404
            reviewed_at = datetime.now(timezone.utc)
            updated = db.query(PaymentRequest).filter(
                PaymentRequest.id == request_id, PaymentRequest.status == "pending"
            ).update({
                PaymentRequest.status: "confirmed",
                PaymentRequest.reviewed_by: auth["user_id"],
                PaymentRequest.reviewed_at: reviewed_at,
            }, synchronize_session=False)
            if updated != 1:
                return jsonify({"ok": False, "error": "Заявка уже обработана"}), 409
            db.refresh(item)
            _record_payment_request_event(db, auth["user_id"], item, "payment_request_confirmed")
            db.commit()
            db.refresh(item)
            _edit_operator_keyboard(item, confirmed=True)
            return jsonify({"ok": True, "status": item.status})

    @app.post("/api/admin/payment-requests/<int:request_id>/reject")
    def admin_payment_request_reject(request_id: int):
        auth, err = auth_context(require_role="admin")
        if err:
            return err
        from lumica.services.notifications import send_raw
        with session_factory() as db:
            item = db.query(PaymentRequest).filter(PaymentRequest.id == request_id).first()
            if item is None:
                return jsonify({"ok": False, "error": "Заявка не найдена"}), 404
            payer = db.query(User).filter(User.id == item.payer_user_id).first()
            telegram_id = payer.telegram_id if payer else None
            reviewed_at = datetime.now(timezone.utc)
            updated = db.query(PaymentRequest).filter(
                PaymentRequest.id == request_id, PaymentRequest.status == "pending"
            ).update({
                PaymentRequest.status: "rejected",
                PaymentRequest.reviewed_by: auth["user_id"],
                PaymentRequest.reviewed_at: reviewed_at,
            }, synchronize_session=False)
            if updated != 1:
                return jsonify({"ok": False, "error": "Заявка уже обработана"}), 409
            db.refresh(item)
            _record_payment_request_event(db, auth["user_id"], item, "payment_request_rejected")
            db.commit()
            _edit_operator_keyboard(item)
        support_url = os.getenv("SUPPORT_URL", "https://t.me/NovenWrk").strip()
        notified = send_raw(telegram_id, f"Оплата не засчитана. Если вы не знаете почему, обратитесь в поддержку: {support_url}") if telegram_id else False
        return jsonify({"ok": True, "status": "rejected", "notified": bool(notified)})

    @app.post("/api/admin/payment-requests/<int:request_id>/extend")
    def admin_payment_request_extend(request_id: int):
        auth, err = auth_context(require_role="admin")
        if err:
            return err
        from lumica.services.notifications import send_raw
        now = datetime.now(timezone.utc)
        with session_factory() as db:
            item = db.query(PaymentRequest).filter(PaymentRequest.id == request_id).first()
            if item is None:
                return jsonify({"ok": False, "error": "Заявка не найдена"}), 404
            updated = db.query(PaymentRequest).filter(
                PaymentRequest.id == request_id, PaymentRequest.status == "confirmed"
            ).update({PaymentRequest.status: "processing"}, synchronize_session=False)
            if updated != 1:
                return jsonify({"ok": False, "error": "Сначала подтвердите оплату или заявка уже обработана"}), 409
            db.refresh(item)
            raw_ids = item.subscription_ids if isinstance(item.subscription_ids, list) else [item.subscription_id]
            try:
                ids = sorted({int(value) for value in raw_ids})
            except (TypeError, ValueError):
                return jsonify({"ok": False, "error": "Некорректный список подписок"}), 409
            subscriptions = db.query(Subscription).filter(Subscription.id.in_(ids)).all() if ids else []
            payer = db.query(User).filter(User.id == item.payer_user_id).first()
            if not payer or not subscriptions or len(subscriptions) != len(ids):
                return jsonify({"ok": False, "error": "Связанные пользователь или подписки не найдены"}), 409
            for subscription in subscriptions:
                current = subscription.access_until
                if current is not None and current.tzinfo is None:
                    current = current.replace(tzinfo=timezone.utc)
                base = current if current and current > now else now
                subscription.access_until = add_calendar_month(base)
                subscription.status = "active"
            item.status = "extended"
            item.reviewed_by = auth["user_id"]
            item.reviewed_at = datetime.now(timezone.utc)
            _record_payment_request_event(db, auth["user_id"], item, "payment_request_extended", {"subscription_ids": ids})
            next_payment = max((s.access_until for s in subscriptions if s.access_until), default=None)
            payer_telegram_id = payer.telegram_id
            db.commit()
            _edit_operator_keyboard(item)
        notified = send_raw(
            payer_telegram_id,
            "Администратор подтвердил вашу оплату, спасибо большое 💜\n\nСледующая оплата: "
            + (next_payment.strftime("%d.%m.%Y") if next_payment else "не указана"),
        ) if payer_telegram_id else False
        return jsonify({"ok": True, "status": "extended", "notified": bool(notified)})

    @app.post("/api/admin/payment-requests/<int:request_id>/skip")
    def admin_payment_request_skip(request_id: int):
        auth, err = auth_context(require_role="admin")
        if err:
            return err
        with session_factory() as db:
            item = db.query(PaymentRequest).filter(PaymentRequest.id == request_id).first()
            if item is None:
                return jsonify({"ok": False, "error": "Заявка не найдена"}), 404
            updated = db.query(PaymentRequest).filter(
                PaymentRequest.id == request_id, PaymentRequest.status == "confirmed"
            ).update({PaymentRequest.status: "skipped"}, synchronize_session=False)
            if updated != 1:
                return jsonify({"ok": False, "error": "Можно пропустить только подтверждённую и ещё не обработанную заявку"}), 409
            db.refresh(item)
            _record_payment_request_event(db, auth["user_id"], item, "payment_request_skipped")
            db.commit()
            _edit_operator_keyboard(item)
        return jsonify({"ok": True, "status": "skipped"})

    def _safe_audit_changes(value):
        if isinstance(value, dict):
            safe = {}
            for key, child in value.items():
                key_text = str(key)
                if any(marker in key_text.lower() for marker in ("secret", "password", "token", "ciphertext", "private_key", "support_key")):
                    safe[key_text] = "[скрыто]"
                else:
                    safe[key_text] = _safe_audit_changes(child)
            return safe
        if isinstance(value, list):
            return [_safe_audit_changes(item) for item in value[:100]]
        if isinstance(value, (str, int, float, bool)) or value is None:
            return value
        return str(value)[:500]

    @app.get("/api/admin/audit/events")
    def admin_audit_events():
        _, err = auth_context(require_role="admin")
        if err:
            return err
        limit = min(max(request.args.get("limit", default=100, type=int) or 100, 1), 250)
        with session_factory() as db:
            rows = db.query(UserAuditEvent).order_by(UserAuditEvent.id.desc()).limit(limit).all()
            actor_ids = {row.actor_user_id for row in rows if row.actor_user_id}
            subject_ids = {row.subject_user_id for row in rows if row.subject_user_id}
            users = {u.id: u for u in db.query(User).filter(User.id.in_(actor_ids | subject_ids or {0})).all()}
            return jsonify({"ok": True, "events": [{
                "id": row.id,
                "action": row.action,
                "changes": _safe_audit_changes(row.changes) if isinstance(row.changes, dict) else {},
                "created_at": row.created_at.isoformat() if row.created_at else None,
                "actor": (users[row.actor_user_id].name or users[row.actor_user_id].username or f"#{row.actor_user_id}") if row.actor_user_id in users else None,
                "subject": (users[row.subject_user_id].name or users[row.subject_user_id].username or f"#{row.subject_user_id}") if row.subject_user_id in users else None,
                "subject_user_id": row.subject_user_id,
            } for row in rows]})
