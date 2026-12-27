"""Bulk-подписка: ссылка /BulkSub/<токен> для клиентов (Incy/Happ и др.), админка и mini app."""

from __future__ import annotations

import base64
import json
import logging
import os
import threading
import time

from flask import Response, jsonify, request

from lumica.domain.models import Panel, PanelInbound, Region, User
from lumica.services.bulk import apply_priority, encode_bulk
from lumica.services.bulk.links import bulk_urls, insecure_link_warning, public_base_url
from lumica.services.bulk.metadata import metadata_headers, read_settings, save_settings
from lumica.services.bulk.naming import clean_display_name, name_entries, public_name_for_inbound
from lumica.services.bulk.service import (
    find_user_by_token,
    get_bulk_outcome,
    get_or_create_token,
    BACKGROUND_BUDGET_SECONDS,
    has_bulk_sources,
    probe_user_sources,
    public_budget_seconds,
    refresh_user_bulk,
    rotate_token,
)
from dataclasses import replace

from lumica.services.bulk.xray_config import XraySettings, build_xray_subscription, supports_flat_vless
from lumica.services.devices import record_bulk_request
from lumica.services.distribution.service import annotate_connections, priority_plan
from lumica.services.panel_sub import (
    refresh_panel_sub_settings,
    set_manual_sub_settings,
    sub_prefixes,
)

logger = logging.getLogger(__name__)

UPDATE_INTERVAL_HOURS = os.getenv("BULK_PROFILE_UPDATE_HOURS", "6").strip() or "6"
RETRY_AFTER_SECONDS = 60
XRAY_FORMATS = {"xray", "xray-json", "json"}
CLASSIC_FORMATS = {"classic", "links", "plain", "base64"}
_seen_agents: set[str] = set()
_seen_lock = threading.Lock()


# HTTP-заголовки не переносят эмодзи напрямую - название идёт в base64 (его читают Happ и Incy)
PROFILE_TITLE = "Lumica Multi"
PROFILE_TITLE_HEADER = "base64:" + base64.b64encode(PROFILE_TITLE.encode("utf-8")).decode("ascii")


def _xray_agent_markers() -> list[str]:
    raw = os.getenv("BULK_XRAY_USER_AGENTS", "incy,happ")
    return [item.strip().lower() for item in raw.split(",") if item.strip()]


def _wants_xray() -> bool:
    """Один адрес для всех приложений: формат Xray - для приложений из BULK_XRAY_USER_AGENTS
    (по умолчанию Incy и Happ) или при ?format=xray; всем остальным - обычный список ссылок."""
    fmt = (request.args.get("format") or "").strip().lower()
    if fmt in XRAY_FORMATS:
        return True
    if fmt in CLASSIC_FORMATS:
        return False
    agent = (request.headers.get("User-Agent") or "").strip()
    with _seen_lock:   # чтобы по логу подобрать BULK_XRAY_USER_AGENTS под реальные приложения
        if agent and agent[:120] not in _seen_agents and len(_seen_agents) < 50:
            _seen_agents.add(agent[:120])
            logger.info("bulk: User-Agent приложения: %r", agent[:120])
    low = agent.lower()
    return any(marker in low for marker in _xray_agent_markers())


def register_bulk_routes(app, deps):
    session_factory = deps["SessionLocal"]
    auth_context = deps["_auth_context"]
    active_subscription = deps["_active_subscription"]
    fetch = deps.get("bulk_fetch")  # переопределяется в тестах
    registry = deps.get("panel_registry")
    failed_at: dict[int, float] = {}  # пользователь -> когда последний раз не удалось собрать Bulk

    def _request_base() -> str:
        """Адрес, по которому клиент пришёл к нам. За nginx Flask видит http - берём заголовки прокси."""
        proto = (request.headers.get("X-Forwarded-Proto") or request.scheme).split(",")[0].strip() or request.scheme
        host = (request.headers.get("X-Forwarded-Host") or request.host).split(",")[0].strip() or request.host
        return f"{proto}://{host}"

    def _urls(token: str) -> tuple[str, str]:
        return bulk_urls(token, public_base_url(_request_base()))

    def _servers(entries, plan):
        servers = [
            {"name": e.name, "host": e.host, "port": e.port, "protocol": e.scheme,
             "server_id": e.server_id, "stale": e.stale}
            for e in entries
        ]
        annotate_connections(servers, plan, key="server_id")
        return servers

    def _entries(db, user_id):
        """Записи Bulk в порядке персонального плана (Primary первым) и сам план.
        Если собрать нечего, повторную сетевую попытку делаем не чаще раза в минуту."""
        may_refresh = time.time() - failed_at.get(user_id, 0.0) >= RETRY_AFTER_SECONDS
        kwargs = {"refresh_if_empty": may_refresh, "budget": public_budget_seconds()}
        if fetch:
            kwargs["fetch"] = fetch
        outcome = get_bulk_outcome(db, user_id, **kwargs)
        if outcome.entries:
            failed_at.pop(user_id, None)
        elif may_refresh:
            failed_at[user_id] = time.time()
        plan = priority_plan(db, user_id)
        return name_entries(db, apply_priority(outcome.entries, plan.order)), plan, outcome

    def _serve(token: str, force_xray: bool | None = None):
        started = time.monotonic()
        with session_factory() as db:
            user_id = find_user_by_token(db, token)
            if user_id is None or not active_subscription(db, user_id):
                return Response("Not found", status=404, mimetype="text/plain")
            entries, plan, outcome = _entries(db, user_id)
            has_sources = has_bulk_sources(db, user_id) if not entries else True
            meta_headers = metadata_headers(db, user_id, request.headers.get("User-Agent", ""))
            db.commit()
        # Отдельная сессия: сбой учёта устройств не должен ломать выдачу подписки.
        try:
            with session_factory() as db:
                if record_bulk_request(db, user_id, request.headers, request.remote_addr):
                    db.commit()
        except Exception:  # noqa: BLE001
            logger.warning("bulk: не удалось записать устройство пользователя %s", user_id, exc_info=True)
        if not entries:
            # Пустой 200 приложение воспримет как «в подписке нет серверов» и сотрёт список.
            if not has_sources:
                return Response("Not found", status=404, mimetype="text/plain")
            logger.warning("bulk: для пользователя %s нет доступных серверов (источники не отвечают)", user_id)
            response = Response("Subscription temporarily unavailable", status=503, mimetype="text/plain")
            response.headers["Retry-After"] = str(RETRY_AFTER_SECONDS)
            return response
        as_xray = _wants_xray() if force_xray is None else force_xray
        response = None
        if as_xray:
            settings = replace(XraySettings.from_env(),
                               flat_vless=supports_flat_vless(request.headers.get("User-Agent", "")))
            build = build_xray_subscription(entries, plan.order, settings)
            if build.configs:
                response = Response(json.dumps(build.configs, ensure_ascii=False), mimetype="application/json")
            # ни один сервер не конвертируется в конфиг Xray - отдаём обычный список, а не пустоту
        if response is None:
            response = Response(encode_bulk(entries), mimetype="text/plain")
        response.headers["Cache-Control"] = "no-store"
        # Список собран не полностью (часть источников не успела ответить) - пусть клиент зайдёт скорее.
        response.headers["profile-update-interval"] = UPDATE_INTERVAL_HOURS if outcome.complete else "1"
        response.headers["profile-title"] = PROFILE_TITLE_HEADER
        response.headers.update(meta_headers)
        if plan.version:
            response.headers["X-Lumica-Plan-Version"] = plan.version
        took = time.monotonic() - started
        (logger.warning if took > 5 else logger.info)(
            "bulk: пользователь=%s формат=%s серверов=%d обновление_кэша=%s полный=%s за %.1f с",
            user_id, "xray" if as_xray else "classic", len(entries), outcome.refreshed, outcome.complete, took,
        )
        return response

    @app.get("/BulkSub/<token>")
    def bulk_subscription(token: str):
        return _serve(token)

    # Прежние ссылки (/sub/bulk/<токен>[/xray]) продолжают работать у тех, кто их уже получил.
    @app.get("/sub/bulk/<token>")
    def bulk_subscription_legacy(token: str):
        return _serve(token)

    @app.get("/sub/bulk/<token>/xray")
    def bulk_subscription_legacy_xray(token: str):
        return _serve(token, force_xray=True)

    @app.get("/api/vpn/bulk")
    def bulk_info():
        auth, err = auth_context()
        if err:
            return err
        with session_factory() as db:
            if not active_subscription(db, auth["user_id"]):
                return jsonify({"ok": False, "error": "Active subscription required"}), 403
            token = get_or_create_token(db, auth["user_id"])
            entries, plan, _outcome = _entries(db, auth["user_id"])
            db.commit()
        url, xray_url = _urls(token)
        return jsonify(
            {
                "ok": True,
                "url": url,
                "xray_url": xray_url,
                "plan_version": plan.version,
                "count": len(entries),
                "stale_count": sum(1 for e in entries if e.stale),
                "servers": _servers(entries, plan),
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

    # --- админка: настройки подписки (ссылка поддержки и описание) ---

    @app.route("/api/admin/subscription-settings", methods=["GET", "POST"])
    def admin_subscription_settings():
        _, err = auth_context(require_role="admin")
        if err:
            return err
        with session_factory() as db:
            if request.method == "GET":
                return jsonify({"ok": True, **read_settings(db)})
            body = request.get_json(silent=True) or {}
            try:
                saved = save_settings(db, str(body.get("support_url") or ""), str(body.get("description") or ""))
            except ValueError as exc:
                return jsonify({"ok": False, "error": str(exc)}), 400
            db.commit()
            return jsonify({"ok": True, **saved})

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
            # Админ видит живое состояние: обновляем источники прямо сейчас и показываем, что с каждым.
            refresh_kwargs = {"fetch": fetch} if fetch else {}
            refresh_kwargs["budget"] = BACKGROUND_BUDGET_SECONDS
            result = refresh_user_bulk(db, user_id, **refresh_kwargs)
            plan = priority_plan(db, user_id)
            entries = name_entries(db, apply_priority(result.entries, plan.order))
            active = bool(active_subscription(db, user_id))
            names = {p.id: p.name for p in db.query(Panel).all()}
            db.commit()
        failed_at.pop(user_id, None)
        url, xray_url = _urls(token)
        skipped = build_xray_subscription(entries, plan.order, XraySettings.from_env()).skipped
        sources = [
            {"server_id": st["server_id"], "server": names.get(st["server_id"]) or st["server_id"],
             "state": st["state"], "note": st["note"]}
            for st in result.status.values()
        ]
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
                "sources": sources,
                "xray_skipped": skipped,
                "warnings": [w for w in (insecure_link_warning(url),) if w],
            }
        )

    @app.post("/api/admin/users/<int:user_id>/bulk/probe")
    def admin_user_bulk_probe(user_id: int):
        """Одна кнопка вместо ручных curl: как панель отвечает Lumica при разных User-Agent."""
        _, err = auth_context(require_role="admin")
        if err:
            return err
        with session_factory() as db:
            if db.query(User.id).filter(User.id == user_id).first() is None:
                return jsonify({"ok": False, "error": "User not found"}), 404
            report = probe_user_sources(db, user_id, **({"fetch_detailed": deps["probe_fetch"]} if deps.get("probe_fetch") else {}))
            names = {p.id: p.name for p in db.query(Panel).all()}
            db.commit()
        for item in report:
            item["server"] = names.get(item["server_id"]) or item["server_id"]
        failed_at.pop(user_id, None)
        return jsonify({"ok": True, "sources": report})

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

    # --- админка: адрес подписки панели (порт и путь из настроек 3x-ui либо вручную) ---

    def _sub_settings_payload(panel) -> dict:
        data = panel.sub_settings if isinstance(panel.sub_settings, dict) else {}
        pref = sub_prefixes(panel)
        return {
            "ok": True, "panel_id": panel.id, "classic": pref.classic, "json": pref.json,
            "manual": bool(data.get("manual")), "checked_at": data.get("checked_at"), "error": data.get("error"),
        }

    @app.get("/api/admin/panels/<panel_id>/sub-settings")
    def admin_panel_sub_settings(panel_id: str):
        _, err = auth_context(require_role="admin")
        if err:
            return err
        with session_factory() as db:
            panel = db.query(Panel).filter(Panel.id == panel_id).first()
            if panel is None:
                return jsonify({"ok": False, "error": "Panel not found"}), 404
            return jsonify(_sub_settings_payload(panel))

    @app.post("/api/admin/panels/<panel_id>/sub-settings")
    def admin_panel_sub_settings_set(panel_id: str):
        _, err = auth_context(require_role="admin")
        if err:
            return err
        body = request.get_json(silent=True) or {}
        classic, js = str(body.get("classic") or "").strip(), str(body.get("json") or "").strip()
        for label, value in (("classic", classic), ("json", js)):
            if value and not value.lower().startswith(("http://", "https://")):
                return jsonify({"ok": False, "error": f"{label}: нужен адрес вида https://host:порт/путь/"}), 400
        with session_factory() as db:
            panel = db.query(Panel).filter(Panel.id == panel_id).first()
            if panel is None:
                return jsonify({"ok": False, "error": "Panel not found"}), 404
            set_manual_sub_settings(panel, classic, js)
            if not classic and not js and registry is not None:
                refresh_panel_sub_settings(db, registry, panel)   # ручной режим снят - читаем из панели
            db.commit()
            return jsonify(_sub_settings_payload(panel))

    @app.post("/api/admin/panels/<panel_id>/sub-settings/refresh")
    def admin_panel_sub_settings_refresh(panel_id: str):
        _, err = auth_context(require_role="admin")
        if err:
            return err
        if registry is None:
            return jsonify({"ok": False, "error": "Panel registry unavailable"}), 503
        with session_factory() as db:
            panel = db.query(Panel).filter(Panel.id == panel_id).first()
            if panel is None:
                return jsonify({"ok": False, "error": "Panel not found"}), 404
            refresh_panel_sub_settings(db, registry, panel)
            db.commit()
            return jsonify(_sub_settings_payload(panel))

    # --- админка: имя подключения, которое увидит пользователь в мульти-подписке ---

    @app.post("/api/admin/inbounds/<int:panel_inbound_ref_id>/display-name")
    def admin_inbound_display_name(panel_inbound_ref_id: int):
        _, err = auth_context(require_role="admin")
        if err:
            return err
        body = request.get_json(silent=True) or {}
        raw = " ".join(str(body.get("display_name") or "").split())
        if len(raw) > 64:
            return jsonify({"ok": False, "error": "Имя не длиннее 64 символов"}), 400
        with session_factory() as db:
            inbound = db.query(PanelInbound).filter(PanelInbound.id == panel_inbound_ref_id).first()
            if inbound is None:
                return jsonify({"ok": False, "error": "Inbound not found"}), 404
            inbound.display_name = clean_display_name(raw)
            panel = db.query(Panel).filter(Panel.id == inbound.panel_id).first()
            region = None
            if panel is not None:
                region = db.query(Region).filter(Region.id == panel.region_id).first() if panel.region_id else (
                    db.query(Region).filter(Region.code == str(panel.region or "").lower()).first() if panel.region else None)
            public_name = public_name_for_inbound(panel, region, inbound) if panel is not None else ""
            db.commit()
            return jsonify({"ok": True, "panel_inbound_ref_id": inbound.id,
                            "display_name": inbound.display_name, "public_name": public_name})
