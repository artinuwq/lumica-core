from __future__ import annotations

import os

from lumica.infra.settings import ENV_FILE
from lumica.update.env_config import (
    ConfigError,
    ConfigSpec,
    read_env_value,
    validate_value,
    write_env_values,
)


_ENV_EDITOR_SPECS = {
    "PUBLIC_BASE_URL": ConfigSpec("PUBLIC_BASE_URL", "url", "Публичный HTTPS-адрес сайта Lumica", allow_empty=True),
    "WEBAPP_URL": ConfigSpec("WEBAPP_URL", "url", "Адрес Telegram Mini App", allow_empty=True),
    "TELEGRAM_OIDC_CLIENT_ID": ConfigSpec("TELEGRAM_OIDC_CLIENT_ID", "text", "Client ID из BotFather"),
    "TELEGRAM_OIDC_CLIENT_SECRET": ConfigSpec(
        "TELEGRAM_OIDC_CLIENT_SECRET", "text", "Client Secret из BotFather", secret=True
    ),
}


def _effective_env_value(key: str) -> str:
    stored = read_env_value(ENV_FILE, key)
    return stored if stored is not None else os.getenv(key, "")


def register_update_routes(app, deps):
    # Transitional dependency injection, same pattern as the other route modules.
    globals().update(deps)

    from lumica.update import UpdateManager

    @app.get("/api/admin/env")
    def admin_env_read():
        _, err = _auth_context(require_role="admin")
        if err:
            return err

        if ENV_FILE.exists() and not os.access(ENV_FILE, os.R_OK):
            return jsonify({
                "ok": False,
                "error": "Сервис не может прочитать .env. Проверь владельца и права файла для пользователя systemd-сервиса (обычно lumica).",
            }), 403

        config = {}
        for key, spec in _ENV_EDITOR_SPECS.items():
            if spec.secret:
                configured = bool(_effective_env_value(key))
                config[key] = {"value": None, "configured": configured, "secret": True, "description": spec.description}
            else:
                value = _effective_env_value(key)
                config[key] = {"value": value, "configured": bool(value), "secret": False, "description": spec.description}

        public_url = _effective_env_value("PUBLIC_BASE_URL") or _effective_env_value("WEBAPP_URL")
        telegram_ready = bool(
            public_url and _effective_env_value("TELEGRAM_OIDC_CLIENT_ID")
            and _effective_env_value("TELEGRAM_OIDC_CLIENT_SECRET")
        )
        writable = os.access(ENV_FILE.parent, os.W_OK) and (not ENV_FILE.exists() or os.access(ENV_FILE, os.R_OK))
        return jsonify({"ok": True, "config": config, "telegram_login_ready": telegram_ready, "file_writable": writable})

    @app.post("/api/admin/env")
    def admin_env_write():
        _, err = _auth_context(require_role="admin")
        if err:
            return err

        body = request.get_json(silent=True) or {}
        settings = body.get("settings")
        if not isinstance(settings, dict):
            return jsonify({"ok": False, "error": "settings должен быть объектом"}), 400

        updates: dict[str, str] = {}
        for raw_key, raw_value in settings.items():
            key = str(raw_key or "").strip().upper()
            spec = _ENV_EDITOR_SPECS.get(key)
            if spec is None:
                return jsonify({"ok": False, "error": f"Параметр {key or '—'} нельзя менять через этот редактор"}), 400
            if not isinstance(raw_value, str):
                return jsonify({"ok": False, "error": f"{key}: значение должно быть строкой"}), 400
            # Empty secret field means "keep current secret". It is never
            # returned to the browser and cannot be accidentally erased.
            if spec.secret and not raw_value:
                continue
            if not raw_value and key in {"PUBLIC_BASE_URL", "WEBAPP_URL"}:
                updates[key] = ""
                continue
            try:
                validated = validate_value(spec, raw_value)
                if key in {"PUBLIC_BASE_URL", "WEBAPP_URL"} and validated and not validated.lower().startswith("https://"):
                    raise ConfigError(f"{key}: используйте HTTPS-адрес, начинающийся с https://")
                updates[key] = validated
            except ConfigError as exc:
                return jsonify({"ok": False, "error": str(exc)}), 400

        if not updates:
            return jsonify({"ok": True, "changed": [], "message": "Изменений нет"})

        try:
            write_env_values(ENV_FILE, updates)
        except PermissionError:
            return jsonify({
                "ok": False,
                "error": "Нет прав на запись .env. Файл и каталог Lumica должны принадлежать пользователю systemd-сервиса (обычно lumica).",
            }), 403
        except OSError as exc:
            return jsonify({"ok": False, "error": f"Не удалось сохранить .env: {exc}"}), 500
        except ConfigError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

        public_url = _effective_env_value("PUBLIC_BASE_URL") or _effective_env_value("WEBAPP_URL")
        telegram_ready = bool(
            public_url and _effective_env_value("TELEGRAM_OIDC_CLIENT_ID")
            and _effective_env_value("TELEGRAM_OIDC_CLIENT_SECRET")
        )
        return jsonify({"ok": True, "changed": list(updates), "telegram_login_ready": telegram_ready})

    @app.get("/api/update/status")
    def update_status():
        auth, err = _auth_context(require_role="admin")
        if err:
            return err
        manager = UpdateManager()
        data = manager.check().to_dict()
        data["last_result"] = manager.last_result()
        return jsonify({"ok": True, "data": data})

    @app.post("/api/update")
    def update_apply():
        auth, err = _auth_context(require_role="admin")
        if err:
            return err
        force = bool((request.get_json(silent=True) or {}).get("force"))
        # The restart would kill this very process mid-request, so the update
        # runs in the separate lumica-update.service unit (see UpdateManager).
        result = UpdateManager().apply_background(force=force)
        status_code = 202 if result.started else (200 if result.success else 500)
        return jsonify({"ok": result.success, "data": result.to_dict()}), status_code

    @app.post("/api/restart")
    def restart_service():
        auth, err = _auth_context(require_role="admin")
        if err:
            return err
        restarted, message = UpdateManager().restart_service()
        status_code = 200 if restarted else 500
        return jsonify({"ok": restarted, "data": {"restarted": restarted, "message": message}}), status_code


__all__ = ["register_update_routes"]
