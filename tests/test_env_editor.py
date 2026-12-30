from __future__ import annotations

import importlib.util
import os
import stat
from pathlib import Path

import pytest

from lumica.update.env_config import ConfigError, read_env_value, write_env_values


def test_write_env_values_preserves_unrelated_lines_and_file_mode(tmp_path: Path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "# keep this comment\nPUBLIC_BASE_URL=https://old.example\nOTHER_SETTING=untouched\n",
        encoding="utf-8",
    )
    env_file.chmod(0o644)
    monkeypatch.delenv("PUBLIC_BASE_URL", raising=False)
    monkeypatch.delenv("TELEGRAM_OIDC_CLIENT_SECRET", raising=False)

    write_env_values(
        env_file,
        {
            "PUBLIC_BASE_URL": "https://lumica.example",
            "TELEGRAM_OIDC_CLIENT_SECRET": "secret value",
        },
    )

    content = env_file.read_text(encoding="utf-8")
    assert "# keep this comment" in content
    assert "OTHER_SETTING=untouched" in content
    assert read_env_value(env_file, "PUBLIC_BASE_URL") == "https://lumica.example"
    assert read_env_value(env_file, "TELEGRAM_OIDC_CLIENT_SECRET") == "secret value"
    assert os.environ["PUBLIC_BASE_URL"] == "https://lumica.example"
    assert os.environ["TELEGRAM_OIDC_CLIENT_SECRET"] == "secret value"
    assert stat.S_IMODE(env_file.stat().st_mode) == 0o600


def test_write_env_values_rejects_multiline_values_without_touching_file(tmp_path: Path):
    env_file = tmp_path / ".env"
    env_file.write_text("KEEP=yes\n", encoding="utf-8")

    with pytest.raises(ConfigError):
        write_env_values(env_file, {"PUBLIC_BASE_URL": "https://example.test\nINJECTED=yes"})

    assert env_file.read_text(encoding="utf-8") == "KEEP=yes\n"


def test_write_env_values_rejects_invalid_keys(tmp_path: Path):
    env_file = tmp_path / ".env"
    env_file.write_text("KEEP=yes\n", encoding="utf-8")

    with pytest.raises(ConfigError):
        write_env_values(env_file, {"BAD=KEY": "value"})

    assert env_file.read_text(encoding="utf-8") == "KEEP=yes\n"


def test_admin_env_api_masks_secret_and_saves_only_allowlisted_values(tmp_path: Path, monkeypatch):
    module_path = Path(__file__).resolve().parents[1] / "src" / "lumica" / "api" / "routes" / "update.py"
    module_spec = importlib.util.spec_from_file_location("lumica_update_routes_test_module", module_path)
    assert module_spec and module_spec.loader
    update_routes = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(update_routes)

    class FakeApp:
        def __init__(self):
            self.routes = {}

        def get(self, path):
            return lambda handler: self.routes.setdefault(("GET", path), handler)

        def post(self, path):
            return lambda handler: self.routes.setdefault(("POST", path), handler)

    class FakeRequest:
        payload = {}

        def get_json(self, silent=False):
            return self.payload

    env_file = tmp_path / ".env"
    env_file.write_text(
        "PUBLIC_BASE_URL=https://lumica.example\n"
        "TELEGRAM_OIDC_CLIENT_ID=12345\n"
        "TELEGRAM_OIDC_CLIENT_SECRET=already-secret\n",
        encoding="utf-8",
    )
    env_file.chmod(0o600)
    monkeypatch.setattr(update_routes, "ENV_FILE", env_file)
    request = FakeRequest()
    app = FakeApp()
    update_routes.register_update_routes(app, {
        "_auth_context": lambda require_role: (None, None),
        "request": request,
        "jsonify": lambda payload: payload,
    })

    read_result = app.routes[("GET", "/api/admin/env")]()
    assert read_result["config"]["TELEGRAM_OIDC_CLIENT_SECRET"]["configured"] is True
    assert read_result["config"]["TELEGRAM_OIDC_CLIENT_SECRET"]["value"] is None
    assert "already-secret" not in repr(read_result)

    request.payload = {"settings": {
        "PUBLIC_BASE_URL": "https://lumica.duckdns.org",
        "TELEGRAM_OIDC_CLIENT_SECRET": "new-secret",
    }}
    write_result = app.routes[("POST", "/api/admin/env")]()
    assert write_result["ok"] is True
    assert write_result["telegram_login_ready"] is True
    assert read_env_value(env_file, "PUBLIC_BASE_URL") == "https://lumica.duckdns.org"
    assert read_env_value(env_file, "TELEGRAM_OIDC_CLIENT_SECRET") == "new-secret"
    assert "new-secret" not in repr(write_result)

    request.payload = {"settings": {"TELEGRAM_BOT_TOKEN": "should-not-be-allowed"}}
    rejected = app.routes[("POST", "/api/admin/env")]()
    assert rejected[1] == 400
