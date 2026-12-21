"""Диагностика: почему источник подписки не ответил (видно админу, без секретов)."""

import pytest
import requests

from lumica.services.bulk import service as bs
from lumica.services.bulk.naming import strip_client_name
from lumica.services.bulk.service import fetch_subscription_detailed, fetch_subscription_links

URL = "https://212.0.0.42:2096/PLpDoEhsubU0OoEdBK/er19i6rzbrhy9y27"
U = "11111111-1111-1111-1111-111111111111"
GOOD = f"vless://{U}@a.example.com:443?type=tcp&security=tls&sni=a.example.com#a"


class Resp:
    def __init__(self, text="", status=200, headers=None):
        self.text, self.status_code, self.headers = text, status, headers or {}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(response=self)


def patch_get(monkeypatch, behaviour):
    calls = []

    def fake(url, timeout=None, verify=True, **kw):
        calls.append({"url": url, "verify": verify, "timeout": timeout})
        if isinstance(behaviour, Exception):
            raise behaviour
        return behaviour

    monkeypatch.setattr(bs.requests, "get", fake)
    return calls


@pytest.mark.parametrize("behaviour, reason", [
    (requests.exceptions.SSLError("cert"), "ошибка сертификата (SSL)"),
    (requests.exceptions.ConnectTimeout(), "таймаут соединения"),
    (requests.exceptions.ReadTimeout(), "таймаут ответа"),
    (requests.exceptions.ConnectionError(), "нет соединения"),
    (Resp(status=404), "HTTP 404 (заголовок Server не указан), тело пустое"),
    (Resp(status=403), "HTTP 403 (заголовок Server не указан), тело пустое"),
    (Resp(text="404 page not found", status=404), "HTTP 404 (заголовок Server не указан) «404 page not found»"),                 # ответил сам gin/3x-ui
    (Resp(text="<html><h1>404 Not Found</h1></html>", status=404, headers={"Server": "nginx"}),
     "HTTP 404 (Server: nginx) «404 Not Found»"),                                                      # ответил nginx
    (Resp(text="Error!", status=400), "HTTP 400 (заголовок Server не указан) «Error!»"),                                           # 3x-ui: клиент не найден
    (Resp(text="<html>page</html>"), "пустой ответ (в подписке нет ссылок)"),
])
def test_failure_reasons_are_readable(monkeypatch, behaviour, reason):
    patch_get(monkeypatch, behaviour)
    links, why = fetch_subscription_detailed(URL)
    assert links is None and why == reason and "er19i6rzbrhy9y27" not in why


def test_success_returns_links(monkeypatch):
    patch_get(monkeypatch, Resp(text=GOOD))
    assert fetch_subscription_detailed(URL) == ([GOOD], "")
    assert fetch_subscription_links(URL) == [GOOD]


def test_tls_verification_is_on_by_default_and_can_be_disabled_explicitly(monkeypatch):
    calls = patch_get(monkeypatch, Resp(text=GOOD))
    monkeypatch.delenv("BULK_FETCH_VERIFY_TLS", raising=False)
    fetch_subscription_detailed(URL)
    monkeypatch.setenv("BULK_FETCH_VERIFY_TLS", "0")
    fetch_subscription_detailed(URL)
    assert [c["verify"] for c in calls] == [True, False]


def test_failure_log_has_reason_but_no_secret_path(monkeypatch, caplog):
    patch_get(monkeypatch, requests.exceptions.SSLError("x"))
    with caplog.at_level("WARNING"):
        fetch_subscription_links(URL)
    text = " ".join(r.getMessage() for r in caplog.records)
    assert "ошибка сертификата" in text and "PLpDoEhsubU0OoEdBK" not in text and "er19i6rzbrhy9y27" not in text


def test_bullet_separators_in_remarks_are_understood():
    assert strip_client_name("Eyesero•[main]•cloudflare", ["Eyesero•[main]"]) == "cloudflare"
    assert strip_client_name("Eyesero•[main]•[only wi-fi]", ["eyesero-[main]"]) == "[only wi-fi]"
    assert strip_client_name("eyesero·[main]·wi-fi", ["eyesero.[main]"]) == "wi-fi"
    assert strip_client_name("cloudflare — eyesero[main]", ["eyesero-[main]"]) == "cloudflare"


# --- ссылка за reverse proxy: http:// -> приложения её не принимают ---------------------------------------

from flask import Flask
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from lumica.api.routes.bulk import register_bulk_routes
from lumica.domain.models import Subscription, User, VpnAccount
from lumica.infra.db import Base
from lumica.services.bulk.links import insecure_link_warning


def _client(monkeypatch):
    for name in ("PUBLIC_BASE_URL", "WEBAPP_URL"):
        monkeypatch.delenv(name, raising=False)
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory() as db:
        db.add(User(id=1, telegram_id="1", name="U"))
        db.add(Subscription(user_id=1, status="active"))
        db.add(VpnAccount(user_id=1, protocol="vless", identifier="c", status="active", meta_json={"sub_id": "s"}))
        db.commit()
    app = Flask(__name__)
    register_bulk_routes(app, {"SessionLocal": factory, "_auth_context": lambda **kw: ({"user_id": 1}, None),
                               "_active_subscription": lambda db, uid: object(), "bulk_fetch": lambda url: [GOOD],
                               "panel_registry": None})
    return app.test_client()


def test_forwarded_headers_give_https_link_behind_proxy(monkeypatch):
    c = _client(monkeypatch)
    h = {"X-Forwarded-Proto": "https", "X-Forwarded-Host": "lumica.example.org"}
    info = c.get("/api/vpn/bulk", headers=h, base_url="http://127.0.0.1:5000").get_json()
    assert info["url"].startswith("https://lumica.example.org/BulkSub/")
    plain = c.get("/api/vpn/bulk", base_url="http://lumica.example.org").get_json()
    assert plain["url"].startswith("https://lumica.example.org/BulkSub/")         # публичный адрес - всегда https
    lan = c.get("/api/vpn/bulk", base_url="http://192.168.1.10:5000").get_json()
    assert lan["url"].startswith("http://192.168.1.10:5000/BulkSub/")             # локальная сеть остаётся http


def test_public_base_url_env_beats_request(monkeypatch):
    c = _client(monkeypatch)
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://fixed.example.org")
    assert c.get("/api/vpn/bulk").get_json()["url"].startswith("https://fixed.example.org/BulkSub/")


def test_admin_gets_warning_for_http_links_only(monkeypatch):
    c = _client(monkeypatch)
    warn = c.get("/api/admin/users/1/bulk", base_url="http://192.168.1.10:5000").get_json()["warnings"]
    assert len(warn) == 1 and "PUBLIC_BASE_URL" in warn[0]
    ok = c.get("/api/admin/users/1/bulk", base_url="http://lumica.example.org").get_json()
    assert ok["warnings"] == [] and ok["url"].startswith("https://")
    monkeypatch.setenv("PUBLIC_BASE_URL", "http://lumica.example.org")           # явный http не меняем, но предупреждаем
    explicit = c.get("/api/admin/users/1/bulk").get_json()
    assert explicit["url"].startswith("http://") and len(explicit["warnings"]) == 1
    assert insecure_link_warning("http://localhost:5000/BulkSub/x") is None
    assert insecure_link_warning("https://a.example/BulkSub/x") is None


def test_http_reason_never_echoes_secret_parts_of_the_address(monkeypatch):
    patch_get(monkeypatch, Resp(text="no route /PLpDoEhsubU0OoEdBK/er19i6rzbrhy9y27 here", status=404))
    _, why = fetch_subscription_detailed(URL)
    assert "PLpDoEhsubU0OoEdBK" not in why and "er19i6rzbrhy9y27" not in why and "***" in why
