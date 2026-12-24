"""Регрессии: адрес подписки панели (порт/путь из настроек 3x-ui), пустой Bulk, формат по клиенту."""

import json
from types import SimpleNamespace

import pytest
from flask import Flask
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from lumica.api.routes.bulk import register_bulk_routes
from lumica.bot import menus
from lumica.domain.models import Panel, PanelSecret, Subscription, User, VpnAccount
from lumica.infra.db import Base
from lumica.integrations.xui_client import XUIClient
from lumica.services import subscription_links
from lumica.services.bulk import parse_subscription_payload
from lumica.services.bulk.redact import redact_url
from lumica.services.bulk.service import collect_sources, get_or_create_token, refresh_user_bulk
from lumica.services.panel_sub import (
    parse_sub_settings, refresh_panel_sub_settings, set_manual_sub_settings, sub_prefixes, subscription_url,
)

U = "11111111-1111-1111-1111-111111111111"
PANEL_API = "https://host.example:44234/AbCd/panel/api"      # порт и путь ВЕБ-панели, не подписки
REAL = {"subEnable": True, "subPort": 2096, "subPath": "/0HoI1subUFxnxBNj7eKGX/", "subCertFile": "/c.pem",
        "subKeyFile": "/k.pem", "subJsonEnable": True, "subJsonPath": "/b567gyfuir67hjsonrtyh854654756/"}


def vless(host):
    return f"vless://{U}@{host}:443?type=tcp&security=tls&sni={host}#{host}"


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for name in ("PANEL_PUBLIC_BASE_URL", "PANEL_SUBSCRIPTION_BASE_URL", "PANEL_SUBSCRIPTION_URL_TEMPLATE",
                 "PANEL_BASE_URL", "PUBLIC_VPN_HOST", "PANEL_SUBSCRIPTION_PORT", "BULK_XRAY_USER_AGENTS",
                 "PUBLIC_BASE_URL", "WEBAPP_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(subscription_links, "probe_url", lambda url, timeout=0: True)


@pytest.fixture()
def factory():
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


# --- разбор настроек панели: ровно те адреса, что ожидает приложение --------------------------------------

def test_prefixes_match_real_panel_urls_from_the_report():
    p = parse_sub_settings(REAL, PANEL_API)
    assert p.classic == "https://host.example:2096/0HoI1subUFxnxBNj7eKGX/"
    assert p.json == "https://host.example:2096/b567gyfuir67hjsonrtyh854654756/"
    assert subscription_url(p.classic, "gtrrtmbrc") == "https://host.example:2096/0HoI1subUFxnxBNj7eKGX/gtrrtmbrc"


def test_prefix_variants():
    base = PANEL_API
    assert parse_sub_settings({"subPort": 2096, "subPath": "sub"}, base).classic == "http://host.example:2096/sub/"
    assert parse_sub_settings({"subPort": 443, "subCertFile": "c", "subKeyFile": "k", "subPath": "/s/"}, base).classic == "https://host.example/s/"
    assert parse_sub_settings({"subDomain": "sub.example.org", "subPort": 8443, "subCertFile": "c", "subKeyFile": "k"}, base).classic == "https://sub.example.org:8443/sub/"
    assert parse_sub_settings({"subURI": "https://proxy.example/s"}, base).classic == "https://proxy.example/s/"
    assert parse_sub_settings({"subEnable": False, "subPort": 2096}, base).classic is None
    assert parse_sub_settings({"subPort": 2096}, base).json is None                       # JSON выключен в панели
    assert parse_sub_settings({"subJsonEnable": True, "subJsonURI": "https://j.example/j"}, base).json == "https://j.example/j/"


# --- получение настроек из панели ---------------------------------------------------------------------

class _Resp:
    def __init__(self, payload=None, status=200, text=None):
        self.status_code, self._payload, self.text = status, payload, text

    def json(self):
        if self._payload is None:
            raise ValueError("not json")
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            import requests
            raise requests.HTTPError(response=self)


def _client_with(posts):
    client = XUIClient(base_url=PANEL_API, token="tok", token_header="Authorization", token_prefix="Bearer")
    calls = []

    def post(url, json=None, timeout=None):
        calls.append(url)
        return posts(url)

    client.session.post = post
    return client, calls


def test_client_reads_settings_from_setting_all_under_web_base_path():
    def posts(url):
        return _Resp({"success": True, "obj": REAL}) if url == "https://host.example:44234/AbCd/panel/setting/all" else _Resp(status=404)

    client, calls = _client_with(posts)
    assert client.get_sub_settings()["subPort"] == 2096
    assert "https://host.example:44234/AbCd/panel/setting/all" in calls


def test_client_rejects_html_and_foreign_json():
    client, _ = _client_with(lambda url: _Resp(None, text="<html>login</html>"))
    with pytest.raises(RuntimeError):
        client.get_sub_settings()
    client, _ = _client_with(lambda url: _Resp({"success": True, "obj": {"x": 1}}))
    with pytest.raises(RuntimeError, match="настройки подписки"):
        client.get_sub_settings()


class FakeRegistry:
    def __init__(self, settings=None, error=None):
        self.provider = SimpleNamespace(sub_settings=self._get)
        self.settings, self.error = settings, error

    def _get(self, panel, auth):
        if self.error:
            raise self.error
        return self.settings

    def get_auth_payload(self, db, panel):
        return {}

    def get_provider(self, name):
        return self.provider


def _panel(db, pid="p1", base=PANEL_API, sub_settings=None):
    if not db.get(PanelSecret, "sec"):
        db.add(PanelSecret(id="sec", provider="3xui", auth_type="token", ciphertext="x"))
    panel = Panel(id=pid, name=pid, provider="3xui", base_url=base, auth_type="token", auth_secret_ref="sec",
                  sub_settings=sub_settings)
    db.add(panel)
    db.commit()
    return panel


def test_refresh_stores_prefixes_and_keeps_old_values_on_failure(factory):
    with factory() as db:
        panel = _panel(db)
        refresh_panel_sub_settings(db, FakeRegistry(REAL), panel)
        assert sub_prefixes(panel).classic == "https://host.example:2096/0HoI1subUFxnxBNj7eKGX/"
        refresh_panel_sub_settings(db, FakeRegistry(error=RuntimeError("secret-token-123 denied")), panel)
        assert sub_prefixes(panel).classic.endswith("/0HoI1subUFxnxBNj7eKGX/")             # прежнее не потеряно
        assert panel.sub_settings["error"] and "secret-token-123" not in json.dumps(panel.sub_settings)


def test_manual_address_is_not_overwritten_and_can_be_cleared(factory):
    with factory() as db:
        panel = _panel(db)
        set_manual_sub_settings(panel, "https://my.example:2096/mine", None)
        refresh_panel_sub_settings(db, FakeRegistry(REAL), panel)
        assert sub_prefixes(panel).classic == "https://my.example:2096/mine/" and panel.sub_settings["manual"]
        set_manual_sub_settings(panel, "", "")
        assert panel.sub_settings is None


# --- адрес источника в Bulk: настоящий, а не порт панели + /sub/ -----------------------------------------

def _user_with_account(db, panel_id="p1", sub_id="gtrrtmbrc", uid=1):
    db.add(User(id=uid, telegram_id=str(uid), name="U"))
    db.add(VpnAccount(user_id=uid, protocol="vless", identifier=f"c{uid}", status="active",
                      meta_json={"panel_id": panel_id, "sub_id": sub_id}))
    db.commit()


def test_bulk_fetches_the_real_subscription_address_first(factory):
    with factory() as db:
        _panel(db, sub_settings={"manual": False, "classic": "https://host.example:2096/0HoI1subUFxnxBNj7eKGX/"})
        _user_with_account(db)
        asked = []

        def fetch(url):
            asked.append(url)
            return [vless("a.example.com")] if "2096" in url else None

        sources = collect_sources(db, 1, fetch)
        assert asked[0] == "https://host.example:2096/0HoI1subUFxnxBNj7eKGX/gtrrtmbrc"
        assert sources[0].ok and "0HoI1" not in sources[0].note            # секретный путь не попадает в диагностику


def test_old_guess_was_the_panel_port_and_default_path_documented(factory):
    """До исправления единственным кандидатом был корень панели + /sub/: порт панели, а не подписки."""
    with factory() as db:
        _panel(db)                                                         # настроек подписки нет
        _user_with_account(db)
        asked = []
        collect_sources(db, 1, lambda url: asked.append(url))
        assert asked and all(u.startswith("https://host.example:44234/") for u in asked)
        assert not any(":2096" in u for u in asked)


def test_source_attempts_are_capped(factory, monkeypatch):
    monkeypatch.setenv("PANEL_SUBSCRIPTION_BASE_URL", "https://a.example")
    monkeypatch.setenv("PANEL_PUBLIC_BASE_URL", "https://b.example")
    monkeypatch.setenv("PUBLIC_VPN_HOST", "c.example")
    monkeypatch.setenv("PANEL_SUBSCRIPTION_PORT", "2096")
    with factory() as db:
        _panel(db)
        _user_with_account(db)
        asked = []
        collect_sources(db, 1, lambda url: asked.append(url))
        assert len(asked) == 4


def test_redaction_hides_secret_custom_path():
    assert redact_url("https://h.example:2096/0HoI1subUFxnxBNj7eKGX/gtrrtmbrc") == "https://h.example:2096/…/***"
    assert redact_url("https://h.example:44234/sub/gtrrtmbrc") == "https://h.example:44234/sub/***"


# --- бот: настоящий адрес и JSON-подписка -------------------------------------------------------------

def test_bot_gives_real_subscription_address_and_json_link(factory):
    with factory() as db:
        _panel(db, sub_settings={"manual": False, "classic": "https://host.example:2096/0HoI1subUFxnxBNj7eKGX/",
                                 "json": "https://host.example:2096/b567gyfuir67hjsonrtyh854654756/"})
        _user_with_account(db)
        panel = db.get(Panel, "p1")
        links = menus.account_links(db, db.query(VpnAccount).all())
        urls = [u for _, u in links]
        assert urls == ["https://host.example:2096/0HoI1subUFxnxBNj7eKGX/gtrrtmbrc",
                        "https://host.example:2096/b567gyfuir67hjsonrtyh854654756/gtrrtmbrc"]
        assert "JSON" in links[1][0] and ":44234" not in "".join(urls) and panel is not None


# --- маршруты ------------------------------------------------------------------------------------------

def _app(factory, fetch, registry=None, active=True):
    app = Flask(__name__)
    register_bulk_routes(app, {"SessionLocal": factory, "_auth_context": lambda **kw: ({"user_id": 1}, None),
                               "_active_subscription": lambda db, uid: object() if active else None,
                               "bulk_fetch": fetch, "panel_registry": registry})
    return app.test_client()


def _seed(factory, data):
    with factory() as db:
        _panel(db, sub_settings={"manual": False, "classic": "https://host.example:2096/s/"})
        _user_with_account(db)
        db.add(Subscription(user_id=1, status="active"))
        token = get_or_create_token(db, 1)
        db.commit()
    return token


def _fetch_from(data):
    calls = []

    def fetch(url):
        calls.append(url)
        return data

    fetch.calls = calls
    return fetch


def test_one_address_serves_each_app_in_its_format(factory):
    token = _seed(factory, None)
    c = _app(factory, _fetch_from([vless("a.example.com")]))
    assert c.get(f"/BulkSub/{token}").mimetype == "text/plain"
    assert c.get(f"/BulkSub/{token}", headers={"User-Agent": "v2rayN/7.0"}).mimetype == "text/plain"
    assert c.get(f"/BulkSub/{token}", headers={"User-Agent": "Happ/2.15"}).get_json()[0]["remarks"] == "🌐 Lumica Auto"
    incy = c.get(f"/BulkSub/{token}", headers={"User-Agent": "Incy/1.4 (Android)"})
    assert incy.mimetype == "application/json" and incy.get_json()[0]["remarks"] == "🌐 Lumica Auto"
    assert c.get(f"/BulkSub/{token}?format=classic", headers={"User-Agent": "Incy/1.4"}).mimetype == "text/plain"
    assert c.get(f"/BulkSub/{token}?format=xray").mimetype == "application/json"


def test_user_agent_list_is_configurable(factory, monkeypatch):
    token = _seed(factory, None)
    monkeypatch.setenv("BULK_XRAY_USER_AGENTS", "happ, incy")
    c = _app(factory, _fetch_from([vless("a.example.com")]))
    assert c.get(f"/BulkSub/{token}", headers={"User-Agent": "Happ/2"}).mimetype == "application/json"
    monkeypatch.setenv("BULK_XRAY_USER_AGENTS", "")
    assert c.get(f"/BulkSub/{token}", headers={"User-Agent": "Incy/1"}).mimetype == "text/plain"


def test_xray_format_falls_back_to_links_when_nothing_converts(factory):
    token = _seed(factory, None)
    c = _app(factory, _fetch_from(["trojan://pw@t.example.com:443#t"]))
    r = c.get(f"/BulkSub/{token}?format=xray")
    assert r.status_code == 200 and r.mimetype == "text/plain"
    links = parse_subscription_payload(r.get_data(as_text=True))
    assert len(links) == 1 and links[0].startswith("trojan://pw@t.example.com:443#")   # имя у ссылки уже дружелюбное


def test_unreachable_sources_give_503_not_an_empty_file(factory):
    token = _seed(factory, None)
    fetch = _fetch_from(None)
    c = _app(factory, fetch)
    for url in (f"/BulkSub/{token}", f"/BulkSub/{token}?format=xray"):
        r = c.get(url)
        assert r.status_code == 503 and r.headers["Retry-After"] == "60" and r.get_data(as_text=True) != ""
    assert len(fetch.calls) <= 4, "повторные запросы клиента не должны заново обходить все адреса"


def test_user_without_any_source_gets_404(factory):
    with factory() as db:
        db.add(User(id=1, telegram_id="1", name="U"))
        db.add(Subscription(user_id=1, status="active"))
        token = get_or_create_token(db, 1)
        db.commit()
    assert _app(factory, _fetch_from(None)).get(f"/BulkSub/{token}").status_code == 404


def test_legacy_links_keep_working(factory):
    token = _seed(factory, None)
    c = _app(factory, _fetch_from([vless("a.example.com")]))
    assert c.get(f"/sub/bulk/{token}").status_code == 200
    assert c.get(f"/sub/bulk/{token}/xray").mimetype == "application/json"


def test_admin_sees_why_a_source_is_empty_without_secrets(factory):
    token = _seed(factory, None)
    c = _app(factory, _fetch_from(None))
    info = c.get("/api/admin/users/1/bulk").get_json()
    assert info["count"] == 0 and info["sources"][0]["state"] == "failed"
    assert "нет ответа" in info["sources"][0]["note"] and "https://host.example:2096/…/***" in info["sources"][0]["note"]
    assert "gtrrtmbrc" not in json.dumps(info) and token not in info["sources"][0]["note"]


def test_admin_can_set_and_clear_panel_subscription_address(factory):
    with factory() as db:
        _panel(db)
    c = _app(factory, _fetch_from(None), registry=FakeRegistry(REAL))
    assert c.get("/api/admin/panels/p1/sub-settings").get_json()["classic"] is None
    bad = c.post("/api/admin/panels/p1/sub-settings", json={"classic": "host:2096/x"})
    assert bad.status_code == 400
    ok = c.post("/api/admin/panels/p1/sub-settings", json={"classic": "https://host.example:2096/mine", "json": ""}).get_json()
    assert ok["classic"] == "https://host.example:2096/mine/" and ok["manual"] is True
    cleared = c.post("/api/admin/panels/p1/sub-settings", json={"classic": "", "json": ""}).get_json()
    assert cleared["manual"] is False and cleared["classic"] == "https://host.example:2096/0HoI1subUFxnxBNj7eKGX/"
    refreshed = c.post("/api/admin/panels/p1/sub-settings/refresh").get_json()
    assert refreshed["json"] == "https://host.example:2096/b567gyfuir67hjsonrtyh854654756/"
    assert c.get("/api/admin/panels/nope/sub-settings").status_code == 404
