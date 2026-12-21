"""Проверка источников одной кнопкой: как панель отвечает Lumica с разными User-Agent."""

import pytest
from flask import Flask
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from lumica.api.routes.bulk import register_bulk_routes
from lumica.domain.models import Panel, PanelSecret, User, VpnAccount
from lumica.infra.db import Base
from lumica.services import subscription_links
from lumica.services.bulk import service as bs
from lumica.services.bulk.service import collect_sources, probe_user_sources
from lumica.services.panel_sub import fetch_user_agent, refresh_panel_sub_settings, set_manual_sub_settings

U = "11111111-1111-1111-1111-111111111111"
PREFIX = "https://212.0.0.42:2096/PLpDoEhsubU0OoEdBK/"
SUB = "er19i6rzbrhy9y27"
LINK = f"vless://{U}@a.example.com:443?type=tcp&security=tls&sni=a.example.com#a"
BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for name in ("PANEL_PUBLIC_BASE_URL", "PANEL_SUBSCRIPTION_BASE_URL", "PANEL_BASE_URL", "PUBLIC_VPN_HOST"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(subscription_links, "probe_url", lambda url, timeout=0: True)


@pytest.fixture()
def factory():
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


def seed(db):
    db.add(PanelSecret(id="sec", provider="3xui", auth_type="token", ciphertext="x"))
    db.add(Panel(id="nl", name="NL-1", provider="3xui", base_url="https://212.0.0.42:245/x/panel/api",
                 auth_type="token", auth_secret_ref="sec", sub_settings={"manual": False, "classic": PREFIX}))
    db.add(User(id=1, telegram_id="1", name="U"))
    db.add(VpnAccount(user_id=1, protocol="vless", identifier=U, status="active",
                      meta_json={"panel_id": "nl", "sub_id": SUB}))
    db.commit()


def ua_filter(allowed):
    """Панель пускает только запросы с User-Agent из allowed; остальным - 404."""
    calls = []

    def detailed(url, *, timeout=None, user_agent=None):
        calls.append((url, user_agent))
        return ([LINK], "") if user_agent in allowed else (None, "HTTP 404 (заголовок Server не указан), тело пустое")

    detailed.calls = calls
    return detailed


def test_probe_reports_each_variant_and_adopts_the_working_agent(factory):
    with factory() as db:
        seed(db)
        report = probe_user_sources(db, 1, ua_filter({BROWSER}))
        db.commit()
        item = report[0]
        assert [(v["name"], v["ok"]) for v in item["variants"]] == [
            ("как сейчас (python-requests)", False), ("Mozilla/5.0", True), ("Happ", False), ("v2rayN", False)]
        assert item["adopted"] == "Mozilla/5.0" and item["url"] == "https://212.0.0.42:2096/…/***"
        assert "PLpDoEhsubU0OoEdBK" not in str(report) and SUB not in str(report)
        assert fetch_user_agent(db.get(Panel, "nl")) == BROWSER


def test_adopted_agent_is_used_for_real_fetches_afterwards(factory, monkeypatch):
    seen = []

    def fake_get(url, timeout=None, verify=True, headers=None, **kw):
        seen.append((headers or {}).get("User-Agent"))

        class R:
            text = LINK
            status_code = 200

            def raise_for_status(self):
                pass

        return R()

    monkeypatch.setattr(bs.requests, "get", fake_get)
    with factory() as db:
        seed(db)
        probe_user_sources(db, 1, ua_filter({BROWSER}))
        db.commit()
        seen.clear()
        sources = collect_sources(db, 1, bs.fetch_subscription_links, budget=5)
        assert sources[0].ok and seen[0] == BROWSER


def test_nothing_is_changed_when_the_default_request_already_works(factory):
    with factory() as db:
        seed(db)
        report = probe_user_sources(db, 1, ua_filter({None, BROWSER}))
        assert report[0]["adopted"] is None and fetch_user_agent(db.get(Panel, "nl")) is None


def test_unneeded_agent_is_dropped_once_default_works_again(factory):
    with factory() as db:
        seed(db)
        probe_user_sources(db, 1, ua_filter({BROWSER}))
        assert fetch_user_agent(db.get(Panel, "nl")) == BROWSER
        probe_user_sources(db, 1, ua_filter({None, BROWSER}))
        assert fetch_user_agent(db.get(Panel, "nl")) is None


def test_probe_when_no_variant_works_changes_nothing_and_says_so(factory):
    with factory() as db:
        seed(db)
        report = probe_user_sources(db, 1, ua_filter(set()))
        assert report[0]["adopted"] is None and not any(v["ok"] for v in report[0]["variants"])
        assert fetch_user_agent(db.get(Panel, "nl")) is None


def test_agent_survives_settings_refresh_and_manual_edit(factory):
    class Reg:
        def get_auth_payload(self, db, panel):
            return {}

        def get_provider(self, name):
            return type("P", (), {"sub_settings": staticmethod(lambda panel, auth: {"subPort": 2096, "subPath": "/PLp/"})})()

    with factory() as db:
        seed(db)
        panel = db.get(Panel, "nl")
        panel.sub_settings = {**panel.sub_settings, "fetch_user_agent": BROWSER}
        refresh_panel_sub_settings(db, Reg(), panel)
        assert fetch_user_agent(panel) == BROWSER
        set_manual_sub_settings(panel, "https://x.example:2096/p", None)
        assert fetch_user_agent(panel) == BROWSER
        set_manual_sub_settings(panel, "", "")
        assert fetch_user_agent(panel) == BROWSER and panel.sub_settings == {"fetch_user_agent": BROWSER}


def test_probe_endpoint_for_admin(factory):
    with factory() as db:
        seed(db)
    app = Flask(__name__)
    register_bulk_routes(app, {"SessionLocal": factory, "_auth_context": lambda **kw: ({"user_id": 1}, None),
                               "_active_subscription": lambda db, uid: object(), "panel_registry": None,
                               "probe_fetch": ua_filter({BROWSER})})
    r = app.test_client().post("/api/admin/users/1/bulk/probe").get_json()
    assert r["ok"] and r["sources"][0]["server"] == "NL-1" and r["sources"][0]["adopted"] == "Mozilla/5.0"
    assert app.test_client().post("/api/admin/users/999/bulk/probe").status_code == 404
