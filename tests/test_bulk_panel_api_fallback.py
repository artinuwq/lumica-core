"""Подписка панели отвечает пустым 404 - ссылки берутся через API панели."""

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from lumica.domain.models import Panel, PanelInbound, PanelSecret, User, VpnAccount
from lumica.infra.db import Base
from lumica.integrations.xui_client import XUIClient
from lumica.services.bulk.service import collect_sources
from lumica.services.panels.registry import encrypt_payload

LINK = "vless://11111111-1111-1111-1111-111111111111@a.example.com:443?type=tcp#a"


def _db(monkeypatch, enabled=True):
    monkeypatch.setenv("PANEL_SECRET_KEY", "test-key")
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()
    db.add(PanelSecret(id="sec", provider="3xui", auth_type="api_token",
                       ciphertext=encrypt_payload({"token": "t"})))
    db.add(Panel(id="nl", name="NL-1", provider="3xui", base_url="https://nl.example/x/panel/api",
                 auth_type="api_token", auth_secret_ref="sec"))
    db.add(User(id=1, telegram_id="1", name="U"))
    db.add(PanelInbound(panel_id="nl", external_inbound_id="1", protocol="vless", enabled=1,
                        settings={"clients": [{"id": "uuid", "email": "me", "subId": "s1", "enable": enabled}]}))
    db.add(VpnAccount(user_id=1, protocol="vless", identifier="uuid", status="active",
                      meta_json={"panel_id": "nl", "sub_id": "s1"}))
    db.commit()
    return db


def test_links_come_from_panel_api_when_subscription_fails(monkeypatch):
    monkeypatch.setattr(XUIClient, "clients_links", lambda self, email: {"success": True, "obj": [LINK]})
    source = collect_sources(_db(monkeypatch), 1, lambda url: None, budget=5)[0]
    assert source.ok and source.links == (LINK,) and "через API панели" in source.note


def test_disabled_client_is_not_taken_from_api(monkeypatch):
    monkeypatch.setattr(XUIClient, "clients_links", lambda self, email: {"obj": [LINK]})
    source = collect_sources(_db(monkeypatch, enabled=False), 1, lambda url: None)[0]
    assert not source.ok


def test_api_error_does_not_leak_secrets(monkeypatch):
    def fail(self, email):
        raise RuntimeError("https://nl.example/secretpath/clients/links/me: HTTP 404")

    monkeypatch.setattr(XUIClient, "clients_links", fail)
    source = collect_sources(_db(monkeypatch), 1, lambda url: None)[0]
    assert not source.ok and "API панели: HTTP 404" in source.note and "secretpath" not in source.note
