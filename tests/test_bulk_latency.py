"""Ссылка Bulk должна отвечать быстро даже при недоступных источниках (иначе клиент даёт таймаут)."""

import time

import pytest
import requests
from flask import Flask
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from lumica.api.routes.bulk import register_bulk_routes
from lumica.domain.models import Panel, PanelSecret, Subscription, User, VpnAccount
from lumica.infra.db import Base
from lumica.services import subscription_links
from lumica.services.bulk import parse_subscription_payload
from lumica.services.bulk import service as bulk_service
from lumica.services.bulk.service import collect_sources, get_or_create_token, public_budget_seconds

U = "11111111-1111-1111-1111-111111111111"


def vless(host):
    return f"vless://{U}@{host}:443?type=tcp&security=tls&sni={host}#{host}"


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for name in ("PANEL_PUBLIC_BASE_URL", "PANEL_SUBSCRIPTION_BASE_URL", "PANEL_SUBSCRIPTION_URL_TEMPLATE",
                 "PANEL_BASE_URL", "PUBLIC_VPN_HOST", "PANEL_SUBSCRIPTION_PORT", "BULK_REQUEST_BUDGET_SEC",
                 "PUBLIC_BASE_URL", "WEBAPP_URL", "BULK_XRAY_USER_AGENTS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(subscription_links, "probe_url", lambda url, timeout=0: True)


@pytest.fixture()
def factory():
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


def seed(factory, n=3):
    with factory() as db:
        db.add(PanelSecret(id="sec", provider="3xui", auth_type="token", ciphertext="x"))
        db.add(User(id=1, telegram_id="1", name="U"))
        db.add(Subscription(user_id=1, status="active"))
        for i in range(1, n + 1):
            pid = f"p{i}"
            db.add(Panel(id=pid, name=pid, provider="3xui", base_url=f"https://{pid}.example:44234/x/panel/api",
                         auth_type="token", auth_secret_ref="sec"))
            db.add(VpnAccount(user_id=1, protocol="vless", identifier=pid, status="active",
                              meta_json={"panel_id": pid, "sub_id": f"s{pid}"}))
        token = get_or_create_token(db, 1)
        db.commit()
    return token


def client(factory, fetch):
    app = Flask(__name__)
    register_bulk_routes(app, {"SessionLocal": factory, "_auth_context": lambda **kw: ({"user_id": 1}, None),
                               "_active_subscription": lambda db, uid: object(), "bulk_fetch": fetch,
                               "panel_registry": None})
    return app.test_client()


def test_sources_are_fetched_in_parallel(factory):
    seed(factory, 3)

    def fetch(url):
        time.sleep(0.4)
        return [vless("a.example.com")]

    with factory() as db:
        t0 = time.monotonic()
        sources = collect_sources(db, 1, fetch)
        took = time.monotonic() - t0
    assert [s.ok for s in sources] == [True, True, True]
    assert took < 0.9, f"по очереди было бы ~1.2 с, параллельно ~0.4 с (получилось {took:.2f})"


def test_order_of_sources_is_stable_in_parallel_mode(factory):
    seed(factory, 4)

    def fetch(url):
        time.sleep(0.3 if "p1" in url else 0.0)   # первый отвечает позже остальных
        return [vless("h.example.com")]

    with factory() as db:
        assert [s.server_id for s in collect_sources(db, 1, fetch)] == ["p1", "p2", "p3", "p4"]


def test_budget_stops_dead_sources_early_and_says_so(factory):
    seed(factory, 2)
    calls = []

    def dead(url):
        calls.append(url)
        time.sleep(0.4)
        return None

    with factory() as db:
        t0 = time.monotonic()
        sources = collect_sources(db, 1, dead, budget=0.6)
        took = time.monotonic() - t0
    assert took < 1.4 and not any(s.ok for s in sources)
    assert len(calls) <= 4 and any("лимит времени" in s.note for s in sources)


def test_real_fetch_gets_timeout_bounded_by_remaining_budget(factory, monkeypatch):
    seed(factory, 1)
    seen = []

    def fake_get(url, timeout=None, **kwargs):
        seen.append(timeout)
        raise requests.ConnectTimeout()

    monkeypatch.setattr(bulk_service.requests, "get", fake_get)
    with factory() as db:
        collect_sources(db, 1, bulk_service.fetch_subscription_links, budget=2.0)
    assert seen and all(isinstance(t, tuple) and max(t) <= 2.0 for t in seen)


def test_public_budget_env(monkeypatch):
    assert public_budget_seconds() == 6.0
    monkeypatch.setenv("BULK_REQUEST_BUDGET_SEC", "3")
    assert public_budget_seconds() == 3.0
    monkeypatch.setenv("BULK_REQUEST_BUDGET_SEC", "abc")
    assert public_budget_seconds() == 6.0


def test_cold_cache_with_dead_sources_answers_fast_with_503(factory, monkeypatch):
    token = seed(factory, 3)
    monkeypatch.setenv("BULK_REQUEST_BUDGET_SEC", "1")

    def dead(url):
        time.sleep(0.6)
        return None

    c = client(factory, dead)
    t0 = time.monotonic()
    r = c.get(f"/BulkSub/{token}", headers={"User-Agent": "Happ/2.15"})
    took = time.monotonic() - t0
    assert r.status_code == 503 and r.headers["Retry-After"] == "60"
    assert took < 2.5, f"ответ должен уложиться в бюджет, а не ждать все таймауты ({took:.1f} с)"


def test_partial_list_is_served_with_short_update_interval(factory, monkeypatch):
    token = seed(factory, 2)

    def half(url):
        return [vless("a.example.com")] if "sp1" in url else None

    c = client(factory, half)
    r = c.get(f"/BulkSub/{token}", headers={"User-Agent": "Happ/2.15"})
    assert r.status_code == 200 and len(parse_subscription_payload(r.get_data(as_text=True))) == 1
    assert r.headers["profile-update-interval"] == "1"      # зайти скорее: часть серверов ещё не собрана


def test_complete_list_keeps_normal_update_interval(factory):
    token = seed(factory, 2)
    c = client(factory, lambda url: [vless("a.example.com")])
    r = c.get(f"/BulkSub/{token}", headers={"User-Agent": "Happ/2.15"})
    assert r.status_code == 200 and r.headers["profile-update-interval"] == "6"


def test_warm_cache_answers_without_touching_the_network(factory):
    token = seed(factory, 3)
    c = client(factory, lambda url: [vless("a.example.com")])
    assert c.get(f"/BulkSub/{token}").status_code == 200          # первый запрос прогревает кэш

    def must_not_be_called(url):
        raise AssertionError("сеть не должна использоваться при тёплом кэше")

    t0 = time.monotonic()
    r = client(factory, must_not_be_called).get(f"/BulkSub/{token}", headers={"User-Agent": "Happ/2.15"})
    assert r.status_code == 200 and time.monotonic() - t0 < 0.5
