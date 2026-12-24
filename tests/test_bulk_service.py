from datetime import datetime, timedelta, timezone

import pytest
from flask import Flask
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from lumica.api.routes.bulk import register_bulk_routes
from lumica.domain.models import BulkSourceCache, Panel, PanelSecret, User, VpnAccount
from lumica.infra.db import Base
from lumica.jobs.bulk_refresh import run_bulk_refresh
from lumica.services.bulk import parse_subscription_payload
from lumica.services.bulk.service import (
    TOKEN_ALPHABET,
    find_user_by_token,
    get_or_create_token,
    refresh_user_bulk,
    rotate_token,
)

UA = "11111111-1111-1111-1111-111111111111"
UB = "22222222-2222-2222-2222-222222222222"


def link(uuid, host, name="n"):
    return f"vless://{uuid}@{host}:443?type=tcp&security=reality&sni=x.com&pbk=PK&sid=ab#{name}"


@pytest.fixture()
def factory():
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


def _user(db, uid, panels):
    db.add(User(id=uid))
    for pid, sub_id in panels:
        if not db.get(PanelSecret, f"sec-{pid}"):
            db.add(PanelSecret(id=f"sec-{pid}", provider="xui", auth_type="token", ciphertext="x"))
        if not db.get(Panel, pid):
            db.add(Panel(id=pid, name=pid, provider="xui", base_url=f"https://{pid}.example.com:2053",
                         auth_type="token", auth_secret_ref=f"sec-{pid}"))
        db.add(VpnAccount(user_id=uid, protocol="vless", identifier=f"u{uid}-{pid}", status="active",
                          meta_json={"panel_id": pid, "sub_id": sub_id}))
    db.commit()


class FakeNet:
    """sub_id -> ссылки; None = источник недоступен."""

    def __init__(self, data):
        self.data = data
        self.calls = 0

    def __call__(self, url):
        self.calls += 1
        for sub_id, links in self.data.items():
            if f"/{sub_id}" in url:
                return None if links is None else list(links)
        return None


def test_refresh_merges_sources_of_one_user(factory):
    with factory() as db:
        _user(db, 1, [("p1", "subA"), ("p2", "subB")])
        net = FakeNet({"subA": [link(UA, "a.example.com")], "subB": [link(UB, "b.example.com")]})
        res = refresh_user_bulk(db, 1, fetch=net)
        db.commit()
        assert [e.host for e in res.entries] == ["a.example.com", "b.example.com"]
        assert {e.server_id for e in res.entries} == {"p1", "p2"}
        assert db.query(BulkSourceCache).count() == 2


def test_failed_source_keeps_previous_servers_and_marks_stale(factory):
    with factory() as db:
        _user(db, 1, [("p1", "subA"), ("p2", "subB")])
        refresh_user_bulk(db, 1, fetch=FakeNet({"subA": [link(UA, "a.example.com")], "subB": [link(UB, "b.example.com")]}))
        db.commit()
        res = refresh_user_bulk(db, 1, fetch=FakeNet({"subA": [link(UA, "a.example.com")], "subB": None}))
        db.commit()
        assert [e.host for e in res.entries] == ["a.example.com", "b.example.com"]
        assert [e.stale for e in res.entries] == [False, True]
        assert db.query(BulkSourceCache).filter_by(failures=1).count() == 1


def test_stale_source_dropped_after_ttl(factory):
    with factory() as db:
        _user(db, 1, [("p1", "subA")])
        refresh_user_bulk(db, 1, fetch=FakeNet({"subA": [link(UA, "a.example.com")]}))
        db.commit()
        old = datetime.now(timezone.utc) - timedelta(days=2)
        db.query(BulkSourceCache).update({"fetched_at": old})
        db.commit()
        res = refresh_user_bulk(db, 1, fetch=FakeNet({"subA": None}))
        db.commit()
        assert res.entries == [] and db.query(BulkSourceCache).count() == 0


def test_removed_account_removes_its_source(factory):
    with factory() as db:
        _user(db, 1, [("p1", "subA"), ("p2", "subB")])
        net = FakeNet({"subA": [link(UA, "a.example.com")], "subB": [link(UB, "b.example.com")]})
        refresh_user_bulk(db, 1, fetch=net)
        db.query(VpnAccount).filter(VpnAccount.identifier == "u1-p2").update({"status": "disabled"})
        db.commit()
        res = refresh_user_bulk(db, 1, fetch=net)
        db.commit()
        assert [e.host for e in res.entries] == ["a.example.com"]


def test_users_are_isolated(factory):
    with factory() as db:
        _user(db, 1, [("p1", "subA")])
        _user(db, 2, [("p1", "subC")])
        net = FakeNet({"subA": [link(UA, "a.example.com")], "subC": [link(UB, "c.example.com")]})
        r1 = refresh_user_bulk(db, 1, fetch=net)
        r2 = refresh_user_bulk(db, 2, fetch=net)
        db.commit()
        assert [e.host for e in r1.entries] == ["a.example.com"]
        assert [e.host for e in r2.entries] == ["c.example.com"]
        assert db.query(BulkSourceCache).filter_by(user_id=1).count() == 1


def test_job_continues_after_user_failure(factory):
    with factory() as db:
        _user(db, 1, [("p1", "subA")])
        _user(db, 2, [("p1", "subC")])

    def fetch(url):
        if "subA" in url:
            raise RuntimeError("boom")
        return [link(UB, "c.example.com")]

    assert run_bulk_refresh(session_factory=factory, fetch=fetch) == 1
    with factory() as db:
        assert db.query(BulkSourceCache).filter_by(user_id=2).count() == 1


def test_token_lifecycle(factory):
    with factory() as db:
        _user(db, 1, [("p1", "subA")])
        t1 = get_or_create_token(db, 1)
        assert get_or_create_token(db, 1) == t1 and len(t1) == 12 and set(t1) <= set(TOKEN_ALPHABET)
        assert find_user_by_token(db, t1) == 1
        t2 = rotate_token(db, 1)
        assert t2 != t1 and find_user_by_token(db, t1) is None and find_user_by_token(db, t2) == 1
        assert find_user_by_token(db, "nope") is None and find_user_by_token(db, "x" * 100) is None


def _app(factory, active=True, fetch=None):
    app = Flask(__name__)
    deps = {
        "SessionLocal": factory,
        "_auth_context": lambda **kw: ({"user_id": 1}, None),
        "_active_subscription": lambda db, uid: object() if active else None,
        "bulk_fetch": fetch,
    }
    register_bulk_routes(app, deps)
    return app.test_client()


def test_public_endpoint_serves_classic_base64_with_headers(factory):
    with factory() as db:
        _user(db, 1, [("p1", "subA"), ("p2", "subB")])
        token = get_or_create_token(db, 1)
        db.commit()
    client = _app(factory, fetch=FakeNet({"subA": [link(UA, "a.example.com")], "subB": [link(UB, "b.example.com")]}))
    r = client.get(f"/BulkSub/{token}")
    assert r.status_code == 200 and r.mimetype == "text/plain"
    assert r.headers["profile-update-interval"] == "6" and r.headers["Cache-Control"] == "no-store"
    assert [l.split("@")[1].split(":")[0] for l in parse_subscription_payload(r.get_data(as_text=True))] == [
        "a.example.com", "b.example.com"]


def test_public_endpoint_hides_unknown_revoked_and_inactive(factory):
    with factory() as db:
        _user(db, 1, [("p1", "subA")])
        token = get_or_create_token(db, 1)
        db.commit()
    net = FakeNet({"subA": [link(UA, "a.example.com")]})
    assert _app(factory, fetch=net).get("/BulkSub/unknown").status_code == 404
    assert _app(factory, active=False, fetch=net).get(f"/BulkSub/{token}").status_code == 404
    with factory() as db:
        rotate_token(db, 1)
        db.commit()
    assert _app(factory, fetch=net).get(f"/BulkSub/{token}").status_code == 404


def test_served_from_cache_without_network(factory):
    with factory() as db:
        _user(db, 1, [("p1", "subA")])
        refresh_user_bulk(db, 1, fetch=FakeNet({"subA": [link(UA, "a.example.com")]}))
        token = get_or_create_token(db, 1)
        db.commit()
    net = FakeNet({"subA": None})
    r = _app(factory, fetch=net).get(f"/BulkSub/{token}")
    assert r.status_code == 200 and net.calls == 0 and r.get_data(as_text=True)


def test_info_endpoint_has_no_credentials_and_rotate_changes_url(factory):
    with factory() as db:
        _user(db, 1, [("p1", "subA")])
        db.commit()
    client = _app(factory, fetch=FakeNet({"subA": [link(UA, "a.example.com", "Main")]}))
    info = client.get("/api/vpn/bulk").get_json()
    assert info["ok"] and info["count"] == 1 and info["servers"][0]["host"] == "a.example.com"
    assert UA not in str(info) and "pbk" not in str(info)
    new = client.post("/api/vpn/bulk/rotate").get_json()
    assert new["url"] != info["url"]


def test_profile_title_header_is_base64_utf8():
    import base64

    from lumica.api.routes.bulk import PROFILE_TITLE_HEADER

    assert PROFILE_TITLE_HEADER.startswith("base64:")
    assert base64.b64decode(PROFILE_TITLE_HEADER[7:]).decode("utf-8") == "♾️ Lumica Multi"
