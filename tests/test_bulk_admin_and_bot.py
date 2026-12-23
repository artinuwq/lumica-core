"""Мульти-подписка: сообщение пользователю в боте и ссылка для администратора."""

import json
import re
import subprocess
import sys
import textwrap
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from lumica.bot import menus
from lumica.domain.models import Group, Subscription, User, VpnAccount
from lumica.infra.db import Base
from lumica.services.bulk.links import bulk_urls, public_base_url
from lumica.services.bulk.service import find_user_by_token, rotate_token

ROOT = Path(__file__).resolve().parents[1]
URL_RE = re.compile(r"https://[^\s<]+/BulkSub/([A-Za-z0-9]{12})(\?format=xray)?")


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in ("PUBLIC_BASE_URL", "WEBAPP_URL"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture()
def factory():
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


def _client(db, *, status="active", until=datetime(2030, 1, 1), with_account=True, tg="10", name="Client"):
    user = User(telegram_id=tg, name=name)
    db.add(user)
    db.flush()
    db.add(Subscription(user_id=user.id, status=status, access_until=until, price_amount=Decimal("500")))
    if with_account:
        db.add(VpnAccount(user_id=user.id, protocol="vless", status="active",
                          meta_json={"panel_id": "p1", "sub_id": f"s{tg}"}))
    db.commit()
    return user


def _multi(texts):
    return [t[t.index("🔗 Мульти-подписка"):] for t in texts if "🔗 Мульти-подписка" in t]


# --- адреса ----------------------------------------------------------------------------------------

def test_public_base_url_priority(monkeypatch):
    assert public_base_url("https://req.example/") == "https://req.example"
    monkeypatch.setenv("WEBAPP_URL", "https://app.example/")
    assert public_base_url("https://req.example") == "https://app.example"
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://pub.example/")
    assert public_base_url("https://req.example") == "https://pub.example"
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://example.com")   # заглушка игнорируется
    assert public_base_url("") == "https://app.example"
    assert bulk_urls("abc", "https://x.example/") == (
        "https://x.example/BulkSub/abc", "https://x.example/BulkSub/abc?format=xray")


# --- бот -------------------------------------------------------------------------------------------

def test_user_gets_one_multi_subscription_link_without_xray_suffix(factory, monkeypatch):
    monkeypatch.setenv("WEBAPP_URL", "https://lumica.test/")
    with factory() as db:
        user = _client(db)
        texts = menus.collect_subscription_messages(db, user)
        db.commit()
        multi = _multi(texts)
        assert len(multi) == 1
        found = URL_RE.findall(multi[0].split("</blockquote>")[0])
        assert len(found) == 1 and found[0][1] == ""                # одна ссылка, без /xray и ?format=
        assert "xray" not in multi[0].lower().split("<code>")[1]
        assert "<code>https://lumica.test/BulkSub/" in multi[0]
        assert find_user_by_token(db, found[0][0]) == user.id      # токен сохранён и открывает именно этого клиента


def test_link_is_stable_between_requests_and_changes_after_rotation(factory, monkeypatch):
    monkeypatch.setenv("WEBAPP_URL", "https://lumica.test")
    with factory() as db:
        user = _client(db)
        first = URL_RE.search(_multi(menus.collect_subscription_messages(db, user))[0]).group(1)
        db.commit()
        again = URL_RE.search(_multi(menus.collect_subscription_messages(db, user))[0]).group(1)
        assert first == again
        rotate_token(db, user.id)
        db.commit()
        after = URL_RE.search(_multi(menus.collect_subscription_messages(db, user))[0]).group(1)
        assert after != first and find_user_by_token(db, first) is None


@pytest.mark.parametrize("kwargs", [
    {"status": "expired"},
    {"status": "frozen"},
    {"until": datetime.now() - timedelta(days=1)},
    {"with_account": False},
])
def test_no_multi_message_when_link_would_not_work(factory, kwargs):
    with factory() as db:
        user = _client(db, **kwargs)
        assert _multi(menus.collect_subscription_messages(db, user)) == []
        assert db.query(menus.get_or_create_token.__globals__["BulkLink"]).count() == 0   # токены зря не создаются


def test_lifetime_subscription_gets_multi_message(factory):
    with factory() as db:
        user = _client(db, status="lifetime", until=None)
        assert len(_multi(menus.collect_subscription_messages(db, user))) == 1


def test_group_admin_sees_member_multi_message(factory):
    with factory() as db:
        admin = _client(db, tg="1", name="Owner")
        kid = _client(db, tg="2", name="Kid")
        group = Group(name="G", admin_user_id=admin.id)
        db.add(group)
        db.flush()
        admin.group_id = kid.group_id = group.id
        db.commit()
        multi = _multi(menus.collect_subscription_messages(db, admin))
        assert len(multi) == 2 and any(t.startswith("Подписка участника группы\n👤 Kid") and "🔗" in t for t in menus.collect_subscription_messages(db, admin))
        assert len({URL_RE.search(m).group(1) for m in multi}) == 2    # у каждого свой токен
        assert len(_multi(menus.collect_subscription_messages(db, kid))) == 1


def test_message_is_html_safe_and_starts_with_title(factory):
    with factory() as db:
        user = _client(db, name="<b>x</b>")
        texts = menus.collect_subscription_messages(db, user)
    assert texts[0].startswith("Ваша подписка") and "<b>x</b>" not in "".join(texts)


# --- админка: настоящее приложение, реальная проверка роли -------------------------------------------

SCRIPT = textwrap.dedent(
    """
    import json, os, sys, tempfile
    tmp = tempfile.mkdtemp()
    os.environ.update(DATABASE_URL=f"sqlite:///{tmp}/t.db", MIGRATE_ON_START="0",
                      ENABLE_BACKGROUND_JOBS="false", ENV="prod", PUBLIC_BASE_URL="https://lumica.test")
    sys.path.insert(0, "src")
    from datetime import datetime, timedelta, timezone
    from lumica.api import create_app
    from lumica.api.app import _token_hash
    from lumica.domain.models import (AuthSession, BulkSourceCache, Panel, PanelSecret, Subscription, User,
                                       UserServerPriority, VpnAccount)
    from lumica.infra.db import SessionLocal
    from lumica.services.bulk.service import source_key
    app = create_app()
    app.before_request_funcs[None] = []

    def link(host):
        return f"vless://11111111-1111-1111-1111-111111111111@{host}:443?type=tcp&security=tls&sni={host}#{host}"

    with SessionLocal() as db:
        admin = User(telegram_id="1", name="Admin", role="admin")
        client = User(telegram_id="2", name="Client")
        db.add_all([admin, client]); db.flush()
        now = datetime.now(timezone.utc)
        for uid, tok in ((admin.id, "admintok"), (client.id, "usertok")):
            db.add(AuthSession(user_id=uid, session_token=_token_hash(tok), expires_at=now + timedelta(days=1), init_data="{}"))
        db.add(Subscription(user_id=client.id, status="active", access_until=datetime(2030, 10, 18), price_amount=500))
        db.add(PanelSecret(id="sec", provider="xui", auth_type="token", ciphertext="x"))
        for n, pid in enumerate(("p1", "p2")):
            db.add(Panel(id=pid, name=pid, provider="xui", base_url=f"https://{pid}.invalid", auth_type="token", auth_secret_ref="sec"))
            db.add(VpnAccount(user_id=client.id, protocol="vless", identifier=f"c-{pid}", status="active",
                              meta_json={"panel_id": pid, "sub_id": f"sub{pid}"}))
            db.add(BulkSourceCache(user_id=client.id, source_key=source_key(pid, f"sub{pid}"), server_id=pid,
                                   links=[link(f"{pid}.example.com"), "trojan://x@t.example.com:443#t"] if pid == "p2" else [link(f"{pid}.example.com")],
                                   fetched_at=now, failures=0))
        db.add(UserServerPriority(user_id=client.id, panel_id="p2", position=0))
        db.add(UserServerPriority(user_id=client.id, panel_id="p1", position=1))
        db.commit(); cid = client.id

    def get(tok, path, method="get"):
        c = app.test_client(); c.set_cookie("session", tok)
        return getattr(c, method)(path)

    out = {}
    r = get("admintok", f"/api/admin/users/{cid}/bulk"); j = r.get_json()
    out["admin_status"] = r.status_code
    out["url"] = j["url"]; out["xray_url"] = j["xray_url"]; out["active"] = j["active"]
    out["roles"] = [(s["server_id"], s["role"]) for s in j["servers"]]
    out["skipped"] = j["xray_skipped"]
    out["leak"] = "11111111-1111" in json.dumps(j)
    out["same_again"] = get("admintok", f"/api/admin/users/{cid}/bulk").get_json()["url"] == j["url"]
    out["user_forbidden"] = get("usertok", f"/api/admin/users/{cid}/bulk").status_code
    out["anon"] = app.test_client().get(f"/api/admin/users/{cid}/bulk").status_code
    out["missing"] = get("admintok", "/api/admin/users/9999/bulk").status_code
    out["user_rotate_forbidden"] = get("usertok", f"/api/admin/users/{cid}/bulk/rotate", "post").status_code
    token = j["url"].rsplit("/", 1)[1]
    out["public_before"] = app.test_client().get(f"/BulkSub/{token}").status_code
    rot = get("admintok", f"/api/admin/users/{cid}/bulk/rotate", "post")
    out["rotate_status"] = rot.status_code; out["new_url"] = rot.get_json()["url"]
    out["public_old_after"] = app.test_client().get(f"/BulkSub/{token}").status_code
    out["public_new_after"] = app.test_client().get("/BulkSub/" + out["new_url"].rsplit("/", 1)[1]).status_code
    print(json.dumps(out))
    """
)


def test_admin_endpoints_on_real_app():
    proc = subprocess.run([sys.executable, "-c", SCRIPT], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr[-2000:]
    out = json.loads(proc.stdout.strip().splitlines()[-1])
    assert out["admin_status"] == 200 and out["active"] is True
    assert re.fullmatch(r"https://lumica\.test/BulkSub/[A-Za-z0-9]{12}", out["url"])
    assert out["xray_url"] == out["url"] + "?format=xray"
    assert out["roles"] == [["p2", "primary"], ["p2", "primary"], ["p1", "fallback"]]
    assert out["skipped"] == ["p2 • t: unsupported protocol: trojan"] and out["leak"] is False
    assert out["same_again"] is True
    assert out["user_forbidden"] == 403 and out["anon"] in (401, 403) and out["user_rotate_forbidden"] == 403
    assert out["missing"] == 404
    assert out["public_before"] == 200 and out["rotate_status"] == 200
    assert out["new_url"] != out["url"] and out["public_old_after"] == 404 and out["public_new_after"] == 200
