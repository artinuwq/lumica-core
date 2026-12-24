"""Имена в мульти-подписке: «🇩🇪 Германия • alho» (флаг + название • имя подключения)."""

import json
from urllib.parse import unquote, urlsplit

import pytest
from flask import Flask
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from lumica.api.routes.bulk import register_bulk_routes
from lumica.domain.models import Panel, PanelInbound, PanelSecret, Region, Subscription, User, VpnAccount
from lumica.infra.db import Base
from lumica.services import subscription_links
from lumica.services.bulk import SourceSnapshot, build_bulk, parse_subscription_payload
from lumica.services.bulk.naming import (
    clean_display_name, flag_emoji, friendly_name, name_entries, server_title, strip_client_name,
)
from lumica.services.bulk.service import get_or_create_token
from lumica.services.bulk.xray_config import build_xray_subscription, describe_outbound

U = "11111111-1111-1111-1111-111111111111"
U2 = "22222222-2222-2222-2222-222222222222"
EMAIL = "eyesero-[main]"
XHTTP = "type=xhttp&security=reality&pbk=upAlMOyNvFRqXSYDZ-uXnKleKU9k-5Lm8v8w2h9feR0&sid=ab&sni=x.com&path=%2F&mode=auto"


def link(port=443, uuid=U, fragment="eyesero - [main]-alho", query=XHTTP, host="h.example.com"):
    return f"vless://{uuid}@{host}:{port}?{query}#{fragment}"


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for name in ("PANEL_PUBLIC_BASE_URL", "PANEL_SUBSCRIPTION_BASE_URL", "PANEL_BASE_URL", "PUBLIC_BASE_URL",
                 "WEBAPP_URL", "BULK_XRAY_USER_AGENTS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(subscription_links, "probe_url", lambda url, timeout=0: True)


@pytest.fixture()
def factory():
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


def seed_panel(db, pid="p1", region="de", region_name="Германия", panel_name="DE-1 Frankfurt"):
    if not db.get(PanelSecret, "sec"):
        db.add(PanelSecret(id="sec", provider="3xui", auth_type="token", ciphertext="x"))
    reg = None
    if region_name:
        reg = db.query(Region).filter(Region.code == region).first() or Region(code=region, name=region_name)
        db.add(reg)
        db.flush()
    db.add(Panel(id=pid, name=panel_name, provider="3xui", base_url="https://h.example:44234/x/panel/api",
                 auth_type="token", auth_secret_ref="sec", region=region, region_id=reg.id if reg else None))
    db.commit()


def seed_inbound(db, pid="p1", ext="1", port=443, remark="alho", display=None, clients=((U, EMAIL),)):
    row = PanelInbound(panel_id=pid, external_inbound_id=ext, protocol="vless", port=port, remark=remark,
                       display_name=display, enabled=1, show_in_app=1,
                       settings={"clients": [{"id": i, "email": e} for i, e in clients]})
    db.add(row)
    db.commit()
    return row


def entries(*links, server="p1"):
    return build_bulk([SourceSnapshot("s", server, tuple(links))], now=1).entries


# --- кирпичики ---------------------------------------------------------------------------------------

def test_flag_and_format():
    assert flag_emoji("de") == "🇩🇪" and flag_emoji("UK") == "🇬🇧" and flag_emoji("") == "" and flag_emoji("xyz") == ""
    assert friendly_name("🇩🇪 Германия", "alho") == "🇩🇪 Германия • alho"
    assert friendly_name("🇩🇪 Германия", "") == "🇩🇪 Германия" and friendly_name("", "alho") == "alho"


def test_client_name_is_stripped_with_any_separator():
    assert strip_client_name("eyesero - [main]-alho", [EMAIL]) == "alho"          # пример из задачи
    assert strip_client_name("eyesero.[main].wi-fi", [EMAIL]) == "wi-fi"           # точки вместо тире
    assert strip_client_name("alho-eyesero-[main]", [EMAIL]) == "alho"             # имя клиента в конце
    assert strip_client_name("something else", [EMAIL]) == "something else"
    assert strip_client_name("alho", []) == "alho"


def test_display_name_cleanup():
    assert clean_display_name("  Wi-Fi   дом  ") == "Wi-Fi дом" and clean_display_name("   ") is None
    assert len(clean_display_name("x" * 100)) == 64


# --- имя из панели -----------------------------------------------------------------------------------

def test_name_is_flag_region_bullet_inbound_remark(factory):
    with factory() as db:
        seed_panel(db)
        seed_inbound(db)
        named = name_entries(db, entries(link()))
    assert named[0].name == "🇩🇪 Германия • alho"
    assert unquote(urlsplit(named[0].link).fragment) == "🇩🇪 Германия • alho"
    assert "pbk=" in named[0].link and U in named[0].link                       # остальное в ссылке не тронуто


def test_admin_display_name_wins_over_remark(factory):
    with factory() as db:
        seed_panel(db)
        seed_inbound(db, display="Мобильная сеть")
        assert name_entries(db, entries(link()))[0].name == "🇩🇪 Германия • Мобильная сеть"


def test_falls_back_to_panel_name_and_to_stripped_link_name(factory):
    with factory() as db:
        seed_panel(db, region="nl", region_name=None, panel_name="NL-2")        # региона в справочнике нет
        db.add(PanelInbound(panel_id="p1", external_inbound_id="9", protocol="vless", port=8443, remark="x",
                            enabled=1, show_in_app=1, settings={"clients": [{"id": U, "email": EMAIL}]}))
        db.commit()
        # подключение на панели не нашли (другой порт) - имя берём из ссылки без имени клиента
        named = name_entries(db, entries(link(port=9999)))
    assert named[0].name == "🇳🇱 NL-2 • alho"


def test_same_port_inbounds_are_told_apart_by_client_id(factory):
    with factory() as db:
        seed_panel(db)
        seed_inbound(db, ext="1", port=443, remark="alho", clients=((U, EMAIL),))
        seed_inbound(db, ext="2", port=443, remark="wi-fi", clients=((U2, "other"),))
        names = [e.name for e in name_entries(db, entries(link(uuid=U), link(uuid=U2, host="h2.example.com")))]
    assert names == ["🇩🇪 Германия • alho", "🇩🇪 Германия • wi-fi"]


def test_unknown_panel_keeps_original_entry(factory):
    with factory() as db:
        ents = entries(link(), server="ghost")
        assert name_entries(db, ents) == ents


def test_server_title_uses_region_over_panel_name(factory):
    with factory() as db:
        seed_panel(db)
        assert server_title(db.get(Panel, "p1"), db.query(Region).first()) == "🇩🇪 Германия"
        assert server_title(db.get(Panel, "p1"), None) == "🇩🇪 DE-1 Frankfurt"


# --- что видит приложение -------------------------------------------------------------------------------

def _client(factory):
    app = Flask(__name__)
    register_bulk_routes(app, {"SessionLocal": factory, "_auth_context": lambda **kw: ({"user_id": 1}, None),
                               "_active_subscription": lambda db, uid: object(),
                               "bulk_fetch": lambda url: [link(), link(port=8443, uuid=U2, fragment="eyesero - [main]-wi-fi")],
                               "panel_registry": None})
    return app.test_client()


def _prepare(factory):
    with factory() as db:
        seed_panel(db)
        seed_inbound(db, ext="1", port=443, remark="alho", clients=((U, EMAIL),))
        seed_inbound(db, ext="2", port=8443, remark="wi-fi", clients=((U2, EMAIL),))
        db.add(User(id=1, telegram_id="1", name="U"))
        db.add(Subscription(user_id=1, status="active"))
        db.add(VpnAccount(user_id=1, protocol="vless", identifier="c", status="active",
                          meta_json={"panel_id": "p1", "sub_id": "sid"}))
        token = get_or_create_token(db, 1)
        db.commit()
    return token


def test_classic_list_and_incy_json_show_the_same_friendly_names(factory):
    token = _prepare(factory)
    c = _client(factory)
    classic = parse_subscription_payload(c.get(f"/BulkSub/{token}", headers={"User-Agent": "v2rayN"}).get_data(as_text=True))
    assert [unquote(urlsplit(x).fragment) for x in classic] == ["🇩🇪 Германия • alho", "🇩🇪 Германия • wi-fi"]
    data = c.get(f"/BulkSub/{token}", headers={"User-Agent": "Incy/1"}).get_json()
    assert [cfg["remarks"] for cfg in data] == ["🌐 Lumica Auto", "🇩🇪 Германия • alho", "🇩🇪 Германия • wi-fi"]
    assert data[0]["meta"]["serverDescription"] == "Автоматический выбор"
    assert [cfg["meta"]["serverDescription"] for cfg in data[1:]] == ["vless xhttp reality", "vless xhttp reality"]
    assert all(cfg["meta"]["serverDescription"] != cfg["remarks"] for cfg in data)      # описание не дублирует имя


def test_describe_outbound_variants():
    ents = entries(link(query="type=grpc&security=tls&sni=t.com&serviceName=s"), link(port=8443, query="type=tcp&security=reality&pbk=upAlMOyNvFRqXSYDZ-uXnKleKU9k-5Lm8v8w2h9feR0&sid=ab&sni=x.com"))
    cfgs = build_xray_subscription(ents, ["p1"]).configs
    assert [c["meta"]["serverDescription"] for c in cfgs[1:]] == ["vless grpc tls", "vless tcp reality"]
    assert describe_outbound({"protocol": "vless", "streamSettings": {"network": "tcp", "security": "none"}}) == "vless tcp"


# --- админка -----------------------------------------------------------------------------------------

def test_admin_sets_and_clears_display_name_and_sees_preview(factory):
    with factory() as db:
        seed_panel(db)
        row = seed_inbound(db)
        rid = row.id
    c = _client(factory)
    r = c.post(f"/api/admin/inbounds/{rid}/display-name", json={"display_name": "  Wi-Fi   дом "}).get_json()
    assert r["ok"] and r["display_name"] == "Wi-Fi дом" and r["public_name"] == "🇩🇪 Германия • Wi-Fi дом"
    with factory() as db:
        assert db.get(PanelInbound, rid).display_name == "Wi-Fi дом"
    cleared = c.post(f"/api/admin/inbounds/{rid}/display-name", json={"display_name": ""}).get_json()
    assert cleared["display_name"] is None and cleared["public_name"] == "🇩🇪 Германия • alho"
    assert c.post(f"/api/admin/inbounds/{rid}/display-name", json={"display_name": "x" * 65}).status_code == 400
    assert c.post("/api/admin/inbounds/9999/display-name", json={"display_name": "a"}).status_code == 404


# --- настоящее приложение: роль админа и список подключений -------------------------------------------------

import subprocess
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = textwrap.dedent(
    """
    import json, os, sys, tempfile
    tmp = tempfile.mkdtemp()
    os.environ.update(DATABASE_URL=f"sqlite:///{tmp}/t.db", MIGRATE_ON_START="0",
                      ENABLE_BACKGROUND_JOBS="false", ENV="prod")
    sys.path.insert(0, "src")
    from datetime import datetime, timedelta, timezone
    from lumica.api import create_app
    from lumica.api.app import _token_hash
    from lumica.domain.models import AuthSession, Panel, PanelInbound, PanelSecret, Region, User
    from lumica.infra.db import SessionLocal
    app = create_app()
    app.before_request_funcs[None] = []
    with SessionLocal() as db:
        admin = User(telegram_id="1", name="Admin", role="admin")
        user = User(telegram_id="2", name="User")
        db.add_all([admin, user]); db.flush()
        now = datetime.now(timezone.utc)
        for uid, tok in ((admin.id, "admintok"), (user.id, "usertok")):
            db.add(AuthSession(user_id=uid, session_token=_token_hash(tok), expires_at=now + timedelta(days=1), init_data="{}"))
        db.add(PanelSecret(id="sec", provider="3xui", auth_type="token", ciphertext="x"))
        region = Region(code="de", name="Германия"); db.add(region); db.flush()
        db.add(Panel(id="p1", name="DE-1", provider="3xui", base_url="https://h.example:2053", auth_type="token",
                     auth_secret_ref="sec", region="de", region_id=region.id))
        row = PanelInbound(panel_id="p1", external_inbound_id="1", protocol="vless", port=443, remark="alho",
                           enabled=1, show_in_app=1, settings={})
        db.add(row); db.commit(); rid = row.id

    def call(tok, method, path, body=None):
        c = app.test_client(); c.set_cookie("session", tok)
        return getattr(c, method)(path, json=body)

    out = {
        "user_forbidden": call("usertok", "post", f"/api/admin/inbounds/{rid}/display-name", {"display_name": "x"}).status_code,
        "set": call("admintok", "post", f"/api/admin/inbounds/{rid}/display-name", {"display_name": "Wi-Fi"}).get_json(),
    }
    listing = call("admintok", "get", "/api/admin/inbounds").get_json()["inbounds"][0]
    out["list"] = {"display_name": listing["display_name"], "public_name": listing["public_name"]}
    print(json.dumps(out, ensure_ascii=False))
    """
)


def test_real_app_admin_only_and_listing_has_public_name():
    proc = subprocess.run([sys.executable, "-c", SCRIPT], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr[-2000:]
    out = json.loads(proc.stdout.strip().splitlines()[-1])
    assert out["user_forbidden"] == 403
    assert out["set"]["public_name"] == "🇩🇪 Германия • Wi-Fi"
    assert out["list"] == {"display_name": "Wi-Fi", "public_name": "🇩🇪 Германия • Wi-Fi"}
