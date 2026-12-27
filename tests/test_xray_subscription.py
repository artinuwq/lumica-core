import json
import os
import shutil
import subprocess
import tempfile

import pytest
from flask import Flask
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from lumica.api.routes.bulk import register_bulk_routes
from lumica.domain.models import Panel, PanelSecret, User, UserServerPriority, VpnAccount
from lumica.infra.db import Base
from lumica.services.bulk import SourceSnapshot, build_bulk
from lumica.services.bulk.service import get_or_create_token, refresh_user_bulk
from lumica.services.bulk.xray_config import XraySettings, build_xray_subscription, supports_flat_vless
from lumica.services.bulk.xray_outbound import vless_link_to_outbound

U = "11111111-1111-1111-1111-111111111111"
PBK = "upAlMOyNvFRqXSYDZ-uXnKleKU9k-5Lm8v8w2h9feR0"  # валидный публичный x25519
XRAY = os.environ.get("XRAY_BIN") or shutil.which("xray")
needs_xray = pytest.mark.skipif(not XRAY, reason="нет бинарника xray (задайте XRAY_BIN)")

VARIANTS = {
    "reality-tcp-vision": f"type=tcp&security=reality&pbk={PBK}&sid=ab&sni=x.com&fp=chrome&flow=xtls-rprx-vision&spx=%2F",
    "reality-raw": f"type=raw&security=reality&pbk={PBK}&sid=ab&sni=x.com",
    "reality-xhttp-extra": f"type=xhttp&security=reality&pbk={PBK}&sid=ab&sni=x.com&path=%2Fx&mode=auto"
                           "&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D",
    "reality-grpc-multi": f"type=grpc&security=reality&pbk={PBK}&sid=ab&sni=x.com&serviceName=svc&mode=multi",
    "tls-tcp": "type=tcp&security=tls&sni=t.com&alpn=h2%2Chttp%2F1.1&fp=firefox",
    "tls-tcp-http-header": "type=tcp&security=tls&sni=t.com&headerType=http&host=a.com&path=%2Fa",
    "tls-ws": "type=ws&security=tls&sni=t.com&path=%2Fws&host=t.com",
    "tls-grpc": "type=grpc&security=tls&sni=t.com&serviceName=g&authority=t.com",
    "tls-xhttp": "type=xhttp&security=tls&sni=t.com&path=%2Fx&host=t.com&mode=packet-up&alpn=h2",
    "tls-httpupgrade": "type=httpupgrade&security=tls&sni=t.com&path=%2Fh&host=t.com",
}


def link(host="a.example.com", query=VARIANTS["reality-tcp-vision"], name="n"):
    return f"vless://{U}@{host}:443?{query}#{name}"


# --- конвертер -------------------------------------------------------------------------------------

def test_reality_vision_fields():
    ob, note = vless_link_to_outbound(link(), "t")
    st = ob["streamSettings"]
    assert note == "" and st["network"] == "tcp" and st["security"] == "reality"
    assert st["realitySettings"] == {"publicKey": PBK, "shortId": "ab", "serverName": "x.com",
                                     "fingerprint": "chrome", "spiderX": "/"}
    user = ob["settings"]["vnext"][0]["users"][0]
    assert user == {"id": U, "encryption": "none", "flow": "xtls-rprx-vision"}


def test_xhttp_extra_and_grpc_and_ws_fields():
    x = vless_link_to_outbound(link(query=VARIANTS["reality-xhttp-extra"]), "t")[0]["streamSettings"]["xhttpSettings"]
    assert x == {"path": "/x", "mode": "auto", "extra": {"xPaddingBytes": "100-1000"}}
    g = vless_link_to_outbound(link(query=VARIANTS["reality-grpc-multi"]), "t")[0]["streamSettings"]["grpcSettings"]
    assert g == {"serviceName": "svc", "multiMode": True}
    w = vless_link_to_outbound(link(query=VARIANTS["tls-ws"]), "t")[0]["streamSettings"]
    assert w["wsSettings"] == {"path": "/ws", "headers": {"Host": "t.com"}} and w["tlsSettings"]["serverName"] == "t.com"


def test_tls_options_and_raw_alias():
    tls = vless_link_to_outbound(link(query=VARIANTS["tls-tcp"]), "t")[0]["streamSettings"]["tlsSettings"]
    assert tls == {"serverName": "t.com", "fingerprint": "firefox", "alpn": ["h2", "http/1.1"]}
    assert "allowInsecure" not in tls
    assert vless_link_to_outbound(link(query=VARIANTS["reality-raw"]), "t")[0]["streamSettings"]["network"] == "tcp"


def test_invalid_xhttp_extra_is_dropped_with_warning():
    ob, note = vless_link_to_outbound(link(query="type=xhttp&security=tls&sni=t.com&extra=%7Bbroken"), "t")
    assert ob["streamSettings"]["xhttpSettings"].get("extra") is None and "extra" in note


def test_core_rejected_combinations_are_skipped_not_emitted():
    ob, reason = vless_link_to_outbound(link(query="type=tcp&security=tls&sni=t.com&allowInsecure=1"), "t")
    assert ob is None and "allowInsecure" in reason
    ob, reason = vless_link_to_outbound(link(query="type=tcp&security=none"), "t")
    assert ob is None and "without TLS" in reason
    assert vless_link_to_outbound(link("10.0.0.5", "type=tcp&security=none"), "t")[0] is not None
    assert vless_link_to_outbound(link("127.0.0.1", "type=tcp&security=none"), "t")[0] is not None


@pytest.mark.parametrize("bad", [
    "trojan://pass@a.com:443#x", "vless://@a.com:443?type=tcp", f"vless://{U}@a.com?type=tcp",
    link(query="type=kcp"), link(query="type=h2&security=tls"), link(query="type=tcp&security=reality&sni=x.com"),
    "garbage",
])
def test_unsupported_or_broken_links_are_rejected_without_leaking(bad):
    ob, reason = vless_link_to_outbound(bad, "t")
    assert ob is None and U not in reason


# --- сборка подписки -------------------------------------------------------------------------------

def entries_for(*servers):
    sources = [SourceSnapshot(f"s{i}", pid, tuple(links)) for i, (pid, links) in enumerate(servers)]
    return build_bulk(sources, now=1).entries


def test_auto_config_follows_priority_plan():
    ents = entries_for(("p1", [link("a.example.com")]), ("p2", [link("b.example.com"), link("b2.example.com")]))
    sub = build_xray_subscription(ents, ["p2", "p1"])
    auto = sub.configs[0]
    assert auto["remarks"] == "🌐 Lumica Auto" and auto["meta"]["serverDescription"]
    assert [o["tag"] for o in auto["outbounds"] if o["tag"].startswith("srv-")] == ["srv-0-0", "srv-0-1", "srv-1-0"]
    bal = auto["routing"]["balancers"][0]
    assert bal["fallbackTag"] == "srv-0-0" and bal["selector"] == ["srv-"]
    costs = {c["match"]: c["value"] for c in bal["strategy"]["settings"]["costs"]}
    assert costs == {"^srv-0-": 1, "^srv-1-": 10000}
    assert [c["remarks"] for c in sub.configs[1:]] == ["n", "n", "n"] and len(sub.configs) == 4
    # ручные конфиги идут в порядке приоритета: сначала серверы p2
    hosts = [c["outbounds"][0]["settings"]["vnext"][0]["address"] for c in sub.configs[1:]]
    assert hosts == ["b.example.com", "b2.example.com", "a.example.com"]


def test_probe_settings_and_ports_and_observatory():
    sub = build_xray_subscription(entries_for(("p1", [link()])), ["p1"], XraySettings(interval="2s", sampling=1))
    auto = sub.configs[0]
    assert auto["burstObservatory"]["pingConfig"]["interval"] == "2s"
    assert auto["burstObservatory"]["pingConfig"]["sampling"] == 1 and auto["stats"] == {}
    assert {(i["protocol"], i["port"], i["listen"]) for i in auto["inbounds"]} == {("socks", 10808, "127.0.0.1"), ("http", 10809, "127.0.0.1")}
    assert any(o["tag"] == "direct" for o in auto["outbounds"])


def test_costs_are_capped_for_many_servers():
    ents = entries_for(*[(f"p{i}", [link(f"h{i}.example.com")]) for i in range(7)])
    costs = build_xray_subscription(ents, [f"p{i}" for i in range(7)]).configs[0]["routing"]["balancers"][0]["strategy"]["settings"]["costs"]
    assert [c["value"] for c in costs] == [1, 10**4, 10**8, 10**12, 10**16, 10**16, 10**16]


def test_unsupported_entries_are_skipped_and_reported_without_secrets():
    ents = entries_for(("p1", ["trojan://secretpass@t.example.com:443#t", link()]))
    sub = build_xray_subscription(ents, ["p1"])
    assert len(sub.configs) == 2 and sub.skipped == ["t: unsupported protocol: trojan"]   # имя подключения + причина
    assert "secretpass" not in json.dumps(sub.skipped)


def test_nothing_convertible_gives_empty_subscription():
    assert build_xray_subscription(entries_for(("p1", ["trojan://x@t.com:443#t"])), ["p1"]).configs == []


def test_unplanned_servers_follow_appearance_order():
    ents = entries_for(("p1", [link("a.example.com")]), ("p2", [link("b.example.com")]))
    auto = build_xray_subscription(ents, []).configs[0]
    assert auto["routing"]["balancers"][0]["fallbackTag"] == "srv-0-0"
    assert auto["outbounds"][0]["settings"]["vnext"][0]["address"] == "a.example.com"


# --- настоящий Xray принимает все варианты ----------------------------------------------------------

@needs_xray
@pytest.mark.parametrize("name", sorted(VARIANTS))
def test_real_xray_accepts_every_variant(name, tmp_path):
    ents = entries_for(("p1", [link(query=VARIANTS[name])]), ("p2", [link("b.example.com", VARIANTS["tls-ws"])]))
    sub = build_xray_subscription(ents, ["p1", "p2"])
    assert len(sub.configs) == 3
    for i, cfg in enumerate(sub.configs):
        path = tmp_path / f"c{i}.json"
        path.write_text(json.dumps(cfg))
        proc = subprocess.run([XRAY, "run", "-test", "-config", str(path)], capture_output=True, text=True, timeout=30)
        assert "Configuration OK" in proc.stdout + proc.stderr, (name, i, (proc.stdout + proc.stderr)[-400:])


# --- эндпоинты -------------------------------------------------------------------------------------

@pytest.fixture()
def factory():
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


def _seed(factory):
    with factory() as db:
        db.add(User(id=1))
        db.add(PanelSecret(id="sec", provider="xui", auth_type="token", ciphertext="x"))
        for pid in ("p1", "p2"):
            db.add(Panel(id=pid, name=pid, provider="xui", base_url=f"https://{pid}.example.com",
                         auth_type="token", auth_secret_ref="sec"))
            db.add(VpnAccount(user_id=1, protocol="vless", identifier=f"u{pid}", status="active",
                              meta_json={"panel_id": pid, "sub_id": f"sub{pid}"}))
        db.add(UserServerPriority(user_id=1, panel_id="p2", position=0))
        db.add(UserServerPriority(user_id=1, panel_id="p1", position=1))
        db.commit()
        data = {"subp1": [link("a.example.com")], "subp2": [link("b.example.com", VARIANTS["tls-ws"])]}

        def fetch(url):
            return next((list(v) for k, v in data.items() if f"/{k}" in url), None)

        refresh_user_bulk(db, 1, fetch=fetch)
        token = get_or_create_token(db, 1)
        db.commit()
    return token, fetch


def _client(factory, fetch, active=True):
    app = Flask(__name__)
    register_bulk_routes(app, {"SessionLocal": factory, "_auth_context": lambda **kw: ({"user_id": 1}, None),
                               "_active_subscription": lambda db, uid: object() if active else None, "bulk_fetch": fetch})
    return app.test_client()


def test_xray_endpoints_serve_json_array_with_auto_first(factory):
    token, fetch = _seed(factory)
    c = _client(factory, fetch)
    for url in (f"/sub/bulk/{token}/xray", f"/BulkSub/{token}?format=xray", f"/BulkSub/{token}?format=xray-json"):
        r = c.get(url)
        data = r.get_json()
        assert r.status_code == 200 and r.mimetype == "application/json" and r.headers["X-Lumica-Plan-Version"]
        assert data[0]["remarks"] == "🌐 Lumica Auto" and len(data) == 3
        assert data[1]["outbounds"][0]["settings"]["vnext"][0]["address"] == "b.example.com"
    classic = c.get(f"/BulkSub/{token}")
    assert classic.mimetype == "text/plain"   # формат по умолчанию - обычный список


def test_xray_endpoint_hides_unknown_and_inactive(factory):
    token, fetch = _seed(factory)
    assert _client(factory, fetch).get("/BulkSub/nope?format=xray").status_code == 404
    assert _client(factory, fetch, active=False).get(f"/BulkSub/{token}?format=xray").status_code == 404


def test_info_exposes_xray_url(factory):
    token, fetch = _seed(factory)
    info = _client(factory, fetch).get("/api/vpn/bulk").get_json()
    assert info["url"].endswith(f"/BulkSub/{token}") and info["xray_url"].endswith(f"/BulkSub/{token}?format=xray")


@pytest.mark.parametrize("agent, flat", [
    ("Happ/3.7.0/ios/1", True),
    ("Happ/6.5.0/iOS", True),
    ("Happ/3.7.0/Android/1", False),
    ("Happ/3.20.2/Android/1", True),
    ("Happ/2.9.0/Windows/1", False),
    ("INCY/4.0.7/android Dalvik/2.1.0", True),
    ("INCY/3.7.0/android Dalvik/2.1.0", False),
    ("INCY/3.9.12/windows", False),
    ("Happ/9.0.0", False),
    ("v2rayNG/1.0", False),
    ("", False),
])
def test_flat_vless_only_for_known_new_cores(agent, flat):
    assert supports_flat_vless(agent) is flat
