"""Этап 4: порядок серверов Lumica доходит до клиента (Bulk и /api/vpn/config)."""

import json
import subprocess
import sys
import textwrap
from pathlib import Path

from lumica.services.bulk import SourceSnapshot, apply_priority, build_bulk
from lumica.services.distribution.service import PriorityPlan, annotate_connections, plan_version

ROOT = Path(__file__).resolve().parents[1]
UA, UB, UC = ("%s" * 8 % ((c,) * 8) + "-0000-0000-0000-000000000000" for c in "abc")


def vless(uuid, host):
    return f"vless://{uuid}@{host}:443?type=tcp&security=reality&sni=x.com&pbk=PK&sid=ab#{host}"


def entries():
    return build_bulk(
        [SourceSnapshot("s1", "p1", (vless(UA, "a1.example.com"), vless(UB, "a2.example.com"))),
         SourceSnapshot("s2", "p2", (vless(UC, "b1.example.com"),)),
         SourceSnapshot("s3", None, (vless(UA, "z.example.com"),))],
        now=1,
    ).entries


def hosts(items):
    return [e.host for e in items]


def test_apply_priority_orders_servers_and_keeps_order_inside_server():
    assert hosts(apply_priority(entries(), ["p2", "p1"])) == [
        "b1.example.com", "a1.example.com", "a2.example.com", "z.example.com"]


def test_apply_priority_without_plan_is_unchanged_and_unknown_servers_last():
    assert hosts(apply_priority(entries(), [])) == hosts(entries())
    assert hosts(apply_priority(entries(), ["p2"])) == [
        "b1.example.com", "a1.example.com", "a2.example.com", "z.example.com"]


def test_plan_version_changes_only_with_order():
    assert plan_version(()) is None
    assert plan_version(("a", "b")) == plan_version(("a", "b")) != plan_version(("b", "a"))
    assert len(plan_version(("a",))) == 12


def test_annotate_marks_primary_and_fallbacks():
    plan = PriorityPlan(("p2", "p1"), "v")
    items = [{"panel_id": "p1"}, {"panel_id": "p2"}, {"panel_id": "px"}, {"panel_id": None}]
    annotate_connections(items, plan)
    assert [(i["priority"], i["role"]) for i in items] == [
        (1, "fallback"), (0, "primary"), (None, None), (None, None)]


SCRIPT = textwrap.dedent(
    """
    import base64, json, os, sys, tempfile
    tmp = tempfile.mkdtemp()
    os.environ.update(DATABASE_URL=f"sqlite:///{tmp}/t.db", MIGRATE_ON_START="0",
                      ENABLE_BACKGROUND_JOBS="false", ENV="prod")
    sys.path.insert(0, "src")
    from datetime import datetime, timedelta, timezone
    from lumica.api import create_app
    from lumica.api.app import _token_hash
    from lumica.domain.models import (AuthSession, BulkSourceCache, Panel, PanelInbound, PanelSecret,
                                       Subscription, User, UserServerPriority, VpnAccount)
    from lumica.infra.db import SessionLocal
    from lumica.services.bulk.service import get_or_create_token, source_key
    app = create_app()
    app.before_request_funcs[None] = []

    def link(uuid, host):
        return f"vless://{uuid}@{host}:443?type=tcp&security=reality&sni=x.com&pbk=PK&sid=ab#{host}"

    with SessionLocal() as db:
        user = User(telegram_id="2", name="U"); db.add(user); db.flush()
        db.add(AuthSession(user_id=user.id, session_token=_token_hash("tok"),
                           expires_at=datetime.now(timezone.utc) + timedelta(days=1), init_data="{}"))
        db.add(Subscription(user_id=user.id, status="active", access_until=datetime(2030, 10, 18),
                            price_amount=500, billing_day=7))
        db.add(PanelSecret(id="sec", provider="xui", auth_type="token", ciphertext="x"))
        for pid in ("p1", "p2"):
            db.add(Panel(id=pid, name=pid, provider="xui", base_url=f"https://{pid}.invalid:2053",
                         auth_type="token", auth_secret_ref="sec"))
        db.flush()
        for n, pid in enumerate(("p1", "p2"), start=1):
            ib = PanelInbound(panel_id=pid, external_inbound_id=str(n), protocol="vless", port=443,
                              remark=pid, enabled=1, show_in_app=1, stream_settings={}, settings={})
            db.add(ib); db.flush()
            db.add(VpnAccount(user_id=user.id, protocol="vless", identifier=f"u-{pid}", status="active",
                              panel_inbound_ref_id=ib.id,
                              meta_json={"panel_id": pid, "sub_id": f"sub{pid}",
                                         "vless_url": link("%s-0000-0000-0000-000000000000" % (str(n) * 8), f"{pid}.example.com")}))
            db.add(BulkSourceCache(user_id=user.id, source_key=source_key(pid, f"sub{pid}"), server_id=pid,
                                   links=[link("%s-0000-0000-0000-000000000000" % (str(n) * 8), f"{pid}.example.com")],
                                   fetched_at=datetime.now(timezone.utc), failures=0))
        db.add(UserServerPriority(user_id=user.id, panel_id="p2", position=0))
        db.add(UserServerPriority(user_id=user.id, panel_id="p1", position=1))
        db.commit()
        token = get_or_create_token(db, user.id); db.commit()
    c = app.test_client(); c.set_cookie("session", "tok")
    r = c.get(f"/sub/bulk/{token}")
    lines = base64.b64decode(r.get_data()).decode().splitlines()
    info = c.get("/api/vpn/bulk").get_json()
    cfg = c.get("/api/vpn/config")
    cfgj = cfg.get_json()
    print(json.dumps({
        "bulk_status": r.status_code,
        "bulk_hosts": [l.split("@")[1].split(":")[0] for l in lines],
        "bulk_version": r.headers.get("X-Lumica-Plan-Version"),
        "info_roles": [(s["server_id"], s["role"]) for s in info["servers"]],
        "info_version": info["plan_version"],
        "cfg_status": cfg.status_code,
        "cfg_conn": [(x["panel_id"], x["priority"], x["role"]) for x in cfgj["connections"]],
        "cfg_priority": cfgj["server_priority"],
        "cfg_version": cfgj["plan_version"],
    }))
    """
)


def test_end_to_end_priority_reaches_bulk_and_vpn_config():
    proc = subprocess.run([sys.executable, "-c", SCRIPT], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr[-2000:]
    out = json.loads(proc.stdout.strip().splitlines()[-1])
    assert out["bulk_status"] == 200
    assert out["bulk_hosts"] == ["p2.example.com", "p1.example.com"]
    assert out["info_roles"] == [["p2", "primary"], ["p1", "fallback"]]
    assert out["bulk_version"] == out["info_version"] == out["cfg_version"] and out["bulk_version"]
    assert out["cfg_status"] == 200
    assert sorted(out["cfg_conn"]) == [["p1", 1, "fallback"], ["p2", 0, "primary"]]
    assert [e["panel_id"] for e in out["cfg_priority"]] == ["p2", "p1"]
