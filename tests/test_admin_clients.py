"""POST /api/admin/clients и PATCH /api/admin/clients/<id> в настоящем приложении."""

import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SCRIPT = textwrap.dedent(
    """
    import json, os, tempfile
    tmp = tempfile.mkdtemp()
    os.environ.update(DATABASE_URL=f"sqlite:///{tmp}/t.db", MIGRATE_ON_START="0",
                      ENABLE_BACKGROUND_JOBS="false", ENV="prod")
    from datetime import datetime, timedelta, timezone
    from lumica.api import create_app
    from lumica.api.app import _token_hash
    from lumica.domain.models import AuthSession, Subscription, User
    from lumica.infra.db import SessionLocal
    app = create_app()
    app.before_request_funcs[None] = []
    with SessionLocal() as db:
        admin = User(telegram_id="1", name="Admin", role="admin")
        db.add(admin); db.flush()
        db.add(AuthSession(user_id=admin.id, session_token=_token_hash("tok"),
                           expires_at=datetime.now(timezone.utc) + timedelta(days=1), init_data="{}"))
        db.commit()
    c = app.test_client(); c.set_cookie("session", "tok")
    count = lambda model: SessionLocal().query(model).count()
    out = {}
    body = {"telegram_id": "10", "name": "Boss", "subscription_type": "family_admin", "price_amount": "500",
            "members": [{"telegram_id": "11", "name": "Kid"}, {"telegram_id": "1"}]}
    r = c.post("/api/admin/clients", json=body)
    out["rollback"] = [r.status_code, count(User), count(Subscription), r.get_json()["error"].startswith("members[1]")]
    body["members"].pop()
    body["bindings"] = [{"panel_id": "nope", "email": "x"}]
    r = c.post("/api/admin/clients", json=body); data = r.get_json()
    uid = data["user"]["id"]
    out["create"] = [r.status_code, count(User), len(data["member_ids"]), [f["item"] for f in data["failures"]]]
    url = f"/api/admin/clients/{uid}"
    r = c.patch(url, json={"name": "New", "role": "admin", "price_amount": "700", "frozen": True})
    data = r.get_json()
    out["update"] = [r.status_code, data["user"]["name"], data["user"]["role"],
                     data["overview"]["subscription"]["is_frozen"], data["failures"]]
    r = c.patch(url, json={"name": "Broken", "price_amount": "abc"})
    with SessionLocal() as db:
        out["update_rollback"] = [r.status_code, db.get(User, uid).name]
    out["errors"] = [c.patch(url, json={"telegram_id": "1"}).status_code,
                     c.patch("/api/admin/clients/999", json={}).status_code,
                     c.post("/api/admin/clients", json=[1]).status_code]
    print("RESULT" + json.dumps(out))
    """
)


def test_client_is_created_and_updated_with_one_request():
    done = subprocess.run(
        [sys.executable, "-c", SCRIPT], cwd=ROOT, capture_output=True, text=True, timeout=120,
        env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
    )
    line = next((row for row in done.stdout.splitlines() if row.startswith("RESULT")), None)
    assert line, done.stderr[-2000:]
    assert json.loads(line[len("RESULT"):]) == {
        "rollback": [400, 1, 0, True],
        "create": [201, 3, 1, ["x"]],
        "update": [200, "New", "admin", True, []],
        "update_rollback": [400, "New"],
        "errors": [409, 404, 400],
    }
