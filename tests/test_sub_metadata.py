import base64

from flask import Flask

from lumica.api.routes.bulk import register_bulk_routes
from lumica.services.bulk import service
from lumica.services.bulk.metadata import parse_userinfo, save_settings
from test_bulk_service import UA, _user, factory, link  # noqa: F401


class Resp:
    text = link(UA, "a.example.com")
    headers = {"subscription-userinfo": "upload=10; download=20; total=0; expire=0"}

    def raise_for_status(self):
        pass


def test_metadata_headers(factory, monkeypatch):
    monkeypatch.setattr(service.requests, "get", lambda *a, **k: Resp())
    with factory() as db:
        _user(db, 1, [("p1", "subA"), ("p2", "subB")])
        token = service.get_or_create_token(db, 1)
        save_settings(db, "https://t.me/help", "Описание")
        db.commit()
    app = Flask(__name__)
    register_bulk_routes(app, {"SessionLocal": factory, "_auth_context": lambda **k: ({"user_id": 1}, None),
                               "_active_subscription": lambda db, uid: True})
    client = app.test_client()
    happ = client.get(f"/BulkSub/{token}", headers={"User-Agent": "Happ/1"})
    assert happ.headers["subscription-userinfo"] == "upload=20; download=40; total=0; expire=0"
    assert happ.headers["support-url"] == "https://t.me/help"
    assert base64.b64decode(happ.headers["announce"][7:]).decode() == "Описание"
    incy = client.get(f"/BulkSub/{token}", headers={"User-Agent": "INCY/3"})
    assert "profile-description" in incy.headers and "announce" not in incy.headers
    bad = client.post("/api/admin/subscription-settings", json={"support_url": "javascript:x"})
    assert bad.status_code == 400
    assert parse_userinfo("мусор") == {}
