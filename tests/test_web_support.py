import io
import sys
import time
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lumica.api.app import create_app
from lumica.domain.models import AccountClaim, SupportTicket, User, WebSession
from lumica.infra.db import SessionLocal
from lumica.services.support import identity, oidc, security

PNG = b"\x89PNG\r\n\x1a\n" + b"0" * 16
X = {"X-Requested-With": "lumica-support"}


@pytest.fixture()
def app(monkeypatch, tmp_path):
    monkeypatch.setenv("SUPPORT_UPLOAD_DIR", str(tmp_path))
    monkeypatch.setenv("PANEL_SECRET_KEY", "test-panel-secret-key-0123456789")
    monkeypatch.setenv("COOKIE_SECURE", "0")
    monkeypatch.delenv("ROLE_BINDINGS", raising=False)
    return create_app()


def make_user(role="user"):
    with SessionLocal() as db:
        user = User(name="Test", role=role)
        db.add(user)
        db.flush()
        support_id, key = identity.issue_credentials(db, user.id)
        db.commit()
        return user.id, support_id, key


def login(app, support_id, key):
    client = app.test_client()
    response = client.post("/api/web/login", json={"support_id": support_id, "support_key": key}, headers=X)
    assert response.status_code == 200, response.json
    token = client.get("/api/web/session").json["csrf_token"]
    return client, {**X, "X-CSRF-Token": token}, response.json["redirect"]


def guest_ticket(app, **extra):
    client = app.test_client()
    data = {"name": "Guest", "email": "g@example.com", "description": "broken", **extra}
    return client, client.post("/api/web/tickets", data=data, headers=X)


def admin_client(app):
    user_id, support_id, key = make_user("admin")
    client, headers, target = login(app, support_id, key)
    assert target == "/admin_panel"
    assert client.get("/api/web/admin/tickets").json["mfa_required"]
    with SessionLocal() as db:
        secret = identity.start_mfa(db, user_id)
        db.commit()
    code = security.totp_at(secret, int(time.time() // 30))
    assert client.post("/api/web/mfa/verify", json={"code": code}, headers=headers).status_code == 200
    # тот же код повторно не принимается
    assert client.post("/api/web/mfa/verify", json={"code": code}, headers=headers).status_code == 401
    return client, headers


def test_login_tickets_and_isolation(app):
    _, sid, key = make_user()
    client, headers, target = login(app, sid, key)
    assert target == "/tickets"
    assert client.post("/api/web/tickets", data={"description": "x"}, headers=X).status_code == 403
    ticket = client.post("/api/web/tickets", headers=headers,
                         data={"description": "no vpn", "files": (io.BytesIO(PNG), "a.png")}).json
    shown = client.get(f"/api/web/tickets/{ticket['id']}").json["ticket"]
    attachment = shown["messages"][0]["attachments"][0]["id"]
    assert client.get(f"/api/web/attachments/{attachment}").status_code == 200

    _, sid2, key2 = make_user()
    other, _, _ = login(app, sid2, key2)
    assert other.get(f"/api/web/tickets/{ticket['id']}").status_code == 404
    assert other.get(f"/api/web/attachments/{attachment}").status_code == 404
    assert other.get("/admin_panel").headers["Location"].endswith("/tickets")
    assert other.get("/api/web/admin/tickets").status_code == 403
    # сессия сайта не открывает API Mini App
    assert client.get("/api/me").status_code == 401


def test_bad_key_is_rate_limited(app):
    _, sid, _ = make_user()
    client = app.test_client()
    codes = [client.post("/api/web/login", json={"support_id": sid, "support_key": "NO"}, headers=X).status_code
             for _ in range(9)]
    assert codes[0] == 401 and codes[-1] == 429


def test_support_credentials_are_reusable_until_rotated(app):
    user_id, support_id, key = make_user()
    with SessionLocal() as db:
        saved_id, saved_key = identity.get_or_create_credentials(db, user_id)
        assert (saved_id, saved_key) == (support_id, key)

        new_id, new_key = identity.issue_credentials(db, user_id)
        db.commit()
        reused_id, reused_key = identity.get_or_create_credentials(db, user_id)
        assert (reused_id, reused_key) == (new_id, new_key)
        assert (reused_id, reused_key) != (support_id, key)


def test_rotation_revokes_sessions(app):
    user_id, sid, key = make_user()
    client, _, _ = login(app, sid, key)
    with SessionLocal() as db:
        identity.issue_credentials(db, user_id)
        db.commit()
        assert db.query(WebSession).filter_by(user_id=user_id).count() == 0
        assert identity.check_credentials(db, sid, key) is None
    assert client.get("/api/web/tickets").status_code == 401


def test_guest_access_is_limited_to_one_ticket(app):
    first_client, first = guest_ticket(app)
    _, second = guest_ticket(app)
    assert first.json["access_code"]
    assert first_client.get(f"/api/web/tickets/{first.json['id']}").json["ticket"]["status"] == "unverified"
    assert first_client.get(f"/api/web/tickets/{second.json['id']}").status_code == 404
    assert first_client.get("/api/web/tickets").status_code == 401
    fresh = app.test_client()
    body = {"number": first.json["number"], "code": "WRONG"}
    assert fresh.post("/api/web/guest/open", json=body, headers=X).status_code == 401
    body["code"] = first.json["access_code"]
    assert fresh.post("/api/web/guest/open", json=body, headers=X).status_code == 200


def test_guest_validation_and_bad_file(app):
    assert guest_ticket(app, email="nope")[1].status_code == 400
    with SessionLocal() as db:
        before = db.query(SupportTicket).count()
    assert guest_ticket(app, files=(io.BytesIO(b"<svg/>"), "a.png"))[1].status_code == 400
    with SessionLocal() as db:
        assert db.query(SupportTicket).count() == before


def test_admin_flow_step_up_and_claim(app):
    admin, headers = admin_client(app)
    _, created = guest_ticket(app)
    url = f"/api/web/admin/tickets/{created.json['id']}"
    assert admin.post(url, json={"status": "in_progress", "priority": "high"}, headers=headers).status_code == 200
    assert admin.post(f"{url}/messages", data={"body": "hi"}, headers=headers).status_code == 200
    assert admin.get(url).json["ticket"]["status"] == "waiting_user"

    user_id, _, _ = make_user()
    code = admin.post(f"/api/web/admin/users/{user_id}/claim-code", json={}, headers=headers).json["code"]
    client = app.test_client()
    claimed = client.post("/api/web/claim", json={"code": code}, headers=X).json
    assert claimed["support_key"]
    assert client.post("/api/web/claim", json={"code": code}, headers=X).status_code == 401

    admin_id, _, _ = make_user("admin")
    assert admin.post(f"/api/web/admin/users/{admin_id}/revoke", json={}, headers=headers).status_code == 403
    with SessionLocal() as db:
        db.query(WebSession).filter(WebSession.mfa_at.isnot(None)).update(
            {WebSession.mfa_at: identity.utcnow() - identity.timedelta(minutes=10)})
        db.commit()
    assert admin.post(f"/api/web/admin/users/{user_id}/revoke", json={}, headers=headers).json["step_up"]
    assert admin.get("/api/web/admin/log").json["entries"]
    with SessionLocal() as db:
        assert db.query(AccountClaim).filter_by(user_id=user_id).one().used_at


def test_support_shares_the_mini_app_domain(app, monkeypatch):
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://lumica.example.test/app")
    assert oidc.redirect_uri() == "https://lumica.example.test/auth/telegram/callback"
    client = app.test_client()
    assert 'location.replace("/support")' in client.get("/").get_data(as_text=True)
    assert "Поддержка Lumica" in client.get("/support").get_data(as_text=True)


def test_id_token_validation(monkeypatch):
    monkeypatch.setenv("TELEGRAM_OIDC_CLIENT_ID", "42")
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = int(time.time())
    claims = {"iss": oidc.ISSUER, "aud": "42", "iat": now, "exp": now + 60, "id": 7}
    good = jwt.encode(claims, private, algorithm="RS256")
    assert oidc.verify_id_token(good, private.public_key())["id"] == 7
    for patch in ({"aud": "43"}, {"exp": now - 1}, {"iss": "https://evil"}):
        with pytest.raises(jwt.InvalidTokenError):
            oidc.verify_id_token(jwt.encode({**claims, **patch}, private, algorithm="RS256"), private.public_key())


def _install_fake_webauthn(monkeypatch):
    import base64
    import json
    import types
    from types import SimpleNamespace

    def b64url(value):
        return base64.urlsafe_b64encode(value).decode().rstrip("=")

    webauthn = types.ModuleType("webauthn")
    webauthn.__path__ = []
    webauthn.generate_registration_options = lambda **kwargs: SimpleNamespace(challenge=b"register-challenge")
    webauthn.generate_authentication_options = lambda **kwargs: SimpleNamespace(challenge=b"authenticate-challenge")
    webauthn.verify_registration_response = lambda **kwargs: SimpleNamespace(
        credential_id=b"credential-id", credential_public_key=b"public-key", sign_count=0,
        credential_device_type=SimpleNamespace(value="multi_device"), credential_backed_up=True,
    )
    webauthn.verify_authentication_response = lambda **kwargs: SimpleNamespace(new_sign_count=1)
    webauthn.base64url_to_bytes = lambda value: base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

    helpers = types.ModuleType("webauthn.helpers")
    helpers.__path__ = []
    helpers.options_to_json = lambda options: json.dumps({
        "challenge": b64url(options.challenge), "rp": {"id": "lumica.example", "name": "Lumica"},
        "user": {"id": b64url(b"admin"), "name": "admin", "displayName": "Admin"},
        "pubKeyCredParams": [],
    })
    structs = types.ModuleType("webauthn.helpers.structs")
    structs.AuthenticatorSelectionCriteria = lambda **kwargs: kwargs
    structs.ResidentKeyRequirement = SimpleNamespace(REQUIRED="required")
    structs.UserVerificationRequirement = SimpleNamespace(REQUIRED="required")
    structs.PublicKeyCredentialDescriptor = lambda **kwargs: kwargs
    helpers.structs = structs
    webauthn.helpers = helpers

    monkeypatch.setitem(sys.modules, "webauthn", webauthn)
    monkeypatch.setitem(sys.modules, "webauthn.helpers", helpers)
    monkeypatch.setitem(sys.modules, "webauthn.helpers.structs", structs)
    monkeypatch.setattr("lumica.services.support.passkeys.oidc.site_url",
                        lambda: "https://lumica.example")


def test_admin_passkey_can_replace_totp_prompt_and_cannot_lock_out_admin(app, monkeypatch):
    from lumica.domain.models import AdminPasskey

    _install_fake_webauthn(monkeypatch)
    user_id, support_id, key = make_user("admin")
    client, headers, _ = login(app, support_id, key)
    token = client.get_cookie("lumica_web").value
    with SessionLocal() as db:
        web_session = identity.find_session(db, token)
        web_session.method = "telegram"  # проверенный Telegram-вход для первичной регистрации
        db.commit()

    options = client.post("/api/web/mfa/passkey/register/options", json={}, headers=headers)
    assert options.status_code == 200, options.json
    credential_id = "Y3JlZGVudGlhbC1pZA"
    created = client.post("/api/web/mfa/passkey/register/verify", json={
        "name": "Ноутбук", "credential": {
            "id": credential_id, "rawId": credential_id, "type": "public-key",
            "response": {},
        }, "transports": ["internal"],
    }, headers=headers)
    assert created.status_code == 200, created.json
    replayed = client.post("/api/web/mfa/passkey/register/verify", json={
        "name": "Ноутбук", "credential": {
            "id": credential_id, "rawId": credential_id, "type": "public-key",
            "response": {},
        }, "transports": ["internal"],
    }, headers=headers)
    assert replayed.status_code == 400  # challenge одноразовый
    assert client.get("/api/web/session").json["mfa"]["passed"] is True
    with SessionLocal() as db:
        stored = db.query(AdminPasskey).filter_by(user_id=user_id).one()
        stored_id = stored.id
        assert stored.name == "Ноутбук"
        assert stored.public_key
        web_session = identity.find_session(db, token)
        web_session.mfa_at = None
        db.commit()

    # Telegram как основной вход не должен позволять сбросить MFA,
    # когда у администратора уже есть Passkey.
    session_data = client.get("/api/web/session").json["mfa"]
    assert session_data["can_enroll"] is False
    assert client.post("/api/web/mfa/setup", json={}, headers=headers).status_code == 403

    auth_options = client.post("/api/web/mfa/passkey/auth/options", json={}, headers=headers)
    assert auth_options.status_code == 200, auth_options.json
    authenticated = client.post("/api/web/mfa/passkey/auth/verify", json={
        "credential": {"id": credential_id, "rawId": credential_id, "type": "public-key",
                       "response": {"authenticatorData": "YQ", "clientDataJSON": "Yg", "signature": "Yw"}},
    }, headers=headers)
    assert authenticated.status_code == 200, authenticated.json
    assert client.get("/api/web/admin/tickets").status_code == 200

    # Последний Passkey нельзя удалить, пока не настроен резервный фактор TOTP.
    deleted = client.post(f"/api/web/admin/passkeys/{stored_id}/delete", json={}, headers=headers)
    assert deleted.status_code == 409


def test_admin_can_sign_in_with_passkey_without_session(app, monkeypatch):
    from lumica.domain.models import AdminPasskey

    _install_fake_webauthn(monkeypatch)
    user_id, _, _ = make_user("admin")
    with SessionLocal() as db:
        db.add(AdminPasskey(user_id=user_id, credential_id="bG9naW4ta2V5", public_key="cHVi",
                            sign_count=0, transports=[], backed_up=False, name="PC"))
        db.commit()
    client = app.test_client()
    headers = {"X-Requested-With": "lumica-support"}
    body = {"credential": {"id": "bG9naW4ta2V5", "type": "public-key", "response": {}}}
    assert client.post("/api/web/login/passkey/options", json={}, headers=headers).status_code == 200
    done = client.post("/api/web/login/passkey/verify", json=body, headers=headers)
    assert done.status_code == 200, done.json
    assert client.get("/api/web/session").json["mfa"]["passed"] is True
    assert client.post("/api/web/login/passkey/verify", json=body, headers=headers).status_code == 400


def test_totp_remains_valid_backup_and_allows_adding_passkey(app, monkeypatch):
    from lumica.domain.models import AdminPasskey

    _install_fake_webauthn(monkeypatch)
    user_id, support_id, key = make_user("admin")
    client, headers, _ = login(app, support_id, key)
    with SessionLocal() as db:
        secret = identity.start_mfa(db, user_id)
        db.commit()

    # Первичная настройка через support key завершается кодом из приложения.
    pending = client.get("/api/web/session").json["mfa"]
    assert pending["totp_pending"] is True
    code = security.totp_at(secret, int(time.time() // 30))
    verified = client.post("/api/web/mfa/verify", json={"code": code}, headers=headers)
    assert verified.status_code == 200, verified.json
    assert client.get("/api/web/admin/tickets").status_code == 200

    # При подтверждённом TOTP администратор может добавить Passkey как второй фактор.
    options = client.post("/api/web/mfa/passkey/register/options", json={}, headers=headers)
    assert options.status_code == 200, options.json
    credential_id = "Y3JlZGVudGlhbC1pZA"
    created = client.post("/api/web/mfa/passkey/register/verify", json={
        "name": "Резервный ключ", "credential": {
            "id": credential_id, "rawId": credential_id, "type": "public-key",
            "response": {},
        }, "transports": ["internal"],
    }, headers=headers)
    assert created.status_code == 200, created.json
    with SessionLocal() as db:
        assert db.query(AdminPasskey).filter_by(user_id=user_id).count() == 1
