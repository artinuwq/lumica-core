from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from lumica.domain.models import Base, Panel, User, VpnAccount
from lumica.services.online import OnlineCache


def test_online_on_any_server_and_broken_panel_is_skipped():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    with factory() as db:
        user, idle = User(name="on"), User(name="off")
        db.add_all([user, idle])
        for pid in ("a", "b", "bad"):
            db.add(Panel(id=pid, name=pid, provider="xui", base_url="http://x", auth_type="token",
                         auth_secret_ref="x"))
        db.flush()
        for owner, pid, mail in ((user, "a", "u1"), (user, "b", "u2"), (idle, "a", "u2"), (idle, "bad", "z")):
            db.add(VpnAccount(user_id=owner.id, protocol="vless", identifier=mail, status="active",
                              meta_json={"panel_id": pid}))
        db.commit()
        expected = [user.id]

    class Provider:
        def online_clients(self, panel, auth):
            if panel.id == "bad":
                raise RuntimeError("down")
            return ["u2"] if panel.id == "b" else []

        def last_online(self, panel, auth):
            return {"u1": 100, "u2": 200} if panel.id == "b" else {"u2": 50}

    class Registry:
        def get_active_panels(self, db):
            return db.query(Panel).all()

        def get_provider(self, name):
            return Provider()

        def get_auth_payload(self, db, panel):
            return {}

    user_ids, last_seen = OnlineCache(Registry()).status(factory)
    assert user_ids == expected
    assert last_seen == {expected[0]: 200, expected[0] + 1: 50}
