from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from lumica.domain.models import Base, Device, DeviceRecord, Panel, User, VpnAccount
from lumica.jobs.device_sync import run_device_sync
from lumica.services import devices
from lumica.services.user_deletion import delete_user

IP = "8.8.8.8"


def _factory():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)


def _user(db):
    user = User(name="U")
    db.add(user)
    db.flush()
    return user


def _seen(db, user, hwid, app, source="bulk", model="Xiaomi 1", ip=IP, at=1000):
    devices.upsert_record(db, user_id=user.id, source=source, hwid_fingerprint=devices.fingerprint(hwid),
                          user_agent=f"{app}/1", device_os="Android", os_version="15", device_model=model,
                          first_seen=at, last_seen=at, ip=ip)
    devices.regroup(db, user.id)


def _count(db):
    return db.query(Device).count()


def test_same_hwid_on_several_sources_is_one_device():
    db = _factory()()
    user = _user(db)
    for source in ("de", "fi", "bulk"):
        _seen(db, user, "hwid-aaa", "INCY", source=source, ip=None)
    assert _count(db) == 1 and db.query(DeviceRecord).count() == 3


def test_two_apps_merge_split_is_remembered_and_manual_merge_works():
    db = _factory()()
    user = _user(db)
    _seen(db, user, "hwid-incy", "INCY")
    _seen(db, user, "hwid-happ", "Happ")
    assert _count(db) == 1 and db.query(Device).one().auto_merged
    devices.split(db, db.query(Device).one().id)
    assert _count(db) == 2
    _seen(db, user, "hwid-happ", "Happ", at=2000)
    assert _count(db) == 2
    devices.merge(db, [d.id for d in db.query(Device)])
    assert _count(db) == 1


def test_no_auto_merge_without_evidence():
    for second in ({"ip": None}, {"ip": "1.1.1.1"}, {"model": "Other"}, {"at": 10**9}, {"app": "INCY"}):
        db = _factory()()
        user = _user(db)
        _seen(db, user, "hwid-one", "INCY")
        _seen(db, user, "hwid-two", second.pop("app", "Happ"), **second)
        assert _count(db) == 2, second


def test_private_ip_is_ignored_and_user_can_be_deleted():
    assert devices.public_ip("127.0.0.1") is None and devices.public_ip("192.168.0.2") is None
    db = _factory()()
    user = _user(db)
    _seen(db, user, "hwid-aaa", "INCY")
    delete_user(db, user)
    assert _count(db) == 0 and db.query(DeviceRecord).count() == 0


def test_panel_sync_and_broken_panel():
    factory = _factory()
    with factory() as db:
        user = _user(db)
        for pid in ("ok", "bad"):
            db.add(Panel(id=pid, name=pid, provider="xui", base_url="http://x", auth_type="token",
                         auth_secret_ref="x"))
            db.add(VpnAccount(user_id=user.id, protocol="vless", identifier=f"mail-{pid}", status="active",
                              meta_json={"panel_id": pid, "sub_id": pid}))
        db.commit()

    class Provider:
        def list_client_hwids(self, panel, auth, email):
            if panel.id == "bad":
                raise RuntimeError("404")
            return [{"fingerprint": "abcdef123456", "userAgent": "Happ/1", "firstSeen": 1, "lastSeen": 2}]

    class Registry:
        def get_provider(self, name):
            return Provider()

        def get_auth_payload(self, db, panel):
            return {}

    assert run_device_sync(Registry(), factory) == 1
    assert run_device_sync(Registry(), factory) == 1
    with factory() as db:
        assert db.query(DeviceRecord).count() == 1 and _count(db) == 1
