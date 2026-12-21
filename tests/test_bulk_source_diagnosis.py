"""HTTP 404 на подписке клиента: сверка subId с панелью, подсказки админу, самоисправление."""

import time

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from lumica.domain.models import BulkSourceCache, Panel, PanelInbound, PanelSecret, User, VpnAccount
from lumica.infra.db import Base
from lumica.services import subscription_links
from lumica.services.bulk.diagnose import client_facts, failure_hint, mask_sub_id
from lumica.services.bulk.service import collect_sources, refresh_user_bulk

U = "11111111-1111-1111-1111-111111111111"
PREFIX = "https://212.0.0.42:2096/PLpDoEhsubU0OoEdBK/"
REAL_SUB = "er19i6rzbrhy9y27"          # настоящий subId клиента на панели
STALE_SUB = "xx00stale00sub99"          # то, что сохранено в Lumica
LINK = f"vless://{U}@a.example.com:443?type=tcp&security=tls&sni=a.example.com#a"


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for name in ("PANEL_PUBLIC_BASE_URL", "PANEL_SUBSCRIPTION_BASE_URL", "PANEL_BASE_URL", "PUBLIC_VPN_HOST"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(subscription_links, "probe_url", lambda url, timeout=0: True)


@pytest.fixture()
def factory():
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


def seed(db, *, stored_sub=STALE_SUB, client=None, inbound_enabled=1, with_client=True):
    db.add(PanelSecret(id="sec", provider="3xui", auth_type="token", ciphertext="x"))
    db.add(Panel(id="nl", name="NL-1", provider="3xui", base_url="https://212.0.0.42:245/x/panel/api",
                 auth_type="token", auth_secret_ref="sec", sub_settings={"manual": False, "classic": PREFIX}))
    clients = [{"id": U, "email": "eyesero-[main]", "subId": REAL_SUB, "enable": True, "expiryTime": 0, **(client or {})}]
    db.add(PanelInbound(panel_id="nl", external_inbound_id="1", protocol="vless", port=443, remark="alho",
                        enabled=inbound_enabled, show_in_app=1, settings={"clients": clients if with_client else []}))
    db.add(User(id=1, telegram_id="1", name="U"))
    db.add(VpnAccount(user_id=1, protocol="vless", identifier=U, status="active",
                      meta_json={"panel_id": "nl", "sub_id": stored_sub}))
    db.commit()


# --- маска и факты -------------------------------------------------------------------------------------

def test_mask_sub_id_shows_enough_to_compare_but_not_the_secret():
    assert mask_sub_id(REAL_SUB) == "er…27 (16 симв.)"
    assert mask_sub_id("abc") == "*** (3 симв.)" and mask_sub_id("") == "пусто"
    assert REAL_SUB not in mask_sub_id(REAL_SUB)


def test_client_facts_and_hints(factory):
    with factory() as db:
        seed(db)
        f = client_facts(db, "nl", U)
        assert f.found and f.sub_ids == (REAL_SUB,) and f.enabled and not f.expired
        assert "другой subId" in failure_hint(STALE_SUB, f) and "er…27" in failure_hint(STALE_SUB, f)
        assert "совпадает с панелью" in failure_hint(REAL_SUB, f)
        assert "не найден" in failure_hint(STALE_SUB, client_facts(db, "nl", "no-such-client"))


@pytest.mark.parametrize("client, hint", [
    ({"enable": False}, "клиент отключён на панели"),
    ({"expiryTime": 1000}, "срок клиента на панели истёк"),
    ({"subId": ""}, "нет subId"),
])
def test_hint_variants(factory, client, hint):
    with factory() as db:
        seed(db, client=client)
        assert hint in failure_hint(STALE_SUB, client_facts(db, "nl", U))


def test_hint_when_inbound_is_disabled(factory):
    with factory() as db:
        seed(db, inbound_enabled=0)
        assert "подключение клиента отключено" in failure_hint(STALE_SUB, client_facts(db, "nl", U))


# --- сбор источника ------------------------------------------------------------------------------------

def test_wrong_stored_sub_id_is_replaced_by_panel_value_and_repaired(factory):
    asked = []

    def fetch(url):
        asked.append(url)
        return [LINK] if url == PREFIX + REAL_SUB else None

    with factory() as db:
        seed(db)
        sources = collect_sources(db, 1, fetch)
        db.commit()
        assert sources[0].ok and sources[0].used_sub_id == REAL_SUB
        assert asked[0] == PREFIX + REAL_SUB                       # значение с панели пробуем первым
        assert db.query(VpnAccount).one().meta_json["sub_id"] == REAL_SUB      # аккаунт исправлен сам


def test_stored_sub_id_that_works_is_left_alone(factory):
    with factory() as db:
        seed(db, stored_sub=REAL_SUB)
        sources = collect_sources(db, 1, lambda url: [LINK] if url == PREFIX + REAL_SUB else None)
        db.commit()
        assert sources[0].ok and db.query(VpnAccount).one().meta_json["sub_id"] == REAL_SUB


def test_both_candidates_are_tried_within_the_attempt_cap(factory):
    asked = []
    with factory() as db:
        seed(db)
        collect_sources(db, 1, lambda url: asked.append(url))
    assert PREFIX + REAL_SUB in asked and PREFIX + STALE_SUB in asked and len(asked) <= 4


def test_failure_note_explains_mismatch_without_leaking_ids(factory):
    with factory() as db:
        seed(db)
        note = collect_sources(db, 1, lambda url: None)[0].note
    assert "subId в Lumica: xx…99 (16 симв.)" in note and "другой subId: er…27 (16 симв.)" in note
    assert REAL_SUB not in note and STALE_SUB not in note and "PLpDoEhsubU0OoEdBK" not in note


def test_disabled_client_is_reported(factory):
    with factory() as db:
        seed(db, stored_sub=REAL_SUB, client={"enable": False})
        note = collect_sources(db, 1, lambda url: None)[0].note
    assert "клиент отключён на панели" in note


def test_refresh_persists_repaired_sub_id_and_cache(factory):
    with factory() as db:
        seed(db)
        result = refresh_user_bulk(db, 1, fetch=lambda url: [LINK] if url == PREFIX + REAL_SUB else None, now=time.time())
        db.commit()
        assert len(result.entries) == 1
        assert db.query(VpnAccount).one().meta_json["sub_id"] == REAL_SUB
        assert db.query(BulkSourceCache).count() == 1
        # следующий проход уже идёт по исправленному subId
        asked = []
        refresh_user_bulk(db, 1, fetch=lambda url: asked.append(url) or [LINK], now=time.time())
        assert asked[0] == PREFIX + REAL_SUB
