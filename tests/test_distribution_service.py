from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from lumica.domain.models import (
    Panel, PanelSecret, ServerAssignmentEvent, ServerLoadSample, User, UserServerPriority, VpnAccount,
)
from lumica.infra.db import Base
from lumica.jobs.assignment import run_user_assignment
from lumica.jobs.load_sampler import run_load_sampling, sample_from_snapshot
from lumica.services.distribution.service import (
    is_available, run_assignment, smoothed_load, user_priority,
)

T0 = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)


@pytest.fixture()
def factory():
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


def add_panels(db, *ids, active=True):
    db.add(PanelSecret(id="sec", provider="xui", auth_type="token", ciphertext="x"))
    for pid in ids:
        db.add(Panel(id=pid, name=pid, provider="xui", base_url=f"https://{pid}.example.com",
                     auth_type="token", auth_secret_ref="sec", is_active=1 if active else 0))
    db.commit()


def add_user(db, uid, panels):
    db.add(User(id=uid))
    for pid in panels:
        db.add(VpnAccount(user_id=uid, protocol="vless", identifier=f"u{uid}{pid}", status="active",
                          meta_json={"panel_id": pid, "sub_id": f"s{uid}{pid}"}))
    db.commit()


def sample(db, pid, ok=True, cpu=None, mem=None, ago=0):
    db.add(ServerLoadSample(panel_id=pid, sampled_at=T0 - timedelta(seconds=ago), ok=ok, cpu_pct=cpu, mem_pct=mem))
    db.commit()


def test_new_users_get_primary_and_ordered_fallbacks(factory):
    with factory() as db:
        add_panels(db, "p1", "p2", "p3")
        for uid in range(1, 7):
            add_user(db, uid, ["p1", "p2"])
        summary = run_assignment(db, now=T0)
        db.commit()
        assert summary.assigned == 6
        firsts = [user_priority(db, u)[0] for u in range(1, 7)]
        assert firsts.count("p1") == 3 and firsts.count("p2") == 3
        assert all(sorted(user_priority(db, u)) == ["p1", "p2"] for u in range(1, 7))
        assert db.query(ServerAssignmentEvent).filter_by(action="assigned").count() == 6


def test_second_run_changes_nothing(factory):
    with factory() as db:
        add_panels(db, "p1", "p2")
        for uid in range(1, 5):
            add_user(db, uid, ["p1", "p2"])
        run_assignment(db, now=T0)
        db.commit()
        events = db.query(ServerAssignmentEvent).count()
        assert run_assignment(db, now=T0 + timedelta(hours=1)).users_changed == 0
        assert db.query(ServerAssignmentEvent).count() == events


def test_server_failure_after_three_failed_samples_moves_primary_once(factory):
    with factory() as db:
        add_panels(db, "p1", "p2")
        add_user(db, 1, ["p1", "p2"])
        run_assignment(db, now=T0)
        db.commit()
        primary = user_priority(db, 1)[0]
        other = "p2" if primary == "p1" else "p1"
        sample(db, other, ok=True, cpu=10, ago=500)
        for i in range(3):
            sample(db, primary, ok=False, ago=60 * (3 - i))
        s = run_assignment(db, now=T0)
        db.commit()
        assert s.moved == 1 and user_priority(db, 1) == [other, primary]
        ev = db.query(ServerAssignmentEvent).filter_by(action="moved").one()
        assert (ev.reason, ev.from_panel, ev.to_panel) == ("failure", primary, other)
        # восстановление: возвращать назад не нужно
        for i in range(3):
            sample(db, primary, ok=True, cpu=5, ago=-60 * (i + 1))
        assert run_assignment(db, now=T0 + timedelta(days=3)).users_changed == 0


def test_two_failed_samples_are_not_enough(factory):
    with factory() as db:
        add_panels(db, "p1", "p2")
        add_user(db, 1, ["p1", "p2"])
        run_assignment(db, now=T0)
        db.commit()
        primary = user_priority(db, 1)[0]
        for i in range(2):
            sample(db, primary, ok=False, ago=60 * (i + 1))
        assert run_assignment(db, now=T0).users_changed == 0


def test_user_without_server_choice_and_isolation(factory):
    with factory() as db:
        add_panels(db, "p1", "p2", "p3")
        add_user(db, 1, ["p1"])
        add_user(db, 2, ["p2", "p3"])
        run_assignment(db, now=T0)
        db.commit()
        assert user_priority(db, 1) == ["p1"]
        assert set(user_priority(db, 2)) == {"p2", "p3"}


def test_inactive_panel_not_primary(factory):
    with factory() as db:
        add_panels(db, "p1")
        db.add(Panel(id="p2", name="p2", provider="xui", base_url="https://p2", auth_type="token",
                     auth_secret_ref="sec", is_active=0))
        db.commit()
        add_user(db, 1, ["p1", "p2"])
        run_assignment(db, now=T0)
        assert user_priority(db, 1) == ["p1", "p2"]


def test_pinned_primary_survives_failure(factory):
    with factory() as db:
        add_panels(db, "p1", "p2")
        add_user(db, 1, ["p1", "p2"])
        run_assignment(db, now=T0)
        primary = user_priority(db, 1)[0]
        db.query(UserServerPriority).filter_by(user_id=1, panel_id=primary).update({"pinned": True})
        db.commit()
        for i in range(3):
            sample(db, primary, ok=False, ago=60 * (i + 1))
        assert run_assignment(db, now=T0).users_changed == 0
        assert user_priority(db, 1)[0] == primary


def test_removed_account_drops_server_from_priority(factory):
    with factory() as db:
        add_panels(db, "p1", "p2")
        add_user(db, 1, ["p1", "p2"])
        run_assignment(db, now=T0)
        db.query(VpnAccount).filter(VpnAccount.identifier == "u1p2").update({"status": "disabled"})
        db.commit()
        run_assignment(db, now=T0 + timedelta(hours=1))
        db.commit()
        assert user_priority(db, 1) == ["p1"]


def test_smoothed_load_and_availability_helpers():
    mk = lambda ok, cpu=None, mem=None: SimpleNamespace(ok=ok, cpu_pct=cpu, mem_pct=mem)
    assert smoothed_load([]) is None
    assert smoothed_load([mk(False)]) is None
    assert smoothed_load([mk(True, 50, 80)]) == pytest.approx(0.8)
    spike = smoothed_load([mk(True, 100)] + [mk(True, 10)] * 9)  # свежий всплеск сглаживается
    assert 0.1 < spike < 0.4
    panel = SimpleNamespace(is_active=1, health_status="red")
    assert is_available(panel, []) is False
    assert is_available(SimpleNamespace(is_active=1, health_status="green"), []) is True
    assert is_available(SimpleNamespace(is_active=0, health_status="green"), [mk(True)]) is False


class FakeProvider:
    def __init__(self, snap):
        self.snap = snap

    def monitoring_snapshot(self, panel, auth):
        if isinstance(self.snap, Exception):
            raise self.snap
        return self.snap


class FakeRegistry:
    def __init__(self, providers):
        self.providers = providers

    def get_auth_payload(self, db, panel):
        return {}

    def get_provider(self, name):
        return self.providers[name]

    def invalidate_panel(self, pid):
        pass


def test_sample_parsing_only_real_metrics():
    snap = {"status": {"cpu": 12.5, "mem": {"current": 50, "total": 200}, "netIO": {"up": 1000, "down": 2000},
                       "tcpCount": 7, "udpCount": 3}, "online_clients": ["a", "b"]}
    s = sample_from_snapshot(snap, "p1", T0)
    assert (s.ok, s.cpu_pct, s.mem_pct, s.net_up_bps, s.tcp_count, s.online_clients) == (True, 12.5, 25.0, 1000.0, 7, 2)
    assert sample_from_snapshot({"status": None}, "p1", T0).ok is False


def test_sampler_records_failures_and_prunes_old(factory):
    with factory() as db:
        add_panels(db, "p1")
        sample(db, "p1", ok=True, cpu=1, ago=10 * 86400)
    registry = FakeRegistry({"xui": FakeProvider(RuntimeError("down"))})
    assert run_load_sampling(registry, factory, now=T0) == 1
    with factory() as db:
        rows = db.query(ServerLoadSample).all()
        assert len(rows) == 1 and rows[0].ok is False


def test_assignment_job_commits(factory):
    with factory() as db:
        add_panels(db, "p1")
        add_user(db, 1, ["p1"])
    assert run_user_assignment(factory).assigned == 1
    with factory() as db:
        assert user_priority(db, 1) == ["p1"]
