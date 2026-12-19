"""Применение движка распределения к БД: состояния серверов, назначения, журнал."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone

from lumica.domain.models import (
    Panel,
    ServerAssignmentEvent,
    ServerLoadSample,
    UserServerPriority,
    VpnAccount,
)
from lumica.services.distribution.engine import (
    Policy,
    ServerState,
    UserState,
    plan_assignments,
)

DOWN_AFTER_FAILURES = 3        # подряд неудачных замеров для признания сервера недоступным
EMA_SAMPLES = 10
EMA_ALPHA = 0.3


def _ts(dt: datetime | None) -> float | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _load_value(sample: ServerLoadSample) -> float | None:
    values = [v for v in (sample.cpu_pct, sample.mem_pct) if v is not None]
    return max(values) / 100.0 if values else None


def smoothed_load(samples_desc: list[ServerLoadSample]) -> float | None:
    """EMA по успешным замерам (CPU/RAM); None, если данных нет."""
    ok = [s for s in samples_desc if s.ok][:EMA_SAMPLES]
    ema: float | None = None
    for sample in reversed(ok):
        value = _load_value(sample)
        if value is None:
            continue
        ema = value if ema is None else EMA_ALPHA * value + (1 - EMA_ALPHA) * ema
    return None if ema is None else min(max(ema, 0.0), 1.0)


def is_available(panel: Panel, samples_desc: list[ServerLoadSample]) -> bool:
    if not panel.is_active:
        return False
    recent = samples_desc[:DOWN_AFTER_FAILURES]
    if len(recent) >= DOWN_AFTER_FAILURES:
        return any(s.ok for s in recent)
    if any(s.ok for s in recent):
        return True
    return str(panel.health_status or "unknown").lower() != "red"


def load_server_states(db) -> list[ServerState]:
    states: list[ServerState] = []
    for panel in db.query(Panel).order_by(Panel.id).all():
        samples = (
            db.query(ServerLoadSample)
            .filter(ServerLoadSample.panel_id == panel.id)
            .order_by(ServerLoadSample.sampled_at.desc())
            .limit(EMA_SAMPLES)
            .all()
        )
        states.append(ServerState(panel.id, is_available(panel, samples), smoothed_load(samples)))
    return states


def load_user_states(db) -> list[UserState]:
    candidates: dict[int, list[str]] = {}
    accounts = db.query(VpnAccount).filter(VpnAccount.status == "active").order_by(VpnAccount.id).all()
    for acc in accounts:
        meta = acc.meta_json if isinstance(acc.meta_json, dict) else {}
        panel_id = str(meta.get("panel_id") or "").strip()
        if panel_id:
            lst = candidates.setdefault(acc.user_id, [])
            if panel_id not in lst:
                lst.append(panel_id)
    rows = db.query(UserServerPriority).order_by(UserServerPriority.user_id, UserServerPriority.position).all()
    current: dict[int, list[UserServerPriority]] = {}
    for row in rows:
        current.setdefault(row.user_id, []).append(row)
    users: list[UserState] = []
    for uid in sorted(set(candidates) | set(current)):
        cur = current.get(uid, [])
        head = cur[0] if cur else None
        users.append(
            UserState(
                uid,
                tuple(candidates.get(uid, ())),
                tuple(r.panel_id for r in cur),
                bool(head.pinned) if head else False,
                _ts(head.primary_since) if head else None,
            )
        )
    return users


@dataclass
class AssignmentSummary:
    users_changed: int = 0
    assigned: int = 0
    moved: int = 0
    reordered: int = 0


def run_assignment(db, *, now: datetime | None = None, policy: Policy | None = None) -> AssignmentSummary:
    now = now or datetime.now(timezone.utc)
    users = load_user_states(db)
    previous = {u.user_id: u for u in users}
    changes = plan_assignments(users, load_server_states(db), policy, now=now.timestamp())
    summary = AssignmentSummary()
    for change in changes:
        uid = change.user_id
        old = previous[uid]
        old_primary = old.current[0] if old.current else None
        rows = {r.panel_id: r for r in db.query(UserServerPriority).filter(UserServerPriority.user_id == uid)}
        pinned = bool(rows[old_primary].pinned) if old_primary in rows and not change.primary_changed else False
        for panel_id, row in rows.items():
            if panel_id not in change.order:
                db.delete(row)
        for position, panel_id in enumerate(change.order):
            row = rows.get(panel_id)
            if row is None:
                row = UserServerPriority(user_id=uid, panel_id=panel_id, position=position)
                db.add(row)
            row.position = position
            row.pinned = pinned if position == 0 else False
            if position == 0 and (change.primary_changed or row.primary_since is None):
                row.primary_since = now
        action = "assigned" if old_primary is None else ("moved" if change.primary_changed else "reordered")
        db.add(
            ServerAssignmentEvent(
                user_id=uid, action=action, reason=change.reason,
                from_panel=old_primary if change.primary_changed else None,
                to_panel=change.order[0] if change.primary_changed else None,
            )
        )
        summary.users_changed += 1
        setattr(summary, action, getattr(summary, action) + 1)
    db.flush()
    return summary


def user_priority(db, user_id: int) -> list[str]:
    rows = (
        db.query(UserServerPriority)
        .filter(UserServerPriority.user_id == user_id)
        .order_by(UserServerPriority.position)
        .all()
    )
    return [r.panel_id for r in rows]


@dataclass(frozen=True)
class PriorityPlan:
    """Персональный порядок серверов пользователя в виде, пригодном для клиента."""

    order: tuple[str, ...] = ()
    version: str | None = None
    entries: list[dict] = field(default_factory=list)


def plan_version(order: tuple[str, ...] | list[str]) -> str | None:
    """Короткий отпечаток порядка: меняется только при смене набора или порядка."""
    if not order:
        return None
    return hashlib.sha256("|".join(order).encode()).hexdigest()[:12]


def priority_plan(db, user_id: int) -> PriorityPlan:
    order = tuple(user_priority(db, user_id))
    entries = [
        {"panel_id": panel_id, "position": i, "role": "primary" if i == 0 else "fallback"}
        for i, panel_id in enumerate(order)
    ]
    return PriorityPlan(order, plan_version(order), entries)


def annotate_connections(items: list[dict], plan: PriorityPlan, key: str = "panel_id") -> None:
    """Добавляет ``priority`` и ``role`` элементам по ключу ``key`` (на месте)."""
    rank = {panel_id: i for i, panel_id in enumerate(plan.order)}
    for item in items:
        pos = rank.get(item.get(key))
        item["priority"] = pos
        item["role"] = None if pos is None else ("primary" if pos == 0 else "fallback")
