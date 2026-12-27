"""Чистый движок распределения: без БД и сети, полностью детерминированный.

Принципы:
- пользователю доступны только серверы из его собственных подписок (candidates);
- существующие назначения стабильны: Primary меняется только при отказе сервера,
  перегрузке (с запасом по hysteresis, минимальным временем удержания и лимитом
  перемещений за проход), смене набора серверов пользователя или решении админа;
- порядок резервов не пересчитывается по каждому колебанию нагрузки: недоступные
  резервы лишь опускаются в конец, новые серверы дописываются в конец;
- метрика нагрузки - только то, что реально есть: число назначенных Primary
  (относительно ёмкости, если она задана) и сглаженная загрузка CPU/RAM (0..1).
  Пропускной способности канала у 3x-ui нет, её здесь нет и не выдумывается.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass


@dataclass(frozen=True)
class Policy:
    overload_load: float = 0.90        # сглаженная загрузка CPU/RAM, с которой сервер перегружен
    move_margin: float = 0.30          # альтернатива должна быть дешевле минимум на 30 %
    min_primary_hold: float = 24 * 3600  # не трогать Primary, назначенный недавно (сек)
    max_moves_per_run: int = 10        # лимит перемещений по перегрузке за один проход


@dataclass(frozen=True)
class ServerState:
    panel_id: str
    available: bool
    load: float | None = None          # 0..1, сглаженная; None - данных нет
    capacity: int | None = None        # макс. число Primary; None - без лимита (равные веса)


@dataclass(frozen=True)
class UserState:
    user_id: int
    candidates: tuple[str, ...]        # серверы из подписок этого пользователя
    current: tuple[str, ...] = ()      # текущий порядок: Primary первым
    pinned: bool = False               # админ закрепил Primary
    primary_since: float | None = None


@dataclass(frozen=True)
class Change:
    user_id: int
    order: tuple[str, ...]
    reason: str                        # new | failure | set_changed | overload | reorder
    primary_changed: bool


def _cost(server: ServerState, assigned: int) -> float:
    weight = float(server.capacity) if server.capacity else 1.0
    return (assigned / weight) * (1.0 + (server.load or 0.0))


def _is_full(server: ServerState, assigned: int) -> bool:
    return bool(server.capacity) and assigned >= server.capacity


def _overloaded(server: ServerState, assigned: int, policy: Policy) -> bool:
    if not server.available:
        return False
    if server.capacity and assigned > server.capacity:
        return True
    return server.load is not None and server.load >= policy.overload_load


def plan_assignments(
    users: list[UserState],
    servers: list[ServerState],
    policy: Policy | None = None,
    *,
    now: float,
) -> list[Change]:
    policy = policy or Policy()
    srv = {s.panel_id: s for s in servers}
    users = sorted(users, key=lambda u: u.user_id)

    counts: Counter[str] = Counter()
    for u in users:
        if u.current and u.current[0] in srv:
            counts[u.current[0]] += 1

    def best(pool: list[str]) -> str | None:
        """Лучший по стоимости: сначала доступные и не полные, затем доступные."""
        avail = [p for p in pool if srv[p].available]
        roomy = [p for p in avail if not _is_full(srv[p], counts[p])]
        for group in (roomy, avail):
            if group:
                return min(group, key=lambda p: (_cost(srv[p], counts[p] + 1), p))
        return None

    def tail_order(pool: list[str]) -> list[str]:
        return sorted(pool, key=lambda p: (not srv[p].available, _cost(srv[p], counts[p] + 1), p))

    orders: dict[int, list[str]] = {}
    reasons: dict[int, str] = {}
    changed_primary: set[int] = set()
    by_id = {u.user_id: u for u in users}

    def set_primary(uid: int, old: str | None, new: str) -> None:
        if old is not None and old in counts and counts[old] > 0:
            counts[old] -= 1
        counts[new] += 1
        changed_primary.add(uid)

    for u in users:
        cand = [c for c in dict.fromkeys(u.candidates) if c in srv]
        if not cand:
            continue
        old_primary = u.current[0] if u.current else None
        cur = [p for p in u.current if p in cand]

        if not cur:
            primary = best(cand) or min(cand, key=lambda p: (_cost(srv[p], counts[p] + 1), p))
            rest = tail_order([p for p in cand if p != primary])
            orders[u.user_id] = [primary] + rest
            reasons[u.user_id] = "new" if old_primary is None else "set_changed"
            set_primary(u.user_id, old_primary, primary)
            continue

        order = cur + tail_order([p for p in cand if p not in cur])
        reason = "reorder"
        if old_primary != order[0]:
            reason = "set_changed"        # прежний Primary исчез из набора пользователя
            set_primary(u.user_id, old_primary, order[0])
        primary = order[0]
        if not u.pinned and not srv[primary].available:
            alt = best([p for p in order[1:]])
            if alt is not None:
                order = [alt] + [p for p in order if p not in (alt, primary)] + [primary]
                reason = "failure"
                set_primary(u.user_id, primary, alt)
        # недоступные резервы - в конец, остальное без изменений (стабильно)
        # (порядок, заданный вручную, не переставляем)
        if not u.pinned:
            head, tail = order[:1], order[1:]
            order = head + [p for p in tail if srv[p].available] + [p for p in tail if not srv[p].available]
        orders[u.user_id] = order
        reasons[u.user_id] = reason

    # Перебалансировка только перегруженных серверов, в пределах бюджета.
    budget = policy.max_moves_per_run
    hot = sorted(
        (p for p in srv if _overloaded(srv[p], counts[p], policy)),
        key=lambda p: (-(srv[p].load or 0.0), p),
    )
    for s in hot:
        movable = sorted(
            (
                u for u in users
                if u.user_id in orders and orders[u.user_id][0] == s
                and not u.pinned and u.user_id not in changed_primary
                and (u.primary_since is None or now - u.primary_since >= policy.min_primary_hold)
            ),
            key=lambda u: (u.primary_since is not None, u.primary_since or 0.0, u.user_id),
        )
        for u in movable:
            if budget <= 0:
                break
            if not _overloaded(srv[s], counts[s], policy) and not (srv[s].load or 0) >= policy.overload_load:
                break
            alt = best([p for p in orders[u.user_id] if p != s])
            if alt is None:
                continue
            if _cost(srv[alt], counts[alt] + 1) > _cost(srv[s], counts[s]) * (1.0 - policy.move_margin):
                continue
            old = orders[u.user_id]
            orders[u.user_id] = [alt] + [p for p in old if p not in (alt, s)] + [s]
            reasons[u.user_id] = "overload"
            set_primary(u.user_id, s, alt)
            budget -= 1

    changes: list[Change] = []
    for uid, order in orders.items():
        if tuple(order) != tuple(by_id[uid].current):
            changes.append(Change(uid, tuple(order), reasons[uid], uid in changed_primary))
    return changes
