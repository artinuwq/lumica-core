from collections import Counter

from lumica.services.distribution import Policy, ServerState, UserState, plan_assignments

DAY = 24 * 3600


def S(pid, available=True, load=None, capacity=None):
    return ServerState(pid, available, load, capacity)


def apply(users, changes):
    by = {c.user_id: c for c in changes}
    return [
        UserState(u.user_id, u.candidates, by[u.user_id].order if u.user_id in by else u.current,
                  u.pinned, u.primary_since)
        for u in users
    ]


def new_users(n, cands=("a", "b")):
    return [UserState(i, tuple(cands)) for i in range(1, n + 1)]


def primaries(users):
    return Counter(u.current[0] for u in users)


def test_new_users_spread_evenly():
    users = apply(new_users(10), plan_assignments(new_users(10), [S("a"), S("b")], now=0))
    assert primaries(users) == {"a": 5, "b": 5}
    assert all(set(u.current) == {"a", "b"} and len(u.current) == 2 for u in users)


def test_new_users_prefer_less_loaded_server():
    changes = plan_assignments(new_users(1), [S("a", load=0.8), S("b", load=0.1)], now=0)
    assert changes[0].order == ("b", "a") and changes[0].reason == "new"


def test_capacity_is_respected_and_weights_shape_distribution():
    users = apply(new_users(9), plan_assignments(new_users(9), [S("a", capacity=6), S("b", capacity=3)], now=0))
    assert primaries(users) == {"a": 6, "b": 3}


def test_only_servers_from_user_subscription_are_used():
    u = [UserState(1, ("a",)), UserState(2, ("b", "c"))]
    ch = {c.user_id: c.order for c in plan_assignments(u, [S("a"), S("b"), S("c")], now=0)}
    assert ch[1] == ("a",) and set(ch[2]) == {"b", "c"} and "a" not in ch[2]


def test_unavailable_server_not_chosen_as_primary_but_kept_last():
    ch = plan_assignments(new_users(1), [S("a", available=False), S("b")], now=0)[0]
    assert ch.order == ("b", "a")


def test_existing_assignments_are_stable_between_runs():
    users = apply(new_users(8), plan_assignments(new_users(8), [S("a"), S("b")], now=0))
    assert plan_assignments(users, [S("a"), S("b")], now=10) == []


def test_small_load_fluctuations_do_not_move_users():
    servers = [S("a", load=0.55), S("b", load=0.20)]
    users = apply(new_users(6), plan_assignments(new_users(6), [S("a"), S("b")], now=0))
    assert plan_assignments(users, servers, now=10 * DAY) == []


def test_primary_failure_promotes_first_available_fallback():
    users = [UserState(1, ("a", "b", "c"), ("a", "b", "c"), primary_since=0)]
    ch = plan_assignments(users, [S("a", available=False), S("b"), S("c")], now=5)[0]
    assert ch.order[0] == "b" and ch.order[-1] == "a" and ch.reason == "failure" and ch.primary_changed


def test_recovery_does_not_move_users_back():
    users = [UserState(1, ("a", "b"), ("b", "a"), primary_since=0)]
    assert plan_assignments(users, [S("a"), S("b")], now=99 * DAY) == []


def test_pinned_primary_is_never_moved():
    users = [UserState(1, ("a", "b"), ("a", "b"), pinned=True, primary_since=0)]
    assert plan_assignments(users, [S("a", available=False, load=0.99), S("b")], now=99 * DAY) == []


def test_fallback_order_preserved_and_new_server_appended():
    users = [UserState(1, ("a", "b", "c", "d"), ("a", "c", "b"), primary_since=0)]
    ch = plan_assignments(users, [S("a"), S("b"), S("c"), S("d")], now=1)[0]
    assert ch.order == ("a", "c", "b", "d") and not ch.primary_changed


def test_removed_server_is_dropped_and_primary_reassigned():
    users = [UserState(1, ("b", "c"), ("a", "b", "c"), primary_since=0)]
    ch = plan_assignments(users, [S("a"), S("b"), S("c")], now=1)[0]
    assert "a" not in ch.order and ch.primary_changed and ch.reason == "set_changed"


def _loaded(n=10):
    users = [UserState(i, ("a", "b"), ("a", "b"), primary_since=0) for i in range(1, n + 1)]
    return users


def test_overload_moves_users_within_budget_and_cooldown():
    users = _loaded()
    servers = [S("a", load=0.95), S("b", load=0.20)]
    changes = plan_assignments(users, servers, Policy(max_moves_per_run=3), now=2 * DAY)
    assert len(changes) == 3 and all(c.reason == "overload" and c.order[0] == "b" for c in changes)
    # недавно назначенные не двигаются
    recent = [UserState(u.user_id, u.candidates, u.current, primary_since=2 * DAY - 60) for u in users]
    assert plan_assignments(recent, servers, Policy(), now=2 * DAY) == []


def test_overload_requires_clearly_better_alternative():
    users = [UserState(i, ("a", "b"), ("a", "b") if i <= 5 else ("b", "a"), primary_since=0) for i in range(1, 11)]
    assert plan_assignments(users, [S("a", load=0.95), S("b", load=0.93)], Policy(), now=2 * DAY) == []


def test_capacity_overflow_rebalances_to_roomier_server():
    users = _loaded(6)
    ch = plan_assignments(users, [S("a", capacity=3), S("b", capacity=10)], Policy(), now=2 * DAY)
    assert len(ch) == 3 and all(c.order[0] == "b" for c in ch)


def test_single_server_user_gets_only_that_server():
    ch = plan_assignments([UserState(1, ("a",))], [S("a", load=0.99), S("b")], now=0)[0]
    assert ch.order == ("a",)


def test_deterministic_regardless_of_input_order():
    users = new_users(7)
    a = plan_assignments(users, [S("a"), S("b")], now=0)
    b = plan_assignments(list(reversed(users)), [S("b"), S("a")], now=0)
    assert a == b


def test_users_without_candidates_are_ignored():
    assert plan_assignments([UserState(1, ())], [S("a")], now=0) == []
