"""По какой подписке пользователю открыт доступ."""

from __future__ import annotations

from lumica.domain.models import Group, Subscription, User


def _latest(db, user_id: int) -> Subscription | None:
    return (
        db.query(Subscription)
        .filter(Subscription.user_id == user_id)
        .order_by(Subscription.id.desc())
        .first()
    )


def access_subscription(db, user_id: int) -> Subscription | None:
    """Своя последняя подписка. Участник семьи без своей (или только с черновиком)
    живёт по подписке администратора. Активна ли она, проверяет вызывающий."""
    own = _latest(db, user_id)
    if own is not None and (own.status or "").strip().lower() != "draft":
        return own
    user = db.query(User).filter(User.id == user_id).first()
    group = db.query(Group).filter(Group.id == user.group_id).first() if user and user.group_id else None
    if group is None or group.admin_user_id in (None, user_id):
        return own
    return _latest(db, group.admin_user_id)
