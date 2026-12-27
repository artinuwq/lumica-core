from datetime import datetime, timedelta, timezone

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from lumica.domain.models import Base, Subscription, User
from lumica.services.bulk.service import has_active_subscription
from lumica.services.groups import add_member, create_group


def test_family_member_uses_admin_subscription_until_it_expires():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()
    admin, member, stranger = User(name="a"), User(name="m"), User(name="s")
    db.add_all([admin, member, stranger])
    db.flush()
    group = create_group(db, name="F", admin_user_id=admin.id)
    add_member(db, group, member.id)
    paid = Subscription(user_id=admin.id, status="active",
                        access_until=datetime.now(timezone.utc) + timedelta(days=5))
    db.add_all([paid, Subscription(user_id=member.id, status="draft")])
    db.flush()

    assert has_active_subscription(db, member.id)
    assert not has_active_subscription(db, stranger.id)
    paid.access_until = datetime.now(timezone.utc) - timedelta(days=1)
    db.flush()
    assert not has_active_subscription(db, member.id)
