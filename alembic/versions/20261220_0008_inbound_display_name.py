"""Panel inbounds: friendly display name shown to users in the multi-subscription.

Revision ID: 20261220_0008
Revises: 20261219_0007

Добавляет одну необязательную колонку; существующие данные не затрагиваются.
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "20261220_0008"
down_revision = "20261219_0007"
branch_labels = None
depends_on = None


def _columns() -> set[str]:
    return {c["name"] for c in inspect(op.get_bind()).get_columns("panel_inbounds")}


def upgrade() -> None:
    if "display_name" not in _columns():
        op.add_column("panel_inbounds", sa.Column("display_name", sa.String(64), nullable=True))


def downgrade() -> None:
    if "display_name" in _columns():
        with op.batch_alter_table("panel_inbounds") as batch:
            batch.drop_column("display_name")
