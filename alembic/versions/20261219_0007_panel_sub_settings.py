"""Panels: stored subscription address (subPort/subPath/subJsonPath discovered from 3x-ui).

Revision ID: 20261219_0007
Revises: 20261218_0006

Добавляет одну необязательную колонку; существующие данные не затрагиваются.
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "20261219_0007"
down_revision = "20261218_0006"
branch_labels = None
depends_on = None


def _columns() -> set[str]:
    return {c["name"] for c in inspect(op.get_bind()).get_columns("panels")}


def upgrade() -> None:
    if "sub_settings" not in _columns():
        op.add_column("panels", sa.Column("sub_settings", sa.JSON(), nullable=True))


def downgrade() -> None:
    if "sub_settings" in _columns():
        with op.batch_alter_table("panels") as batch:
            batch.drop_column("sub_settings")
