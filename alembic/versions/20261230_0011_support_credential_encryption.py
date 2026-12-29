"""Store support keys encrypted so they can be shown again in Telegram.

Revision ID: 20261230_0011
Revises: 20261230_0010
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "20261230_0011"
down_revision = "20261230_0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Revision 0010 creates tables from current ORM metadata on a fresh install,
    # so the column may already exist there. Existing installations need ALTER TABLE.
    columns = {column["name"] for column in inspect(op.get_bind()).get_columns("support_credentials")}
    if "key_enc" not in columns:
        op.add_column("support_credentials", sa.Column("key_enc", sa.String(), nullable=True))


def downgrade() -> None:
    op.drop_column("support_credentials", "key_enc")
