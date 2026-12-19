"""Bulk subscription: secret links and per-source snapshot cache.

Revision ID: 20261218_0005
Revises: 20261015_0004

Только добавляет таблицы; существующие данные не затрагиваются.
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "20261218_0005"
down_revision = "20261015_0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    tables = set(inspect(op.get_bind()).get_table_names())
    if "bulk_links" not in tables:
        op.create_table(
            "bulk_links",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("token", sa.String(64), nullable=False, unique=True),
            sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        )
        op.create_index("ix_bulk_links_user_id", "bulk_links", ["user_id"])
    if "bulk_source_cache" not in tables:
        op.create_table(
            "bulk_source_cache",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("source_key", sa.String(32), nullable=False),
            sa.Column("server_id", sa.String(36), nullable=True),
            sa.Column("links", sa.JSON(), nullable=False),
            sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("failures", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.UniqueConstraint("user_id", "source_key", name="uq_bulk_source_user_key"),
        )
        op.create_index("ix_bulk_source_cache_user_id", "bulk_source_cache", ["user_id"])


def downgrade() -> None:
    tables = set(inspect(op.get_bind()).get_table_names())
    if "bulk_source_cache" in tables:
        op.drop_index("ix_bulk_source_cache_user_id", table_name="bulk_source_cache")
        op.drop_table("bulk_source_cache")
    if "bulk_links" in tables:
        op.drop_index("ix_bulk_links_user_id", table_name="bulk_links")
        op.drop_table("bulk_links")
