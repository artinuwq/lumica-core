"""Server load samples, per-user server priority and assignment journal.

Revision ID: 20261218_0006
Revises: 20261218_0005

Только добавляет таблицы; существующие данные не затрагиваются.
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "20261218_0006"
down_revision = "20261218_0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    tables = set(inspect(op.get_bind()).get_table_names())
    if "server_load_samples" not in tables:
        op.create_table(
            "server_load_samples",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("panel_id", sa.String(36), sa.ForeignKey("panels.id", ondelete="CASCADE"), nullable=False),
            sa.Column("sampled_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("ok", sa.Boolean(), nullable=False),
            sa.Column("cpu_pct", sa.Float(), nullable=True),
            sa.Column("mem_pct", sa.Float(), nullable=True),
            sa.Column("net_up_bps", sa.Float(), nullable=True),
            sa.Column("net_down_bps", sa.Float(), nullable=True),
            sa.Column("tcp_count", sa.Integer(), nullable=True),
            sa.Column("udp_count", sa.Integer(), nullable=True),
            sa.Column("online_clients", sa.Integer(), nullable=True),
        )
        op.create_index("ix_server_load_samples_panel_time", "server_load_samples", ["panel_id", "sampled_at"])
    if "user_server_priority" not in tables:
        op.create_table(
            "user_server_priority",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("panel_id", sa.String(36), sa.ForeignKey("panels.id", ondelete="CASCADE"), nullable=False),
            sa.Column("position", sa.Integer(), nullable=False),
            sa.Column("pinned", sa.Boolean(), nullable=False, server_default=sa.text("0")),
            sa.Column("primary_since", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.UniqueConstraint("user_id", "panel_id", name="uq_user_server_priority"),
        )
        op.create_index("ix_user_server_priority_user_id", "user_server_priority", ["user_id"])
    if "server_assignment_events" not in tables:
        op.create_table(
            "server_assignment_events",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("action", sa.String(16), nullable=False),
            sa.Column("reason", sa.String(16), nullable=False),
            sa.Column("from_panel", sa.String(36), nullable=True),
            sa.Column("to_panel", sa.String(36), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        )
        op.create_index("ix_server_assignment_events_user_id", "server_assignment_events", ["user_id"])


def downgrade() -> None:
    tables = set(inspect(op.get_bind()).get_table_names())
    for table, index in (
        ("server_assignment_events", "ix_server_assignment_events_user_id"),
        ("user_server_priority", "ix_user_server_priority_user_id"),
        ("server_load_samples", "ix_server_load_samples_panel_time"),
    ):
        if table in tables:
            op.drop_index(index, table_name=table)
            op.drop_table(table)
