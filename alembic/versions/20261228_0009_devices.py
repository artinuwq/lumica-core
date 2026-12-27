"""Devices: merged devices, raw HWID records and manual splits.

Revision ID: 20261228_0009
Revises: 20261220_0008
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "20261228_0009"
down_revision = "20261220_0008"
branch_labels = None
depends_on = None


def _user_fk():
    return sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False)


def upgrade() -> None:
    existing = set(inspect(op.get_bind()).get_table_names())
    if "devices" not in existing:
        op.create_table(
            "devices",
            sa.Column("id", sa.Integer, primary_key=True),
            _user_fk(),
            sa.Column("auto_merged", sa.Boolean, nullable=False, server_default=sa.text("0")),
        )
    if "device_records" not in existing:
        op.create_table(
            "device_records",
            sa.Column("id", sa.Integer, primary_key=True),
            _user_fk(),
            sa.Column("device_id", sa.Integer, sa.ForeignKey("devices.id", ondelete="SET NULL"), nullable=True),
            sa.Column("source", sa.String(128), nullable=False),
            sa.Column("fingerprint", sa.String(64), nullable=False),
            sa.Column("app", sa.String(32), nullable=True),
            sa.Column("user_agent", sa.String(512), nullable=True),
            sa.Column("device_os", sa.String(512), nullable=True),
            sa.Column("os_version", sa.String(512), nullable=True),
            sa.Column("device_model", sa.String(512), nullable=True),
            sa.Column("ips", sa.JSON, nullable=True),
            sa.Column("first_seen", sa.BigInteger, nullable=False),
            sa.Column("last_seen", sa.BigInteger, nullable=False),
            sa.UniqueConstraint("user_id", "source", "fingerprint", name="uq_device_record"),
        )
    if "device_splits" not in existing:
        op.create_table(
            "device_splits",
            sa.Column("id", sa.Integer, primary_key=True),
            _user_fk(),
            sa.Column("fingerprint_a", sa.String(64), nullable=False),
            sa.Column("fingerprint_b", sa.String(64), nullable=False),
            sa.UniqueConstraint("user_id", "fingerprint_a", "fingerprint_b", name="uq_device_split"),
        )


def downgrade() -> None:
    for name in ("device_splits", "device_records", "devices"):
        op.drop_table(name)
