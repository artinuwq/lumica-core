"""Admin WebAuthn passkeys and one-time per-session challenges.

Revision ID: 20261230_0012
Revises: 20261230_0011
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "20261230_0012"
down_revision = "20261230_0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = inspect(bind)
    columns = {column["name"] for column in inspector.get_columns("web_sessions")}
    with op.batch_alter_table("web_sessions") as batch:
        if "webauthn_challenge" not in columns:
            batch.add_column(sa.Column("webauthn_challenge", sa.String(length=128), nullable=True))
        if "webauthn_purpose" not in columns:
            batch.add_column(sa.Column("webauthn_purpose", sa.String(length=24), nullable=True))
        if "webauthn_expires_at" not in columns:
            batch.add_column(sa.Column("webauthn_expires_at", sa.DateTime(timezone=True), nullable=True))

    if "admin_passkeys" not in set(inspect(bind).get_table_names()):
        op.create_table(
            "admin_passkeys",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("credential_id", sa.String(length=1024), nullable=False, unique=True),
            sa.Column("public_key", sa.Text(), nullable=False),
            sa.Column("sign_count", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
            sa.Column("transports", sa.JSON(), nullable=True),
            sa.Column("device_type", sa.String(length=32), nullable=True),
            sa.Column("backed_up", sa.Boolean(), nullable=False, server_default=sa.text("0")),
            sa.Column("name", sa.String(length=120), nullable=False, server_default=sa.text("'Passkey'")),
            sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        )
        op.create_index("ix_admin_passkeys_user", "admin_passkeys", ["user_id"])


def downgrade() -> None:
    bind = op.get_bind()
    if "admin_passkeys" in set(inspect(bind).get_table_names()):
        op.drop_index("ix_admin_passkeys_user", table_name="admin_passkeys")
        op.drop_table("admin_passkeys")
    columns = {column["name"] for column in inspect(bind).get_columns("web_sessions")}
    with op.batch_alter_table("web_sessions") as batch:
        for name in ("webauthn_expires_at", "webauthn_purpose", "webauthn_challenge"):
            if name in columns:
                batch.drop_column(name)
