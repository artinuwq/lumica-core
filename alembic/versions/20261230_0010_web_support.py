"""Web support: credentials, web sessions, tickets, admin MFA and audit log.

Revision ID: 20261230_0010
Revises: 20261228_0009
"""

from alembic import op

from lumica.domain import models

revision = "20261230_0010"
down_revision = "20261228_0009"
branch_labels = None
depends_on = None

_TABLES = (
    models.SupportTicket,
    models.SupportCredential,
    models.WebSession,
    models.SupportMessage,
    models.SupportAttachment,
    models.AdminMfa,
    models.AccountClaim,
    models.AdminAuditLog,
)


def upgrade() -> None:
    for model in _TABLES:
        model.__table__.create(op.get_bind(), checkfirst=True)


def downgrade() -> None:
    for model in reversed(_TABLES):
        model.__table__.drop(op.get_bind(), checkfirst=True)
