"""Whether the owner has to choose a new password before signing in again.

``must_reset_password`` keeps an account out until its owner sets a new
password with a reset link, which the next sign-in with the right password
mails (models.User). An administrator sets it, on the accounts screen or
with ``splent feature:auth require-password-reset``, and so does a migration
that carries over a password it cannot trust, with a plain UPDATE.

THE ACCOUNTS THAT EXIST come in without it: nothing asked them for a new
password.

THE DOWNGRADE drops the column. An account that was waiting for a new
password signs in with its old one again.

Revision ID: auth0008_must_reset_password
Revises: auth0007_service_account
"""

import sqlalchemy as sa
from alembic import op

revision = "auth0008_must_reset_password"
down_revision = "auth0007_service_account"
branch_labels = None
depends_on = None

TABLE = "user"


def upgrade():
    op.add_column(
        TABLE,
        sa.Column(
            "must_reset_password",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )


def downgrade():
    op.drop_column(TABLE, "must_reset_password")
