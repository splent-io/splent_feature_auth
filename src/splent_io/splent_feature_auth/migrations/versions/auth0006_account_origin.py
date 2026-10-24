"""Where an account came from, how its address was proved, and whether its
password is one somebody knows.

``account_origin`` says whether the account was opened here ("local"),
through a provider (its name) or carried over from an older site
("legacy_v2"). An account carried over signs in with its address
unconfirmed, and confirms it before changing it, linking a provider,
creating a token that writes or publishing (models.User.may_act_sensitively).
A migration that brings accounts from an older site writes "legacy_v2"
itself; nothing here guesses it.

``email_verified_via`` says how the address was proved: a confirmation link,
a reset link, a provider, an administrator, or what a migration found
(``legacy_reset``, ``legacy_github``).

``has_usable_password`` is False for an account whose password nobody knows,
one a provider opened, so the last provider it signs in with is never
disconnected from it.

THE ACCOUNTS THAT EXIST get no origin and no proof (NULL: nobody recorded
them), and a usable password, which is what every account was taken to have
until now. An account a provider opened before this keeps being able to
disconnect its last provider, as it always could, and gets a password with
a reset link.

THE DOWNGRADE drops the three columns. What they recorded is lost, and an
account carried over unconfirmed is then kept out wherever the product
confirms addresses, until its link is followed.

Revision ID: auth0006_account_origin
Revises: auth0005_one_time_tokens
"""

import sqlalchemy as sa
from alembic import op

revision = "auth0006_account_origin"
down_revision = "auth0005_one_time_tokens"
branch_labels = None
depends_on = None

TABLE = "user"


def upgrade():
    op.add_column(TABLE, sa.Column("account_origin", sa.String(32), nullable=True))
    op.add_column(TABLE, sa.Column("email_verified_via", sa.String(32), nullable=True))
    op.add_column(
        TABLE,
        sa.Column(
            "has_usable_password",
            sa.Boolean(),
            nullable=False,
            server_default=sa.true(),
        ),
    )


def downgrade():
    op.drop_column(TABLE, "has_usable_password")
    op.drop_column(TABLE, "email_verified_via")
    op.drop_column(TABLE, "account_origin")
