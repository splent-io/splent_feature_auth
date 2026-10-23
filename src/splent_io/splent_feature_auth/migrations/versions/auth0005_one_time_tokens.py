"""One-time tokens for the links auth's features mail (see tokens.py).

The reset and confirmation links were signed values that carried an
address, stayed valid until they expired however often they were followed,
and, for reset, sat in clear in a table of their own. This table keeps the
SHA-256 of a random token with its account, purpose, the address it went to,
its expiry and the moment it was used, so each link works once.

Nothing is backfilled: the old links are not tokens of this table, and the
pages they open say the link has expired, which is what a new one is for.
The rows go with their account (ON DELETE CASCADE), and the downgrade drops
the table, which only holds links that would be useless afterwards anyway.

Revision ID: auth0005_one_time_tokens
Revises: auth0004_account_state
"""

import sqlalchemy as sa
from alembic import op

revision = "auth0005_one_time_tokens"
down_revision = "auth0004_account_state"
branch_labels = None
depends_on = None

TABLE = "auth_token"


def upgrade():
    op.create_table(
        TABLE,
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("purpose", sa.String(length=32), nullable=False),
        # The SHA-256 of the token, never the token.
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("target", sa.String(length=256), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
        sa.Column("used_at", sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["user.id"],
            name="fk_auth_token_user_id_user",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("uq_auth_token_hash", TABLE, ["token_hash"], unique=True)
    op.create_index("ix_auth_token_user_purpose", TABLE, ["user_id", "purpose"])
    op.create_index("ix_auth_token_expires", TABLE, ["expires_at"])


def downgrade():
    op.drop_table(TABLE)
