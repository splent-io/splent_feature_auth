"""Failed logins, counted in the database every worker shares.

The login throttle used to keep its counters in each process, so with several
gunicorn workers a guesser's attempts were spread across as many budgets and
almost none of them was ever refused. One row per failure, in a table every
worker of every container sees. See splent_feature_auth.throttle.

Nothing is backfilled. The counters that existed lived in memory and are gone
with the processes that held them, which costs a guesser nothing they did not
already have.

Code that runs before this migration finds no table and counts in the process
as it used to, with one warning in the log, so deploying the image before
db:upgrade runs never breaks the login.

Revision ID: auth0003_throttle
Revises: auth0002_role
"""

import sqlalchemy as sa
from alembic import op

revision = "auth0003_throttle"
down_revision = "auth0002_role"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "auth_throttle_failure",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        # A keyed digest of what the failure counts against. Never the
        # address or the e-mail themselves.
        sa.Column("bucket", sa.String(length=64), nullable=False),
        # When the failure leaves its window, in seconds since the epoch.
        sa.Column("expires_at", sa.BigInteger(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    # "How many live failures does this bucket hold" reads this one.
    op.create_index(
        "ix_auth_throttle_failure_bucket_expires",
        "auth_throttle_failure",
        ["bucket", "expires_at"],
    )
    # "Which rows has nobody needed for a while" reads this one, on every
    # write, so expired rows go without a cron.
    op.create_index(
        "ix_auth_throttle_failure_expires", "auth_throttle_failure", ["expires_at"]
    )


def downgrade():
    op.drop_index("ix_auth_throttle_failure_expires", "auth_throttle_failure")
    op.drop_index("ix_auth_throttle_failure_bucket_expires", "auth_throttle_failure")
    op.drop_table("auth_throttle_failure")
