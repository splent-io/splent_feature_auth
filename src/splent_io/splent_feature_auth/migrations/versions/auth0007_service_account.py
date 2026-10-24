"""Whether a program signs in with the account rather than a person.

``is_service_account`` marks the account of a machine client (a
marketplace's, a CI job's). auth treats it like any other account, and
other features may treat it specially: apikeys keeps its tokens through a
new password or a switch off (models.User).

THE ACCOUNTS THAT EXIST are people's accounts: the column comes in off for
every one of them. An administrator marks the client's account afterwards,
on the accounts screen or with ``splent feature:auth set-service-account``.

THE DOWNGRADE drops the column. Which accounts were service accounts is
lost, and the features that spared them treat them as anyone's again.

Revision ID: auth0007_service_account
Revises: auth0006_account_origin
"""

import sqlalchemy as sa
from alembic import op

revision = "auth0007_service_account"
down_revision = "auth0006_account_origin"
branch_labels = None
depends_on = None

TABLE = "user"


def upgrade():
    op.add_column(
        TABLE,
        sa.Column(
            "is_service_account",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )


def downgrade():
    op.drop_column(TABLE, "is_service_account")
