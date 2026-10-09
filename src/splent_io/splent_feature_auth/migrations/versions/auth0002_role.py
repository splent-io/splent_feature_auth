"""Add role to user (shared authorization vocabulary for role_required).

New rows default to "user" (least privilege). Until this column existed every
authenticated account could reach every admin screen, so the accounts that
already exist need a role, and only the operator knows which one.

AUTH_MIGRATION_LEGACY_ROLE gives it. When it is empty the migration decides
only where there is nothing to decide: no accounts, or a single one (the old
one-admin setup), which stays admin. With several accounts it stops before
touching the table, because in a product where strangers can sign up making
them all admins would hand out the panel. Set it to "user" there and promote
the staff with "splent feature:auth set-role", or to "admin" to keep every
existing account as an administrator. The number of backfilled accounts is
printed so the promotion is never silent.

Revision ID: auth0002_role
Revises: 990210b54b52
"""

import os

import sqlalchemy as sa
from alembic import op

revision = "auth0002_role"
down_revision = "990210b54b52"
branch_labels = None
depends_on = None


LEGACY_ROLE_ENV = "AUTH_MIGRATION_LEGACY_ROLE"


def legacy_role(existing_users: int, configured: str | None) -> str | None:
    """The role for the accounts that exist before this migration.

    None when there are none. Raises RuntimeError when there are several and
    nobody said which role they get.
    """
    role = (configured or "").strip()
    if role:
        return role
    if existing_users == 0:
        return None
    if existing_users == 1:
        return "admin"
    raise RuntimeError(
        f"auth0002_role found {existing_users} existing accounts and "
        f"{LEGACY_ROLE_ENV} is empty, so it does not know which role they get. "
        f"Set {LEGACY_ROLE_ENV}=user if people can sign up on their own, then "
        f"promote your staff with 'splent feature:auth set-role <email> admin'. "
        f"Set {LEGACY_ROLE_ENV}=admin to keep every existing account as an "
        f"administrator. Then run the migration again."
    )


def upgrade():
    connection = op.get_bind()
    existing = (
        connection.execute(
            sa.select(sa.func.count()).select_from(sa.table("user"))
        ).scalar()
        or 0
    )
    # Decide before any DDL: MariaDB cannot roll an added column back, so a
    # refusal after add_column would leave the table half migrated.
    role = legacy_role(existing, os.getenv(LEGACY_ROLE_ENV))
    op.add_column(
        "user",
        sa.Column("role", sa.String(length=32), nullable=False, server_default="user"),
    )
    if role is None:
        return
    user_table = sa.table("user", sa.column("role", sa.String(length=32)))
    result = connection.execute(user_table.update().values(role=role))
    print(
        f"auth0002_role: {result.rowcount} existing user(s) backfilled to "
        f"role '{role}'. Review them with 'splent feature:auth list-users'."
    )


def downgrade():
    op.drop_column("user", "role")
