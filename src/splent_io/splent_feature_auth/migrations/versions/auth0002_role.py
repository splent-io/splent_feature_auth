"""Add role to user (shared authorization vocabulary for role_required).

New rows default to "user" (least privilege). Until this column existed every
authenticated account could reach every admin screen, so the accounts that
already exist need a role, and only the operator knows which one.

AUTH_MIGRATION_LEGACY_ROLE gives it. When it is empty the migration decides
only where there is nothing to decide. With no accounts there is nothing to
backfill, and a single account (the old one-admin setup) stays admin. With
several accounts it stops before touching the table, because in a product
where strangers can sign up making them all admins would hand out the panel.
The operator then declares the variable in the product's [tool.splent.config]
as "user" or "admin" and brings it into the environment this migration
reads. In development splent product:env --merge --dev does that, then
splent db:upgrade runs again. In production splent product:build writes it
to docker/.env.deploy.example, splent product:deploy brings it into
docker/.env.deploy, and the container applies the migration when it starts.
With "user", the staff is promoted afterwards with "splent feature:auth set-role". The number of
backfilled accounts is printed so the promotion is never silent.

Revision ID: auth0002_role
Revises: 990210b54b52
"""

import os
import sys

import sqlalchemy as sa
from alembic import op

revision = "auth0002_role"
down_revision = "990210b54b52"
branch_labels = None
depends_on = None


LEGACY_ROLE_ENV = "AUTH_MIGRATION_LEGACY_ROLE"
# Kept in step with splent_feature_auth.models.ROLES. A migration does not
# import the feature's models, since they follow the latest schema.
ROLES = ("admin", "staff", "user")


class LegacyRoleUndecided(Exception):
    """The migration cannot tell which role the existing accounts get.

    Deliberately not a RuntimeError. Flask-Migrate catches RuntimeError and
    sends it to a logger that Alembic's logging configuration disables, so
    splent db:upgrade would only report a generic failure.
    """


def _how_to_decide() -> str:
    # The migration reads the environment, not the product's pyproject, so
    # declaring the value is not enough on its own: it has to be carried into
    # the environment the migration runs in before db:upgrade is run again.
    return (
        f"Declare {LEGACY_ROLE_ENV} in the product's [tool.splent.config], as "
        f'"user" if people can sign up on their own or "admin" to keep every '
        f"existing account as an administrator. Then bring it into the "
        f"environment this migration reads. In development run "
        f"splent product:env --merge --dev and then splent db:upgrade again. "
        f"In production splent product:build writes it to "
        f"docker/.env.deploy.example, splent product:deploy brings it into "
        f"docker/.env.deploy, and the container applies the migration when "
        f"it starts. With user, promote your staff afterwards with "
        f"splent feature:auth set-role <email> admin."
    )


def legacy_role(existing_users: int, configured: str | None) -> str | None:
    """The role for the accounts that exist before this migration.

    None when there is nothing to backfill. Raises LegacyRoleUndecided when
    the configured role is not one of ROLES, or when there are several
    accounts and no role is configured.
    """
    role = (configured or "").strip()
    if role and role not in ROLES:
        raise LegacyRoleUndecided(
            f"auth0002_role cannot use {LEGACY_ROLE_ENV}={role!r}, which is not "
            f"one of {', '.join(ROLES)}. {_how_to_decide()}"
        )
    if existing_users == 0:
        return None
    if role:
        return role
    if existing_users == 1:
        return "admin"
    raise LegacyRoleUndecided(
        f"auth0002_role found {existing_users} existing accounts and "
        f"{LEGACY_ROLE_ENV} is empty, so it does not know which role they "
        f"get. {_how_to_decide()}"
    )


def upgrade():
    connection = op.get_bind()
    user_id = sa.column("id", sa.Integer)
    existing, last_id = connection.execute(
        sa.select(sa.func.count(), sa.func.max(user_id)).select_from(sa.table("user"))
    ).one()
    # Decide before any DDL: MariaDB cannot roll an added column back, so a
    # refusal after add_column would leave the table half migrated.
    try:
        role = legacy_role(existing or 0, os.getenv("AUTH_MIGRATION_LEGACY_ROLE"))
    except LegacyRoleUndecided as err:
        print(str(err), file=sys.stderr)
        raise
    op.add_column(
        "user",
        sa.Column("role", sa.String(length=32), nullable=False, server_default="user"),
    )
    if role is None:
        return
    # Only the rows counted above. ADD COLUMN commits on MariaDB, so a row
    # created meanwhile is new and keeps the "user" default.
    user_table = sa.table(
        "user", sa.column("id", sa.Integer), sa.column("role", sa.String(length=32))
    )
    result = connection.execute(
        user_table.update().where(user_table.c.id <= last_id).values(role=role)
    )
    print(
        f"auth0002_role: {result.rowcount} existing user(s) backfilled to "
        f"role '{role}'. Review them with 'splent feature:auth list-users'."
    )


def downgrade():
    op.drop_column("user", "role")
