"""Verified apart from switched off, a canonical address, and session versions.

``active`` meant two things at once: that the address was confirmed and that
an administrator had not switched the account off. So a confirmation link
still in a mailbox reopened an account an administrator had closed, and
nothing recorded whether an address had ever been confirmed. It becomes two
columns, ``email_verified_at`` and ``disabled_at``, and models.User.active
is computed from them.

Every lookup by address compared under the table's collation, which on
MariaDB ignores accents and width, so a reset link asked for "üser@" opened
the account of "user@". ``email_canonical`` (NFKC and casefold) is compared
byte for byte, under utf8mb4_bin, and is unique.

Also ``pending_email`` (an address change waiting for its link),
``last_login_at``, ``password_changed_at``, and ``session_version``, which
every session and remember-me cookie carries so raising it ends them.

THE ACCOUNTS THAT EXIST keep their state:

- an active account is verified, as of when it was created, and switched on;
- an inactive one is, where the product confirms addresses, an account
  waiting for its link: unverified and switched on, so the link (or a new
  one) still opens it. Where nothing confirms addresses an account could
  only be inactive because an administrator switched it off, so it is
  switched off, as of this migration.

Whether the product confirms addresses is AUTH_REQUIRE_VERIFIED_EMAIL when
the environment sets it, and otherwise whether splent_feature_confirmemail
has migrated this database, which is what auth decides at runtime too.
AUTH_MIGRATION_INACTIVE_ACCOUNTS ("pending" or "disabled") overrides the
reading of inactive accounts.

Two accounts whose addresses only differ in case or width cannot share a
canonical address. The migration counts them before touching the table and
stops, naming the accounts, so somebody decides which one keeps the address.

THE DOWNGRADE puts ``active`` back from the two columns (switched on, and
verified unless nothing confirms addresses) and drops the rest. What the old
schema cannot hold is lost: the dates, the canonical addresses, which are
recomputed, an address change waiting for its link, which is cancelled, and
the difference between switched off and waiting for a link. Where addresses
are confirmed, an upgrade after a downgrade reads every inactive account as
waiting unless AUTH_MIGRATION_INACTIVE_ACCOUNTS=disabled says otherwise.

The canonical form is copied here rather than imported: a migration must
keep doing what it did when it was written, whatever the model becomes.

Revision ID: auth0004_account_state
Revises: auth0003_throttle
"""

import os
import sys
import unicodedata
from datetime import datetime, timezone

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import mysql

revision = "auth0004_account_state"
down_revision = "auth0003_throttle"
branch_labels = None
depends_on = None

TABLE = "user"
UNIQUE_CANONICAL = "uq_user_email_canonical"
CONFIRMEMAIL_VERSION_TABLE = "alembic_splent_feature_confirmemail"
INACTIVE_ENV = "AUTH_MIGRATION_INACTIVE_ACCOUNTS"
REQUIRE_ENV = "AUTH_REQUIRE_VERIFIED_EMAIL"

CANONICAL_TYPE = sa.String(256).with_variant(
    mysql.VARCHAR(256, charset="utf8mb4", collation="utf8mb4_bin"), "mysql", "mariadb"
)

NEW_COLUMNS = (
    "email_canonical",
    "pending_email",
    "email_verified_at",
    "disabled_at",
    "last_login_at",
    "password_changed_at",
    "session_version",
)


class AccountStateUndecided(Exception):
    """The migration cannot carry the accounts over as they are.

    Not a RuntimeError: Flask-Migrate sends those to a logger Alembic's
    logging configuration disables, and splent db:upgrade would only say
    that something failed.
    """


def canonical_email(value):
    """NFKC, casefold, NFKC: models.canonical_email as of this revision."""
    if value is None:
        return None
    text = unicodedata.normalize("NFKC", str(value)).strip()
    if not text:
        return None
    return unicodedata.normalize("NFKC", text.casefold())


def canonical_clashes(rows) -> dict:
    """The canonical addresses more than one account would share, each with
    the ids of those accounts. ``rows`` are (id, email) pairs."""
    seen: dict = {}
    for user_id, email in rows:
        canonical = canonical_email(email)
        if canonical is not None:
            seen.setdefault(canonical, []).append(user_id)
    return {canonical: ids for canonical, ids in seen.items() if len(ids) > 1}


def _setting(name: str):
    value = (os.getenv(name) or "").strip().lower()
    if value in ("1", "true", "yes", "on"):
        return True
    if value in ("0", "false", "no", "off"):
        return False
    return None


def confirms_addresses(bind) -> bool:
    """Whether the product keeps unverified accounts out, as auth reads it
    at runtime: AUTH_REQUIRE_VERIFIED_EMAIL, else confirmemail installed."""
    required = _setting(REQUIRE_ENV)
    if required is not None:
        return required
    return sa.inspect(bind).has_table(CONFIRMEMAIL_VERSION_TABLE)


def inactive_means_pending(bind) -> bool:
    """How an inactive account is carried over: waiting for its link (True)
    or switched off (False)."""
    configured = (os.getenv(INACTIVE_ENV) or "").strip().lower()
    if configured == "pending":
        return True
    if configured == "disabled":
        return False
    if configured:
        raise AccountStateUndecided(
            f"auth0004_account_state cannot use {INACTIVE_ENV}={configured!r}. "
            'Use "pending" (inactive accounts wait for their confirmation '
            'link) or "disabled" (an administrator switched them off), or '
            "leave it empty to let the migration decide."
        )
    return confirms_addresses(bind)


def carried_state(active, created_at, pending: bool, now: datetime) -> dict:
    """email_verified_at and disabled_at for an account that had ``active``."""
    if active:
        return {"email_verified_at": created_at or now, "disabled_at": None}
    if pending:
        return {"email_verified_at": None, "disabled_at": None}
    return {"email_verified_at": None, "disabled_at": now}


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _user_table(*columns):
    return sa.table(TABLE, sa.column("id", sa.Integer), *columns)


def upgrade():
    bind = op.get_bind()
    old = _user_table(
        sa.column("email", sa.String),
        sa.column("active", sa.Boolean),
        sa.column("created_at", sa.DateTime),
    )
    rows = bind.execute(
        sa.select(old.c.id, old.c.email, old.c.active, old.c.created_at)
    ).all()

    # Everything is decided before the first DDL: MariaDB commits each
    # ALTER on its own, so a refusal after one would leave the table half
    # migrated.
    clashes = canonical_clashes((row.id, row.email) for row in rows)
    if clashes:
        listed = "; ".join(
            f"{canonical}: accounts {', '.join(str(i) for i in ids)}"
            for canonical, ids in sorted(clashes.items())
        )
        message = (
            "auth0004_account_state found accounts whose addresses only differ "
            "in case or width, which cannot share one canonical address: "
            f"{listed}. Change or remove all but one of each (splent "
            "feature:auth list-users shows them), then run db:upgrade again."
        )
        print(message, file=sys.stderr)
        raise AccountStateUndecided(message)
    try:
        pending = inactive_means_pending(bind)
    except AccountStateUndecided as err:
        print(str(err), file=sys.stderr)
        raise

    op.add_column(TABLE, sa.Column("email_canonical", CANONICAL_TYPE, nullable=True))
    op.add_column(TABLE, sa.Column("pending_email", sa.String(256), nullable=True))
    op.add_column(TABLE, sa.Column("email_verified_at", sa.DateTime(), nullable=True))
    op.add_column(TABLE, sa.Column("disabled_at", sa.DateTime(), nullable=True))
    op.add_column(TABLE, sa.Column("last_login_at", sa.DateTime(), nullable=True))
    op.add_column(TABLE, sa.Column("password_changed_at", sa.DateTime(), nullable=True))
    op.add_column(
        TABLE,
        sa.Column("session_version", sa.Integer(), nullable=False, server_default="1"),
    )

    new = _user_table(
        sa.column("email_canonical", sa.String),
        sa.column("email_verified_at", sa.DateTime),
        sa.column("disabled_at", sa.DateTime),
    )
    now = _now()
    counts = {"verified": 0, "waiting": 0, "switched off": 0}
    for row in rows:
        state = carried_state(row.active, row.created_at, pending, now)
        bind.execute(
            new.update()
            .where(new.c.id == row.id)
            .values(email_canonical=canonical_email(row.email), **state)
        )
        if state["disabled_at"] is not None:
            counts["switched off"] += 1
        elif state["email_verified_at"] is None:
            counts["waiting"] += 1
        else:
            counts["verified"] += 1

    op.create_index(UNIQUE_CANONICAL, TABLE, ["email_canonical"], unique=True)
    op.drop_column(TABLE, "active")
    if rows:
        print(
            "auth0004_account_state: "
            + ", ".join(f"{n} {label}" for label, n in counts.items())
            + ". Review them with 'splent feature:auth list-users'."
        )


def downgrade():
    bind = op.get_bind()
    confirms = confirms_addresses(bind)
    state = _user_table(
        sa.column("email_verified_at", sa.DateTime),
        sa.column("disabled_at", sa.DateTime),
        sa.column("active", sa.Boolean),
    )

    op.add_column(
        TABLE,
        sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.true()),
    )
    opened = state.c.disabled_at.is_(None)
    if confirms:
        opened = sa.and_(opened, state.c.email_verified_at.isnot(None))
    bind.execute(
        state.update().values(active=sa.case((opened, sa.true()), else_=sa.false()))
    )
    # auth0001 created the column without a server default.
    op.alter_column(
        TABLE,
        "active",
        existing_type=sa.Boolean(),
        existing_nullable=False,
        server_default=None,
    )

    op.drop_index(UNIQUE_CANONICAL, TABLE)
    for column in reversed(NEW_COLUMNS):
        op.drop_column(TABLE, column)
