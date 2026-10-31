"""The address as typed is compared exactly, in the database too (DM-15, ID-2).

``email`` kept the table's collation, utf8mb4_unicode_ci in a SPLENT
product, which ignores case, accents and width. Lookups stopped using it in
auth0004 (they compare ``email_canonical``, utf8mb4_bin), but its unique key
did not: an account could not take "üser@example.com" while another had
"user@example.com", although auth treats them as two addresses, and a
migration that writes accounts with SQL met a refusal auth would not have
made. Under utf8mb4_bin the key refuses only the very same text; another
case or width of an address in use is refused by email_canonical's, as
before, so every lookup stays as case-insensitive as it was.

Only MariaDB and MySQL have collations. Elsewhere it changes nothing.

THE ACCOUNTS THAT EXIST keep their addresses: two addresses the old
collation told apart are told apart by this one too.

THE DOWNGRADE puts the column back under the table's collation, what auth
created it with. Two accounts whose addresses that collation takes for one
(an accented spelling of another's, which this revision lets in) cannot
both keep theirs under its unique key: the downgrade stops before touching
the table and names them, so somebody decides which one keeps its address.

Revision ID: auth0009_email_collation
Revises: auth0008_must_reset_password
"""

import sys

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import mysql

revision = "auth0009_email_collation"
down_revision = "auth0008_must_reset_password"
branch_labels = None
depends_on = None

TABLE = "user"
COLUMN = "email"
EXACT = "utf8mb4_bin"
LENGTH = 256


class AddressesClash(Exception):
    """The downgrade cannot put the addresses back under the old collation.

    Not a RuntimeError: Flask-Migrate sends those to a logger Alembic's
    logging configuration disables, and splent db:downgrade would only say
    that something failed.
    """


def _has_collations(bind) -> bool:
    return bind.dialect.name in ("mysql", "mariadb")


def table_collation(bind) -> str:
    """The collation the table was created with, which the column had."""
    return bind.execute(
        sa.text(
            "SELECT TABLE_COLLATION FROM information_schema.TABLES "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = :table"
        ),
        {"table": TABLE},
    ).scalar_one()


def clashes_under(bind, collation: str) -> list[list[int]]:
    """The ids of the accounts whose addresses ``collation`` takes for one,
    a list for each address."""
    # The table, the column and the collation are this migration's constants.
    rows = bind.execute(
        sa.text(  # splent: allow sql-from-string
            f"SELECT GROUP_CONCAT(id ORDER BY id) FROM `{TABLE}` "
            f"WHERE {COLUMN} IS NOT NULL "
            f"GROUP BY {COLUMN} COLLATE {collation} HAVING COUNT(*) > 1"
        )
    ).scalars()
    return [[int(i) for i in ids.split(",")] for ids in rows]


def _email_type(collation: str):
    charset = collation.split("_", 1)[0]
    return mysql.VARCHAR(LENGTH, charset=charset, collation=collation)


def upgrade():
    bind = op.get_bind()
    if not _has_collations(bind):
        return
    op.alter_column(
        TABLE,
        COLUMN,
        existing_type=sa.String(LENGTH),
        type_=_email_type(EXACT),
        existing_nullable=True,
    )


def downgrade():
    bind = op.get_bind()
    if not _has_collations(bind):
        return
    collation = table_collation(bind)
    # Decided before the ALTER, which MariaDB commits on its own.
    clashes = clashes_under(bind, collation)
    if clashes:
        listed = "; ".join(
            f"accounts {', '.join(str(i) for i in ids)}" for ids in clashes
        )
        message = (
            f"auth0009_email_collation cannot put email back under {collation}: "
            f"it takes the addresses of {listed} for one. Change or remove all "
            "but one of each (splent feature:auth list-users shows them), then "
            "run the downgrade again."
        )
        print(message, file=sys.stderr)
        raise AddressesClash(message)
    op.alter_column(
        TABLE,
        COLUMN,
        existing_type=_email_type(EXACT),
        type_=_email_type(collation),
        existing_nullable=True,
    )
