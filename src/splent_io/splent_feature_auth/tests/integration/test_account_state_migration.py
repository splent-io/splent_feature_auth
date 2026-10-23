"""auth0004_account_state against the test database, up, down and up again.

Each test rebuilds the user table as auth0003 left it (with its active
column), fills it, and runs the migration's upgrade and downgrade on it the
way Alembic does. The tables go back to what the models say when the test
ends.
"""

import importlib.util
from datetime import datetime
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from splent_framework.db import db
from splent_framework.fixtures.fixtures import _reset_db

VERSIONS = Path(__file__).resolve().parents[2] / "migrations" / "versions"
TABLE = "user"
CREATED = datetime(2024, 5, 1, 12, 0, 0)


def _load(filename):
    spec = importlib.util.spec_from_file_location(
        f"{filename[:-3]}_under_test", VERSIONS / filename
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FIRST = _load("990210b54b52_splent_feature_auth.py")
ROLE = _load("auth0002_role.py")
MIGRATION = _load("auth0004_account_state.py")


def _run(module, step):
    # The ORM session lets go of the table first, or MariaDB makes the
    # ALTER wait for it.
    db.session.remove()
    with db.engine.connect() as connection:
        with Operations.context(MigrationContext.configure(connection)):
            getattr(module, step)()
        connection.commit()


def _columns():
    return {c["name"] for c in sa.inspect(db.engine).get_columns(TABLE)}


def _rows():
    with db.engine.connect() as connection:
        return {
            row.email: dict(row._mapping)
            for row in connection.execute(sa.text(f"SELECT * FROM `{TABLE}`"))
        }


def _insert(email, active):
    with db.engine.begin() as connection:
        connection.execute(
            sa.text(
                f"INSERT INTO `{TABLE}` (email, password, created_at, active, role) "
                "VALUES (:email, 'x', :created, :active, 'user')"
            ),
            {"email": email, "created": CREATED, "active": active},
        )


@pytest.fixture
def legacy_table(test_app, monkeypatch):
    """The user table as auth0003 left it, empty."""
    monkeypatch.delenv(MIGRATION.REQUIRE_ENV, raising=False)
    monkeypatch.delenv(MIGRATION.INACTIVE_ENV, raising=False)
    with test_app.app_context():
        _reset_db()
        db.session.remove()
        with db.engine.begin() as connection:
            # Other features' tables point at it.
            connection.execute(sa.text("SET FOREIGN_KEY_CHECKS=0"))
            connection.execute(sa.text(f"DROP TABLE `{TABLE}`"))
            connection.execute(sa.text("SET FOREIGN_KEY_CHECKS=1"))
        _run(FIRST, "upgrade")
        _run(ROLE, "upgrade")
        yield
        _reset_db()


def _fill():
    _insert("ada@example.com", True)
    _insert("Grace@Example.com", True)
    _insert("waiting@example.com", False)
    _insert(None, True)


def test_the_upgrade_splits_active_into_verified_and_switched_off(
    legacy_table, monkeypatch
):
    monkeypatch.setenv(MIGRATION.INACTIVE_ENV, "pending")
    _fill()

    _run(MIGRATION, "upgrade")

    columns = _columns()
    assert "active" not in columns
    assert set(MIGRATION.NEW_COLUMNS) <= columns
    rows = _rows()
    assert rows["ada@example.com"]["email_verified_at"] == CREATED
    assert rows["ada@example.com"]["disabled_at"] is None
    # Waiting for its link, so the link still opens it.
    assert rows["waiting@example.com"]["email_verified_at"] is None
    assert rows["waiting@example.com"]["disabled_at"] is None
    assert rows["Grace@Example.com"]["email_canonical"] == "grace@example.com"
    assert rows[None]["email_canonical"] is None
    assert {r["session_version"] for r in rows.values()} == {1}


def test_where_nothing_confirms_an_inactive_account_is_switched_off(
    legacy_table, monkeypatch
):
    monkeypatch.setenv(MIGRATION.REQUIRE_ENV, "false")
    _fill()

    _run(MIGRATION, "upgrade")

    waiting = _rows()["waiting@example.com"]
    assert waiting["disabled_at"] is not None
    assert waiting["email_verified_at"] is None


def test_the_canonical_address_is_unique_and_compared_byte_for_byte(legacy_table):
    _fill()
    _run(MIGRATION, "upgrade")

    indexes = {
        i["name"]: (i["column_names"], i["unique"])
        for i in sa.inspect(db.engine).get_indexes(TABLE)
    }
    assert indexes[MIGRATION.UNIQUE_CANONICAL] == (["email_canonical"], True)
    with db.engine.connect() as connection:
        collation = connection.execute(
            sa.text(
                "SELECT COLLATION_NAME FROM information_schema.COLUMNS "
                "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = :t "
                "AND COLUMN_NAME = 'email_canonical'"
            ),
            {"t": TABLE},
        ).scalar()
        assert collation == "utf8mb4_bin"
        # Under the table's collation these are one address; byte for byte
        # they are not.
        found = connection.execute(
            sa.text(f"SELECT COUNT(*) FROM `{TABLE}` WHERE email_canonical = :c"),
            {"c": "áda@example.com"},
        ).scalar()
        assert found == 0


def test_the_downgrade_puts_active_back_from_the_two_columns(legacy_table, monkeypatch):
    monkeypatch.setenv(MIGRATION.INACTIVE_ENV, "pending")
    monkeypatch.setenv(MIGRATION.REQUIRE_ENV, "true")
    _fill()
    _insert("off@example.com", True)
    _run(MIGRATION, "upgrade")
    with db.engine.begin() as connection:
        connection.execute(
            sa.text(
                f"UPDATE `{TABLE}` SET disabled_at = :now WHERE email = 'off@example.com'"
            ),
            {"now": CREATED},
        )

    _run(MIGRATION, "downgrade")

    columns = _columns()
    assert "active" in columns
    assert not set(MIGRATION.NEW_COLUMNS) & columns
    rows = _rows()
    assert bool(rows["ada@example.com"]["active"]) is True
    assert bool(rows["Grace@Example.com"]["active"]) is True
    assert bool(rows["waiting@example.com"]["active"]) is False
    assert bool(rows["off@example.com"]["active"]) is False
    assert len(rows) == 5
    # auth0001 made the column without a server default, and so does the
    # way back.
    active = next(
        c for c in sa.inspect(db.engine).get_columns(TABLE) if c["name"] == "active"
    )
    assert active["default"] is None

    # And up again, with the same result.
    _run(MIGRATION, "upgrade")
    again = _rows()
    assert again["ada@example.com"]["email_verified_at"] == CREATED
    assert again["waiting@example.com"]["email_verified_at"] is None
    assert again["waiting@example.com"]["disabled_at"] is None
    # The old schema cannot tell switched off from waiting, so where the
    # product confirms addresses the switched-off account comes back waiting
    # for a link, never open. AUTH_MIGRATION_INACTIVE_ACCOUNTS=disabled is
    # for an upgrade that follows such a downgrade.
    assert again["off@example.com"]["email_verified_at"] is None
    assert again["off@example.com"]["disabled_at"] is None


def test_after_a_downgrade_the_operator_can_keep_them_switched_off(
    legacy_table, monkeypatch
):
    monkeypatch.setenv(MIGRATION.INACTIVE_ENV, "disabled")
    _insert("off@example.com", False)

    _run(MIGRATION, "upgrade")

    assert _rows()["off@example.com"]["disabled_at"] is not None


def test_accounts_that_would_share_an_address_stop_it_untouched(legacy_table):
    # The table's collation refuses these as one address already; a table
    # made under a byte-for-byte collation does not.
    with db.engine.begin() as connection:
        connection.execute(
            sa.text(
                f"ALTER TABLE `{TABLE}` MODIFY email VARCHAR(256) "
                "CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL"
            )
        )
    _insert("ada@example.com", True)
    _insert("ADA@example.com", True)

    with pytest.raises(MIGRATION.AccountStateUndecided) as err:
        _run(MIGRATION, "upgrade")

    assert "ada@example.com" in str(err.value)
    assert "active" in _columns()
    assert "email_canonical" not in _columns()
