"""auth0009_email_collation against the test database, up and down."""

import importlib.util
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from splent_framework.db import db
from splent_framework.fixtures.fixtures import _reset_db

VERSIONS = Path(__file__).resolve().parents[2] / "migrations" / "versions"


def _load(filename):
    spec = importlib.util.spec_from_file_location(
        f"{filename[:-3]}_under_test", VERSIONS / filename
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MIGRATION = _load("auth0009_email_collation.py")


def _run(step):
    db.session.remove()
    with db.engine.connect() as connection:
        with Operations.context(MigrationContext.configure(connection)):
            getattr(MIGRATION, step)()
        connection.commit()


def _collation():
    with db.engine.connect() as connection:
        return connection.execute(
            sa.text(
                "SELECT COLLATION_NAME FROM information_schema.COLUMNS "
                "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'user' "
                "AND COLUMN_NAME = 'email'"
            )
        ).scalar_one()


def _insert(email, canonical):
    with db.engine.begin() as connection:
        connection.execute(
            sa.text(
                "INSERT INTO `user` (email, email_canonical, password, created_at) "
                "VALUES (:email, :canonical, 'x', NOW())"
            ),
            {"email": email, "canonical": canonical},
        )


def _emails():
    with db.engine.connect() as connection:
        return [
            row[0]
            for row in connection.execute(
                sa.text("SELECT email FROM `user` ORDER BY id")
            )
        ]


def test_the_address_compares_exactly_and_comes_back(test_app):
    assert len(MIGRATION.revision) <= 32
    assert MIGRATION.down_revision == "auth0008_must_reset_password"
    with test_app.app_context():
        _reset_db()
        try:
            with db.engine.connect() as connection:
                table = MIGRATION.table_collation(connection)
            if table == MIGRATION.EXACT:
                pytest.skip("the test database already compares bytes")

            # The shape auth 1.25 leaves: the column under the table's
            # collation, whose key takes an accented spelling for the same
            # address.
            _run("downgrade")
            assert _collation() == table
            _insert("ada@example.com", "ada@example.com")
            with pytest.raises(sa.exc.IntegrityError):
                _insert("ádá@example.com", "ádá@example.com")

            _run("upgrade")
            assert _collation() == "utf8mb4_bin"
            assert _emails() == ["ada@example.com"]
            _insert("ádá@example.com", "ádá@example.com")
            # Another case is still one address, by the canonical key.
            with pytest.raises(sa.exc.IntegrityError):
                _insert("ADA@example.com", "ada@example.com")

            # Back, the old key would take the two for one: the downgrade
            # names them and leaves the table as it is.
            # (A refused insert spends an id, so the second is not 2.)
            with pytest.raises(MIGRATION.AddressesClash, match=r"accounts 1, \d+ for"):
                _run("downgrade")
            assert _collation() == "utf8mb4_bin"

            with db.engine.begin() as connection:
                connection.execute(
                    sa.text("DELETE FROM `user` WHERE email = 'ádá@example.com'")
                )
            _run("downgrade")
            assert _collation() == table
            assert _emails() == ["ada@example.com"]

            _run("upgrade")
            assert _collation() == "utf8mb4_bin"
        finally:
            _reset_db()
