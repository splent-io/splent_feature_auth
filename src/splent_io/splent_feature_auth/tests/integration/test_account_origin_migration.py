"""auth0006_account_origin against the test database, up and down."""

import importlib.util
from pathlib import Path

import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from splent_framework.db import db
from splent_framework.fixtures.fixtures import _reset_db

VERSIONS = Path(__file__).resolve().parents[2] / "migrations" / "versions"
COLUMNS = {"account_origin", "email_verified_via", "has_usable_password"}


def _load(filename):
    spec = importlib.util.spec_from_file_location(
        f"{filename[:-3]}_under_test", VERSIONS / filename
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MIGRATION = _load("auth0006_account_origin.py")


def _run(step):
    db.session.remove()
    with db.engine.connect() as connection:
        with Operations.context(MigrationContext.configure(connection)):
            getattr(MIGRATION, step)()
        connection.commit()


def _columns():
    return {c["name"] for c in sa.inspect(db.engine).get_columns("user")}


def test_existing_accounts_keep_a_usable_password_and_no_origin(test_app):
    assert len(MIGRATION.revision) <= 32
    assert MIGRATION.down_revision == "auth0005_one_time_tokens"
    with test_app.app_context():
        _reset_db()
        try:
            _run("downgrade")
            assert not COLUMNS & _columns()
            with db.engine.begin() as connection:
                connection.execute(
                    sa.text(
                        "INSERT INTO `user` (email, email_canonical, password, "
                        "created_at, session_version, role) VALUES "
                        "('old@example.com', 'old@example.com', 'x', NOW(), 1, 'user')"
                    )
                )

            _run("upgrade")
            assert COLUMNS <= _columns()
            with db.engine.connect() as connection:
                row = connection.execute(
                    sa.text(
                        "SELECT account_origin, email_verified_via, "
                        "has_usable_password FROM `user`"
                    )
                ).one()
            assert (row[0], row[1], bool(row[2])) == (None, None, True)

            _run("downgrade")
            assert not COLUMNS & _columns()
        finally:
            _reset_db()
