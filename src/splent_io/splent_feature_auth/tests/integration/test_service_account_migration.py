"""auth0007_service_account against the test database, up and down."""

import importlib.util
from pathlib import Path

import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from splent_framework.db import db
from splent_framework.fixtures.fixtures import _reset_db

VERSIONS = Path(__file__).resolve().parents[2] / "migrations" / "versions"
COLUMN = "is_service_account"


def _load(filename):
    spec = importlib.util.spec_from_file_location(
        f"{filename[:-3]}_under_test", VERSIONS / filename
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MIGRATION = _load("auth0007_service_account.py")


def _run(step):
    db.session.remove()
    with db.engine.connect() as connection:
        with Operations.context(MigrationContext.configure(connection)):
            getattr(MIGRATION, step)()
        connection.commit()


def _columns():
    return {c["name"] for c in sa.inspect(db.engine).get_columns("user")}


def test_existing_accounts_are_people_s_accounts(test_app):
    assert len(MIGRATION.revision) <= 32
    assert MIGRATION.down_revision == "auth0006_account_origin"
    with test_app.app_context():
        _reset_db()
        try:
            _run("downgrade")
            assert COLUMN not in _columns()
            # A row as auth 1.24 writes it, which knows nothing of the column.
            with db.engine.begin() as connection:
                connection.execute(
                    sa.text(
                        "INSERT INTO `user` (email, email_canonical, password, "
                        "created_at, session_version, role, account_origin, "
                        "has_usable_password) VALUES ('old@example.com', "
                        "'old@example.com', 'x', NOW(), 1, 'user', 'local', 1)"
                    )
                )

            _run("upgrade")
            assert COLUMN in _columns()
            with db.engine.connect() as connection:
                flag = connection.execute(
                    sa.text("SELECT is_service_account FROM `user`")
                ).scalar_one()
            assert bool(flag) is False

            _run("downgrade")
            assert COLUMN not in _columns()
            with db.engine.connect() as connection:
                kept = connection.execute(sa.text("SELECT email FROM `user`")).all()
            assert [row[0] for row in kept] == ["old@example.com"]
        finally:
            _reset_db()
