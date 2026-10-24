"""auth0008_must_reset_password against the test database, up and down."""

import importlib.util
from pathlib import Path

import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from splent_framework.db import db
from splent_framework.fixtures.fixtures import _reset_db

VERSIONS = Path(__file__).resolve().parents[2] / "migrations" / "versions"
COLUMN = "must_reset_password"


def _load(filename):
    spec = importlib.util.spec_from_file_location(
        f"{filename[:-3]}_under_test", VERSIONS / filename
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MIGRATION = _load("auth0008_must_reset_password.py")


def _run(step):
    db.session.remove()
    with db.engine.connect() as connection:
        with Operations.context(MigrationContext.configure(connection)):
            getattr(MIGRATION, step)()
        connection.commit()


def _columns():
    return {c["name"] for c in sa.inspect(db.engine).get_columns("user")}


def test_existing_accounts_keep_their_password(test_app):
    assert len(MIGRATION.revision) <= 32
    assert MIGRATION.down_revision == "auth0007_service_account"
    with test_app.app_context():
        _reset_db()
        try:
            _run("downgrade")
            assert COLUMN not in _columns()
            # A row as auth 1.25 writes it, which knows nothing of the column.
            with db.engine.begin() as connection:
                connection.execute(
                    sa.text(
                        "INSERT INTO `user` (email, email_canonical, password, "
                        "created_at, session_version, role, account_origin, "
                        "has_usable_password, is_service_account) VALUES "
                        "('old@example.com', 'old@example.com', 'x', NOW(), 1, "
                        "'user', 'local', 1, 0)"
                    )
                )

            _run("upgrade")
            assert COLUMN in _columns()
            with db.engine.begin() as connection:
                flag = connection.execute(
                    sa.text("SELECT must_reset_password FROM `user`")
                ).scalar_one()
                assert bool(flag) is False
                # What a migration writes for an account it cannot trust.
                connection.execute(sa.text("UPDATE `user` SET must_reset_password = 1"))
                connection.execute(
                    sa.text(
                        "INSERT INTO `user` (email, email_canonical, password, "
                        "created_at, session_version, role, account_origin, "
                        "has_usable_password, is_service_account) VALUES "
                        "('new@example.com', 'new@example.com', 'x', NOW(), 1, "
                        "'user', 'local', 1, 0)"
                    )
                )
                flags = connection.execute(
                    sa.text("SELECT email, must_reset_password FROM `user` ORDER BY id")
                ).all()
            assert [(email, bool(flag)) for email, flag in flags] == [
                ("old@example.com", True),
                ("new@example.com", False),
            ]

            _run("downgrade")
            assert COLUMN not in _columns()
            with db.engine.connect() as connection:
                kept = connection.execute(
                    sa.text("SELECT email FROM `user` ORDER BY id")
                ).all()
            assert [row[0] for row in kept] == ["old@example.com", "new@example.com"]
        finally:
            _reset_db()
