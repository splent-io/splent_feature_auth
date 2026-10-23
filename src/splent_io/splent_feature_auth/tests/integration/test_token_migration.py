"""auth0005_one_time_tokens against the test database, up and down."""

import importlib.util
from pathlib import Path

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


MIGRATION = _load("auth0005_one_time_tokens.py")


def _run(step):
    db.session.remove()
    with db.engine.connect() as connection:
        with Operations.context(MigrationContext.configure(connection)):
            getattr(MIGRATION, step)()
        connection.commit()


def test_the_table_comes_and_goes_with_its_cascade(test_app):
    assert len(MIGRATION.revision) <= 32
    assert MIGRATION.down_revision == "auth0004_account_state"
    with test_app.app_context():
        _reset_db()
        db.session.remove()
        with db.engine.begin() as connection:
            connection.execute(sa.text("DROP TABLE auth_token"))
        try:
            _run("upgrade")
            inspector = sa.inspect(db.engine)
            columns = {c["name"] for c in inspector.get_columns("auth_token")}
            assert {
                "token_hash",
                "purpose",
                "target",
                "expires_at",
                "used_at",
            } <= columns
            [fk] = inspector.get_foreign_keys("auth_token")
            assert fk["referred_table"] == "user"
            assert fk["options"].get("ondelete") == "CASCADE"
            indexes = {i["name"] for i in inspector.get_indexes("auth_token")}
            assert {"uq_auth_token_hash", "ix_auth_token_user_purpose"} <= indexes

            _run("downgrade")
            assert not sa.inspect(db.engine).has_table("auth_token")
        finally:
            _reset_db()
