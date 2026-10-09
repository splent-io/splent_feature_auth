"""The migration that adds roles never turns a crowd of accounts into admins.

Before auth0002_role every account reached every admin screen, so a database
with a single account (the old one-admin setup) keeps it as admin. With
several accounts the migration cannot tell staff from people who signed up
on their own, so it stops before touching the table unless
AUTH_MIGRATION_LEGACY_ROLE says what they become.
"""

import importlib.util
import tomllib
from pathlib import Path

import pytest

FEATURE = Path(__file__).resolve().parents[2]
MIGRATION = FEATURE / "migrations" / "versions" / "auth0002_role.py"
PYPROJECT = FEATURE.parents[2] / "pyproject.toml"


def _load():
    spec = importlib.util.spec_from_file_location("auth0002_role_under_test", MIGRATION)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_an_explicit_role_wins_whatever_the_count():
    m = _load()
    assert m.legacy_role(50, "user") == "user"
    assert m.legacy_role(1, " admin ") == "admin"
    assert m.legacy_role(2, "staff") == "staff"


def test_an_empty_database_needs_no_backfill():
    m = _load()
    assert m.legacy_role(0, None) is None
    assert m.legacy_role(0, "") is None
    assert m.legacy_role(0, "user") is None


def test_a_role_outside_the_vocabulary_is_refused():
    m = _load()
    for typo in ("Admin", "users", "root"):
        with pytest.raises(m.LegacyRoleUndecided) as err:
            m.legacy_role(3, typo)
        assert typo in str(err.value)


def test_a_single_account_stays_admin():
    m = _load()
    assert m.legacy_role(1, None) == "admin"
    assert m.legacy_role(1, "  ") == "admin"


def test_several_accounts_without_a_decision_stop_the_migration():
    m = _load()
    with pytest.raises(m.LegacyRoleUndecided) as err:
        m.legacy_role(3, "")
    text = str(err.value)
    assert "AUTH_MIGRATION_LEGACY_ROLE" in text
    assert "[tool.splent.config]" in text
    assert "splent db:upgrade" in text
    assert "set-role" in text
    assert "3" in text
    # The order that works, since set-role needs the column the migration adds.
    assert text.index("splent db:upgrade") < text.index("set-role")


def test_the_refusal_says_how_the_value_reaches_the_migration():
    """The migration reads os.getenv, not the product's pyproject.

    Declaring the variable in [tool.splent.config] and running db:upgrade
    again failed the same way, because nothing had copied the value into the
    environment the migration runs in. In development product:env --merge
    does that. In production product:build writes the declared value to
    docker/.env.deploy.example and product:deploy brings it into
    docker/.env.deploy, whose keys it resets to the template, so a value
    typed only into .env.deploy is lost. The container then migrates when it
    starts.
    """
    m = _load()
    with pytest.raises(m.LegacyRoleUndecided) as err:
        m.legacy_role(3, "")
    text = str(err.value)
    assert "splent product:env --merge --dev" in text
    # Declared, then carried into the environment, then migrated.
    assert (
        text.index("[tool.splent.config]")
        < text.index("product:env --merge")
        < text.index("splent db:upgrade")
    )
    # Production, the way the CLI does it.
    assert (
        text.index("splent product:build")
        < text.index("docker/.env.deploy.example")
        < text.index("splent product:deploy")
    )
    assert "applies the migration when it starts" in text
    assert "set it in docker/.env.deploy" not in text


def test_a_typo_refusal_says_how_the_value_reaches_the_migration_too():
    m = _load()
    with pytest.raises(m.LegacyRoleUndecided) as err:
        m.legacy_role(3, "Admin")
    assert "docker/.env.deploy.example" in str(err.value)


def test_the_refusal_is_not_a_runtime_error():
    # Flask-Migrate swallows RuntimeError into a logger that Alembic's
    # fileConfig disables, so splent db:upgrade would only print a generic line.
    m = _load()
    assert not issubclass(m.LegacyRoleUndecided, RuntimeError)


class _Result:
    def __init__(self, row=None, rowcount=0):
        self._row, self.rowcount = row, rowcount

    def one(self):
        return self._row


class _Connection:
    def __init__(self, users):
        self.users, self.updates = users, []

    def execute(self, statement):
        if str(statement).lstrip().upper().startswith("SELECT"):
            return _Result((self.users, self.users or None))
        self.updates.append(str(statement))
        return _Result(rowcount=self.users)


class _Op:
    def __init__(self, connection):
        self.connection, self.added = connection, []

    def get_bind(self):
        return self.connection

    def add_column(self, table, column):
        self.added.append((table, column.name))


def _run_upgrade(monkeypatch, users, configured):
    m = _load()
    fake = _Op(_Connection(users))
    monkeypatch.setattr(m, "op", fake)
    if configured is None:
        monkeypatch.delenv("AUTH_MIGRATION_LEGACY_ROLE", raising=False)
    else:
        monkeypatch.setenv("AUTH_MIGRATION_LEGACY_ROLE", configured)
    return m, fake


def test_the_refusal_happens_before_the_column_is_added(monkeypatch, capsys):
    m, fake = _run_upgrade(monkeypatch, users=4, configured=None)
    with pytest.raises(m.LegacyRoleUndecided):
        m.upgrade()
    assert fake.added == []
    assert fake.connection.updates == []
    # Printed too, so the operator reads it whatever swallows the exception.
    assert "AUTH_MIGRATION_LEGACY_ROLE" in capsys.readouterr().err


def test_a_decided_role_adds_the_column_and_backfills(monkeypatch):
    m, fake = _run_upgrade(monkeypatch, users=4, configured="user")
    m.upgrade()
    assert fake.added == [("user", "role")]
    assert len(fake.connection.updates) == 1
    # Only the accounts that existed when the migration counted them.
    assert "WHERE" in fake.connection.updates[0].upper()


def test_an_empty_database_only_adds_the_column(monkeypatch):
    m, fake = _run_upgrade(monkeypatch, users=0, configured=None)
    m.upgrade()
    assert fake.added == [("user", "role")]
    assert fake.connection.updates == []


def test_the_variable_is_read_by_its_literal_name():
    # The contract scanner only sees os.getenv("LITERAL"); a constant would
    # drop the variable from requires.env_vars on the next release.
    assert 'os.getenv("AUTH_MIGRATION_LEGACY_ROLE")' in MIGRATION.read_text()


def test_the_feature_does_not_decide_for_the_operator():
    config = tomllib.loads(PYPROJECT.read_text())["tool"]["splent"]["config"]
    assert config["AUTH_MIGRATION_LEGACY_ROLE"] == ""
