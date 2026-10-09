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


def test_an_empty_database_needs_no_backfill():
    m = _load()
    assert m.legacy_role(0, None) is None
    assert m.legacy_role(0, "") is None


def test_a_single_account_stays_admin():
    m = _load()
    assert m.legacy_role(1, None) == "admin"
    assert m.legacy_role(1, "  ") == "admin"


def test_several_accounts_without_a_decision_stop_the_migration():
    m = _load()
    with pytest.raises(RuntimeError) as err:
        m.legacy_role(3, "")
    text = str(err.value)
    assert "AUTH_MIGRATION_LEGACY_ROLE" in text
    assert "set-role" in text
    assert "3" in text


class _Result:
    def __init__(self, value=None, rowcount=0):
        self._value, self.rowcount = value, rowcount

    def scalar(self):
        return self._value


class _Connection:
    def __init__(self, users):
        self.users, self.updates = users, []

    def execute(self, statement):
        if str(statement).lstrip().upper().startswith("SELECT"):
            return _Result(self.users)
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


def test_the_refusal_happens_before_the_column_is_added(monkeypatch):
    m, fake = _run_upgrade(monkeypatch, users=4, configured=None)
    with pytest.raises(RuntimeError):
        m.upgrade()
    assert fake.added == []
    assert fake.connection.updates == []


def test_a_decided_role_adds_the_column_and_backfills(monkeypatch):
    m, fake = _run_upgrade(monkeypatch, users=4, configured="user")
    m.upgrade()
    assert fake.added == [("user", "role")]
    assert len(fake.connection.updates) == 1


def test_an_empty_database_only_adds_the_column(monkeypatch):
    m, fake = _run_upgrade(monkeypatch, users=0, configured=None)
    m.upgrade()
    assert fake.added == [("user", "role")]
    assert fake.connection.updates == []


def test_the_feature_does_not_decide_for_the_operator():
    config = tomllib.loads(PYPROJECT.read_text())["tool"]["splent"]["config"]
    assert config["AUTH_MIGRATION_LEGACY_ROLE"] == ""
