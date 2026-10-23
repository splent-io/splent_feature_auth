"""auth0004_account_state carries every account over in the state it had.

The migration splits active into email_verified_at and disabled_at. An
active account is verified and switched on. An inactive one waits for its
link where the product confirms addresses, and is switched off where
nothing could confirm it. Two accounts that would share a canonical address
stop it before it touches the table.
"""

import importlib.util
from datetime import datetime
from pathlib import Path

import pytest

FEATURE = Path(__file__).resolve().parents[2]
MIGRATION = FEATURE / "migrations" / "versions" / "auth0004_account_state.py"
NOW = datetime(2026, 10, 23, 12, 0, 0)
CREATED = datetime(2025, 1, 1, 9, 30, 0)


def _load():
    spec = importlib.util.spec_from_file_location("auth0004_under_test", MIGRATION)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_revision_id_fits_alembics_version_table():
    m = _load()
    assert len(m.revision) <= 32
    assert m.down_revision == "auth0003_throttle"


def test_it_computes_the_canonical_form_the_model_does():
    from splent_io.splent_feature_auth.models import canonical_email

    m = _load()
    for typed in ("Ada@Example.com", "ｕser@example.com", "üser@example.com", None):
        assert m.canonical_email(typed) == canonical_email(typed)


def test_an_active_account_is_verified_as_of_its_creation():
    m = _load()
    for pending in (True, False):
        state = m.carried_state(True, CREATED, pending, NOW)
        assert state == {"email_verified_at": CREATED, "disabled_at": None}


def test_an_inactive_account_waits_for_its_link_where_addresses_are_confirmed():
    m = _load()
    assert m.carried_state(False, CREATED, True, NOW) == {
        "email_verified_at": None,
        "disabled_at": None,
    }


def test_an_inactive_account_is_switched_off_where_nothing_confirms():
    m = _load()
    assert m.carried_state(False, CREATED, False, NOW) == {
        "email_verified_at": None,
        "disabled_at": NOW,
    }


def test_accounts_sharing_a_canonical_address_are_named():
    m = _load()
    rows = [
        (1, "ada@example.com"),
        (2, "ADA@example.com"),
        (3, "grace@example.com"),
        (4, "ｇrace@example.com"),
        (5, "üser@example.com"),
        (6, "user@example.com"),
        (7, None),
        (8, None),
    ]
    assert m.canonical_clashes(rows) == {
        "ada@example.com": [1, 2],
        "grace@example.com": [3, 4],
    }


@pytest.mark.parametrize(
    "value, expected", [("pending", True), ("disabled", False), (" Pending ", True)]
)
def test_the_operator_can_say_what_inactive_accounts_are(monkeypatch, value, expected):
    m = _load()
    monkeypatch.setenv(m.INACTIVE_ENV, value)
    assert m.inactive_means_pending(bind=None) is expected


def test_a_reading_outside_the_two_is_refused(monkeypatch):
    m = _load()
    monkeypatch.setenv(m.INACTIVE_ENV, "maybe")
    with pytest.raises(m.AccountStateUndecided) as err:
        m.inactive_means_pending(bind=None)
    assert "maybe" in str(err.value)


def test_the_verification_setting_decides_before_the_installed_features(monkeypatch):
    m = _load()
    monkeypatch.delenv(m.INACTIVE_ENV, raising=False)
    monkeypatch.setenv(m.REQUIRE_ENV, "true")
    assert m.inactive_means_pending(bind=None) is True
    monkeypatch.setenv(m.REQUIRE_ENV, "false")
    assert m.inactive_means_pending(bind=None) is False
