"""A new password and an account switched off or on, announced whoever
makes the change.

apikeys revoked tokens by watching auth's columns itself, because auth said
nothing. auth now sends user-password-changed, user-disabled and
user-enabled from the database session, as it sends user-deleting, so a
feature holding something that must not outlive the change hears about it
from a reset link, My account, the accounts screen, the admin panel's
generic CRUD and the terminal alike, and writes through the same session.
"""

import pytest
from click.testing import CliRunner
from werkzeug.security import generate_password_hash

from splent_framework.db import db
from splent_framework.signals.registry import get_signal
from splent_io.splent_feature_auth.commands import set_password
from splent_io.splent_feature_auth.models import User, utcnow
from splent_io.splent_feature_auth.services import AuthenticationService
from splent_io.splent_feature_auth.tokens import PASSWORD_RESET, OneTimeTokenService

SIGNALS = ("user-password-changed", "user-disabled", "user-enabled")
READER = "reader@example.com"
PASSWORD = "original12"
NEW_PASSWORD = "a brand new passphrase"


@pytest.fixture
def heard():
    """(signal, address) for every announcement while the test runs. A
    receiver that got no session would fail the test."""
    calls = []
    receivers = []
    for name in SIGNALS:

        def receiver(sender, user, session, _name=name, **kwargs):
            assert session is not None
            calls.append((_name, user.email))

        get_signal(name).connect(receiver)
        receivers.append((name, receiver))
    yield calls
    for name, receiver in receivers:
        get_signal(name).disconnect(receiver)


@pytest.fixture
def reader(test_client):
    with test_client.application.app_context():
        user = User(email=READER, password=PASSWORD)
        db.session.add(user)
        db.session.commit()
        return user.id


@pytest.fixture
def admin_client(test_client):
    with test_client.application.app_context():
        db.session.add(
            User(email="boss@example.com", password="boss12345", role="admin")
        )
        db.session.commit()
    test_client.post(
        "/login", data={"email": "boss@example.com", "password": "boss12345"}
    )
    return test_client


def _account(user_id):
    return db.session.get(User, user_id)


# ── A new password ───────────────────────────────────────────────────────────


def test_opening_an_account_announces_nothing(test_client, heard, reader):
    assert heard == []


def test_a_reset_link_announces_the_new_password(test_client, heard, reader):
    with test_client.application.app_context():
        raw = OneTimeTokenService().issue(
            _account(reader), PASSWORD_RESET, 3600, target=READER
        )
        assert AuthenticationService().reset_password_with_token(raw, NEW_PASSWORD)

    assert heard == [("user-password-changed", READER)]


def test_my_account_announces_the_new_password(test_client, heard, reader):
    test_client.post("/login", data={"email": READER, "password": PASSWORD})
    response = test_client.post(
        "/account",
        data={
            "email": READER,
            "current_password": PASSWORD,
            "new_password": NEW_PASSWORD,
            "confirm_password": NEW_PASSWORD,
        },
    )

    assert response.status_code == 302
    assert heard == [("user-password-changed", READER)]


def test_the_accounts_screen_announces_the_password_and_the_switch(
    admin_client, heard, reader
):
    admin_client.post(
        f"/admin/users/{reader}/edit",
        data={
            "email": READER,
            "role": "user",
            "new_password": NEW_PASSWORD,
            "confirm_password": NEW_PASSWORD,
        },
    )
    assert sorted(heard) == [
        ("user-disabled", READER),
        ("user-password-changed", READER),
    ]

    heard.clear()
    admin_client.post(
        f"/admin/users/{reader}/edit",
        data={"email": READER, "role": "user", "active": "y"},
    )
    assert heard == [("user-enabled", READER)]


def test_the_terminal_announces_the_new_password(test_client, heard, reader):
    with test_client.application.app_context():
        result = CliRunner().invoke(set_password, [READER, "--password", NEW_PASSWORD])

    assert result.exit_code == 0, result.output
    assert heard == [("user-password-changed", READER)]


def test_the_same_hash_written_back_announces_nothing(test_client, heard, reader):
    """The admin panel's generic CRUD and a form that posts every column
    write the hash back as it was."""
    with test_client.application.app_context():
        user = _account(reader)
        stored = user.password
        db.session.expire(user)
        user.password = stored
        user.role = "staff"
        db.session.commit()

    assert heard == []


def test_a_hash_written_past_set_password_is_announced(test_client, heard, reader):
    """A shell or an import that writes the column, knowing nothing of
    set_password, still replaces the password."""
    with test_client.application.app_context():
        _account(reader).password = generate_password_hash(NEW_PASSWORD)
        db.session.commit()

    assert heard == [("user-password-changed", READER)]


def test_a_first_password_of_its_own_announces_nothing(test_client, heard):
    """An account a provider opened has a password nobody knows, and setting
    one is no sign that one leaked."""
    with test_client.application.app_context():
        user = User(email="orcid@example.com", has_usable_password=False)
        db.session.add(user)
        db.session.commit()
        user_id = user.id
    with test_client.application.app_context():
        _account(user_id).set_password(NEW_PASSWORD)
        db.session.commit()
        assert _account(user_id).has_usable_password

    assert heard == []


def test_taking_the_password_away_is_announced(test_client, heard, reader):
    """The password the account had stops working, which is what a feature
    holding something issued under it needs to know."""
    with test_client.application.app_context():
        _account(reader).set_unusable_password()
        db.session.commit()

    assert heard == [("user-password-changed", READER)]


def test_a_rolled_back_change_takes_what_receivers_wrote_with_it(test_client, reader):
    """A receiver writes through the session it is handed, so its rows go
    with the change, or not at all."""

    def demote(sender, user, session, **kwargs):
        user.role = "staff"

    signal = get_signal("user-password-changed")
    signal.connect(demote)
    try:
        with test_client.application.app_context():
            user = _account(reader)
            user.set_password(NEW_PASSWORD)
            db.session.flush()
            assert user.role == "staff"
            db.session.rollback()
        with test_client.application.app_context():
            user = _account(reader)
            assert user.role == "user"
            assert user.check_password(PASSWORD)
    finally:
        signal.disconnect(demote)


# ── Switched off and on ──────────────────────────────────────────────────────


def test_disable_and_enable_are_announced(test_client, heard, reader):
    with test_client.application.app_context():
        _account(reader).disable()
        db.session.commit()
    with test_client.application.app_context():
        _account(reader).enable()
        db.session.commit()

    assert heard == [("user-disabled", READER), ("user-enabled", READER)]


def test_the_column_written_directly_is_announced(test_client, heard, reader):
    """What the admin panel's generic CRUD and a shell do: set disabled_at."""
    with test_client.application.app_context():
        _account(reader).disabled_at = utcnow()
        db.session.commit()
    with test_client.application.app_context():
        _account(reader).disabled_at = None
        db.session.commit()

    assert heard == [("user-disabled", READER), ("user-enabled", READER)]


def test_the_generic_crud_announces_the_switch(admin_client, heard, reader):
    app = admin_client.application
    if "admin.edit" not in app.view_functions:
        pytest.skip("the admin panel's generic CRUD is not in this app")
    admin_client.post(
        f"/admin/User/{reader}",
        data={"email": READER, "disabled_at": "2026-10-24T10:00"},
    )
    assert ("user-disabled", READER) in heard


def test_switching_an_account_off_twice_announces_it_once(test_client, heard, reader):
    with test_client.application.app_context():
        user = _account(reader)
        user.disable()
        db.session.commit()
        user.disabled_at = utcnow()
        db.session.commit()

    assert heard == [("user-disabled", READER)]


def test_an_account_created_switched_off_announces_nothing(test_client, heard):
    with test_client.application.app_context():
        db.session.add(User(email="off@example.com", password=PASSWORD, active=False))
        db.session.commit()

    assert heard == []


def test_a_service_account_is_announced_like_any_other(test_client, heard, reader):
    """auth does not decide what a service account is spared; the receivers
    do, reading user.is_service_account."""
    with test_client.application.app_context():
        user = _account(reader)
        user.is_service_account = True
        db.session.commit()
        user.set_password(NEW_PASSWORD)
        user.disable()
        db.session.commit()

    assert sorted(heard) == [
        ("user-disabled", READER),
        ("user-password-changed", READER),
    ]
