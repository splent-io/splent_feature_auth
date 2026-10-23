"""Moving an account to another address costs the password and a link.

/account changed the address on the spot, without the password and without
proving the new address, so a session left open on a shared machine, or a
stolen one, became the account for good: change the address, then reset the
password. The address now costs the current password. Where the product
confirms addresses it waits in pending_email until the link mailed to it is
followed, the old address is told, and the account keeps signing in with the
address it has meanwhile.
"""

import pytest

from splent_framework.db import db
from splent_io.splent_feature_auth.models import User
from splent_io.splent_feature_auth.services import AuthenticationService
from splent_io.splent_feature_auth.tokens import (
    EMAIL_CHANGE,
    EMAIL_CONFIRM,
    PASSWORD_RESET,
    OneTimeTokenService,
)

EMAIL = "reader@example.com"
NEW = "new@example.com"
PASSWORD = "original12"


class _Confirming:
    """A confirmation feature that issues the link and keeps it, instead of
    mailing it."""

    sent = []

    def send_confirmation(self, user, wait=False):
        return False

    def send_email_change(self, user, old_email=None):
        token = OneTimeTokenService().issue(
            user, EMAIL_CHANGE, 3600, target=user.pending_email
        )
        _Confirming.sent.append((user.pending_email, old_email, token))
        return True


@pytest.fixture
def confirming(test_app, monkeypatch):
    _Confirming.sent = []
    monkeypatch.setitem(test_app.splent_services, "ConfirmemailService", _Confirming)
    return _Confirming.sent


@pytest.fixture
def client(test_client, test_app):
    with test_app.app_context():
        db.session.add(User(email=EMAIL, password=PASSWORD))
        db.session.commit()
    test_client.post("/login", data={"email": EMAIL, "password": PASSWORD})
    return test_client


def _account(test_app):
    with test_app.app_context():
        return User.query.filter_by(email_canonical=EMAIL).first() or (
            User.query.filter_by(email_canonical=NEW).first()
        )


def test_a_new_address_without_the_password_is_refused(client, test_app, confirming):
    client.post("/account", data={"email": NEW})
    client.post("/account", data={"email": NEW, "current_password": "wrong-one"})

    user = _account(test_app)
    assert user.email == EMAIL
    assert user.pending_email is None
    assert confirming == []


def test_a_new_address_waits_for_its_link(client, test_app, confirming):
    response = client.post(
        "/account", data={"email": NEW, "current_password": PASSWORD}
    )

    assert response.status_code == 302
    user = _account(test_app)
    assert user.email == EMAIL
    assert user.pending_email == NEW
    [(to, old, _token)] = confirming
    assert (to, old) == (NEW, EMAIL)
    # It still signs in with the address it has.
    assert client.get("/account").status_code == 200
    assert NEW.encode() in client.get("/account").data


def test_following_the_link_moves_the_account(client, test_app, confirming):
    client.post("/account", data={"email": NEW, "current_password": PASSWORD})
    [(_to, _old, token)] = confirming
    with test_app.app_context():
        user = User.query.filter_by(email_canonical=EMAIL).first()
        before = user.session_version
        reset = OneTimeTokenService().issue(user, PASSWORD_RESET, 3600, target=EMAIL)

    with test_app.app_context():
        moved, old = AuthenticationService().confirm_email_change_with_token(token)
        assert (moved.email, old) == (NEW, EMAIL)
        assert moved.pending_email is None
        assert moved.email_verified_at is not None
        assert moved.session_version == before + 1
        # A reset link mailed to the old address opens nothing now.
        assert OneTimeTokenService().find(reset, PASSWORD_RESET) is None
        assert AuthenticationService().confirm_email_change_with_token(token) is None

    # The session it was asked from was ended with the others.
    assert client.get("/account").status_code == 302


def test_an_address_taken_meanwhile_drops_the_change(client, test_app, confirming):
    client.post("/account", data={"email": NEW, "current_password": PASSWORD})
    [(_to, _old, token)] = confirming
    with test_app.app_context():
        db.session.add(User(email=NEW, password="someone-else1"))
        db.session.commit()

        assert AuthenticationService().confirm_email_change_with_token(token) is None
        user = User.query.filter_by(email_canonical=EMAIL).first()
        assert user.email == EMAIL
        assert user.pending_email is None


def test_a_newer_change_replaces_the_older_link(client, test_app, confirming):
    client.post("/account", data={"email": NEW, "current_password": PASSWORD})
    client.post(
        "/account", data={"email": "newer@example.com", "current_password": PASSWORD}
    )
    [(_a, _b, older), (_c, _d, newer)] = confirming

    with test_app.app_context():
        assert AuthenticationService().confirm_email_change_with_token(older) is None
    with test_app.app_context():
        moved, _old = AuthenticationService().confirm_email_change_with_token(newer)
        assert moved.email == "newer@example.com"


def test_a_confirmation_link_cannot_move_an_account(client, test_app, confirming):
    client.post("/account", data={"email": NEW, "current_password": PASSWORD})
    with test_app.app_context():
        user = User.query.filter_by(email_canonical=EMAIL).first()
        other = OneTimeTokenService().issue(user, EMAIL_CONFIRM, 3600, target=NEW)
        assert AuthenticationService().confirm_email_change_with_token(other) is None


def test_the_same_address_in_other_letters_is_just_stored(client, test_app, confirming):
    """Upper case or full width is the same address: no password, no link."""
    client.post("/account", data={"email": "Reader@Example.com"})

    user = _account(test_app)
    assert user.email == "Reader@Example.com"
    assert user.pending_email is None
    assert confirming == []


def test_where_nothing_confirms_it_applies_unverified_and_ends_the_others(
    test_client, test_app, monkeypatch
):
    """Two browsers of their own, and no request from the fixture's client,
    which keeps an app context open where Flask-Login caches whoever it
    signed in."""
    monkeypatch.delitem(test_app.splent_services, "ConfirmemailService", raising=False)
    monkeypatch.setitem(test_app.config, "AUTH_REQUIRE_VERIFIED_EMAIL", None)
    with test_app.app_context():
        db.session.add(User(email=EMAIL, password=PASSWORD))
        db.session.commit()
    here, elsewhere = test_app.test_client(), test_app.test_client()
    for browser in (here, elsewhere):
        browser.post("/login", data={"email": EMAIL, "password": PASSWORD})

    here.post("/account", data={"email": NEW, "current_password": PASSWORD})

    user = _account(test_app)
    assert user.email == NEW
    assert user.email_verified_at is None
    assert here.get("/account").status_code == 200
    assert elsewhere.get("/account").status_code == 302
