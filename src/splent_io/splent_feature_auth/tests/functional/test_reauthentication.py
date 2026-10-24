"""Proving who you are again, and the account whose password nobody knows.

Linking a provider account, or setting a first password, gives the account
a new way in, so it asks for a sign-in made a moment ago: the password
again on /account/reauthenticate, on the login's own throttle. An account a
provider opened has no password its owner knows: My account offers to set
one, with a recent sign-in instead of the current password, and from then
on it has a usable one.
"""

import time

import pytest

from splent_framework.db import db
from splent_io.splent_feature_auth.models import User
from splent_io.splent_feature_auth.reauth import SESSION_KEY
from splent_io.splent_feature_auth.throttle import login_address_throttle

EMAIL = "ada@example.com"
PASSWORD = "analytical-engine"


@pytest.fixture
def account(test_client, test_app):
    with test_app.app_context():
        user = User(email=EMAIL, password=PASSWORD)
        db.session.add(user)
        db.session.commit()
        return user.id


@pytest.fixture
def provider_account(test_client, test_app):
    """An account a provider opened: nobody knows its password."""
    with test_app.app_context():
        user = User(email=EMAIL, has_usable_password=False, account_origin="orcid")
        db.session.add(user)
        db.session.commit()
        user_id = user.id
    with test_client.session_transaction() as session:
        session["_user_id"] = f"{user_id}:1"
        session[SESSION_KEY] = int(time.time())
    return user_id


def _signed_in_at(client, moment):
    with client.session_transaction() as session:
        session[SESSION_KEY] = moment


def _get(test_app, user_id):
    with test_app.app_context():
        return db.session.get(User, user_id)


def test_every_login_counts_as_a_recent_sign_in(test_client, account):
    before = int(time.time())
    test_client.post("/login", data={"email": EMAIL, "password": PASSWORD})

    with test_client.session_transaction() as session:
        assert session[SESSION_KEY] >= before


def test_the_password_again_proves_it_and_goes_on(test_client, account):
    test_client.post("/login", data={"email": EMAIL, "password": PASSWORD})
    _signed_in_at(test_client, 0)

    response = test_client.post(
        "/account/reauthenticate?next=/account/identities",
        data={"password": PASSWORD},
    )

    assert response.status_code == 302
    assert response.headers["Location"].endswith("/account/identities")
    with test_client.session_transaction() as session:
        assert session[SESSION_KEY] > 0


def test_a_wrong_password_proves_nothing_and_counts_as_a_failure(
    test_client, account, in_english
):
    test_client.post("/login", data={"email": EMAIL, "password": PASSWORD})
    _signed_in_at(test_client, 0)

    response = test_client.post("/account/reauthenticate", data={"password": "nope"})

    assert response.status_code == 400
    assert "That is not your password." in response.data.decode()
    with test_client.session_transaction() as session:
        assert session[SESSION_KEY] == 0


def test_it_shares_the_login_budget(test_client, test_app, account, monkeypatch):
    test_client.post("/login", data={"email": EMAIL, "password": PASSWORD})
    monkeypatch.setattr(login_address_throttle, "max_attempts", 2)
    for _ in range(2):
        test_client.post("/account/reauthenticate", data={"password": "nope"})

    response = test_client.post("/account/reauthenticate", data={"password": PASSWORD})

    assert response.status_code == 429


def test_only_a_safe_path_is_followed(test_client, account):
    test_client.post("/login", data={"email": EMAIL, "password": PASSWORD})

    response = test_client.post(
        "/account/reauthenticate?next=//evil.example", data={"password": PASSWORD}
    )

    assert response.headers["Location"].endswith("/account")


# ── An account whose password nobody knows ──────────────────────────────────


def test_it_is_offered_to_set_a_password_without_the_current_one(
    test_client, provider_account, in_english
):
    page = test_client.get("/account").data.decode()

    assert "Set a password" in page
    assert "data-no-password" in page
    assert 'name="current_password"' not in page


def test_setting_one_after_a_recent_sign_in_makes_it_usable(
    test_client, test_app, provider_account
):
    response = test_client.post(
        "/account",
        data={
            "email": EMAIL,
            "new_password": "my-own-password",
            "confirm_password": "my-own-password",
        },
    )

    assert response.status_code == 302
    user = _get(test_app, provider_account)
    assert user.has_usable_password is True
    assert user.check_password("my-own-password")


def test_an_old_sign_in_has_to_prove_it_again_first(
    test_client, test_app, provider_account
):
    _signed_in_at(test_client, 0)

    response = test_client.post(
        "/account",
        data={
            "email": EMAIL,
            "new_password": "my-own-password",
            "confirm_password": "my-own-password",
        },
    )

    assert response.status_code == 303
    assert "/account/reauthenticate" in response.headers["Location"]
    assert _get(test_app, provider_account).has_usable_password is False


def test_with_no_other_way_it_is_told_to_sign_in_again(
    test_client, provider_account, in_english
):
    page = test_client.get("/account/reauthenticate").data.decode()

    assert 'name="password"' not in page
    assert "Log out and log in again" in page


def test_a_password_set_anywhere_makes_it_usable(test_app):
    with test_app.app_context():
        user = User(email="x@example.com", has_usable_password=False)
        assert user.has_usable_password is False
        assert not user.check_password("")
        user.set_password("now-it-has-one")
        assert user.has_usable_password is True
