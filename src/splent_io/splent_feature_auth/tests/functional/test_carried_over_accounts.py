"""Accounts carried over from an older site, whose addresses nobody confirmed.

The older site never confirmed an address, so a migration brings its
accounts with account_origin "legacy_v2" and no email_verified_at. Keeping
them out until they confirm would shut out everyone whose mail does not
arrive, and taking them as confirmed would hand an account to whoever typed
someone else's address. They sign in whatever AUTH_REQUIRE_VERIFIED_EMAIL
says, their first sign-in mails the link, every session is reminded once,
and changing the address waits for the link. Accounts opened here behave as
they always did.
"""

import pytest

from splent_framework.db import db
from splent_io.splent_feature_auth.lifecycle import REMINDED
from splent_io.splent_feature_auth.models import (
    ORIGIN_LEGACY,
    VERIFIED_BY_LEGACY_GITHUB,
    User,
    utcnow,
)
from splent_io.splent_feature_auth.services import AuthenticationService
from splent_io.splent_feature_auth.tokens import EMAIL_CONFIRM, OneTimeTokenService

EMAIL = "carried@example.com"
PASSWORD = "carried-over-1"


class _Confirming:
    """A confirmation feature that issues the link and keeps it, instead of
    mailing it, and waits between two the way confirmemail does."""

    sent = []
    wait_refuses = False

    def send_confirmation(self, user, wait=False):
        if wait and _Confirming.wait_refuses:
            return False
        OneTimeTokenService().issue(user, EMAIL_CONFIRM, 3600, target=user.email)
        _Confirming.sent.append(user.email)
        return True

    def send_email_change(self, user, old_email=None):
        return True


@pytest.fixture
def confirming(test_app, monkeypatch):
    _Confirming.sent = []
    _Confirming.wait_refuses = False
    monkeypatch.setitem(test_app.splent_services, "ConfirmemailService", _Confirming)
    monkeypatch.setitem(test_app.config, "AUTH_REQUIRE_VERIFIED_EMAIL", True)
    return _Confirming


def _add(test_app, email=EMAIL, **state):
    with test_app.app_context():
        user = User(email=email, password=PASSWORD, **state)
        db.session.add(user)
        db.session.commit()
        return user.id


def _carried_over(test_app, email=EMAIL):
    return _add(test_app, email, account_origin=ORIGIN_LEGACY, email_verified_at=None)


def _get(test_app, user_id):
    with test_app.app_context():
        return db.session.get(User, user_id)


def _sign_in(client, email=EMAIL):
    return client.post("/login", data={"email": email, "password": PASSWORD})


# ── Signing in ───────────────────────────────────────────────────────────────


def test_it_signs_in_where_addresses_must_be_confirmed(
    test_client, test_app, confirming
):
    _carried_over(test_app)

    response = _sign_in(test_client)

    assert response.status_code == 302
    assert test_client.get("/account").status_code == 200


def test_an_account_opened_here_still_waits_for_its_link(
    test_client, test_app, confirming, in_english
):
    _add(test_app, "new@example.com", email_verified_at=None)

    page = _sign_in(test_client, "new@example.com").data.decode()

    assert 'data-reason="inactive"' in page
    assert test_client.get("/account").status_code == 302


def test_its_first_sign_in_mails_the_link_and_the_next_ones_do_not(
    test_client, test_app, confirming
):
    _carried_over(test_app)

    _sign_in(test_client)
    test_client.post("/logout")
    _sign_in(test_client)

    assert confirming.sent == [EMAIL]


def test_a_confirmed_account_is_mailed_nothing(test_client, test_app, confirming):
    _add(test_app, account_origin=ORIGIN_LEGACY)

    _sign_in(test_client)

    assert confirming.sent == []


def test_every_session_is_reminded_once(test_client, test_app, confirming, in_english):
    _carried_over(test_app)
    _sign_in(test_client)

    first = test_client.get("/account").data.decode()
    second = test_client.get("/account").data.decode()

    assert "Please confirm your email address" in first
    assert "Please confirm your email address" not in second
    with test_client.session_transaction() as session:
        assert session.get(REMINDED) is True


def test_an_account_opened_here_is_never_reminded(test_client, test_app, in_english):
    _add(test_app)
    _sign_in(test_client)

    page = test_client.get("/account").data.decode()

    assert "Please confirm your email address" not in page
    assert "data-unconfirmed-email" not in page


# ── What waits for the link ──────────────────────────────────────────────────


def test_its_address_cannot_change_until_it_is_confirmed(
    test_client, test_app, confirming
):
    user_id = _carried_over(test_app)
    _sign_in(test_client)

    response = test_client.post(
        "/account",
        data={"email": "elsewhere@example.com", "current_password": PASSWORD},
    )

    assert response.status_code == 303
    assert "/account/confirm-email" in response.headers["Location"]
    user = _get(test_app, user_id)
    assert user.email == EMAIL
    assert user.pending_email is None


def test_its_password_can_change(test_client, test_app, confirming):
    user_id = _carried_over(test_app)
    _sign_in(test_client)

    test_client.post(
        "/account",
        data={
            "email": EMAIL,
            "current_password": PASSWORD,
            "new_password": "a-new-password",
            "confirm_password": "a-new-password",
        },
    )

    assert _get(test_app, user_id).check_password("a-new-password")


def test_an_account_with_no_address_may_give_itself_one(test_client, test_app):
    with test_app.app_context():
        user = User(
            email=None,
            password=PASSWORD,
            account_origin=ORIGIN_LEGACY,
            email_verified_at=None,
        )
        db.session.add(user)
        db.session.commit()
        user_id = user.id
    with test_client.session_transaction() as session:
        session["_user_id"] = f"{user_id}:1"

    response = test_client.post(
        "/account", data={"email": "given@example.com", "current_password": PASSWORD}
    )

    assert response.status_code == 302
    # Applied at once, or waiting for its link where addresses are confirmed.
    user = _get(test_app, user_id)
    assert "given@example.com" in (user.email, user.pending_email)


def test_once_proved_its_address_changes_as_any_other(
    test_client, test_app, confirming
):
    user_id = _carried_over(test_app)
    with test_app.app_context():
        AuthenticationService().record_legacy_proof(
            db.session.get(User, user_id), VERIFIED_BY_LEGACY_GITHUB, utcnow()
        )
    _sign_in(test_client)

    response = test_client.post(
        "/account",
        data={"email": "elsewhere@example.com", "current_password": PASSWORD},
    )

    assert response.status_code == 302
    assert _get(test_app, user_id).pending_email == "elsewhere@example.com"


# ── The page it is sent to ───────────────────────────────────────────────────


def test_the_page_says_why_and_offers_a_new_link(
    test_client, test_app, confirming, in_english
):
    _carried_over(test_app)
    _sign_in(test_client)

    page = test_client.get("/account/confirm-email?next=/account").data.decode()

    assert "data-confirm-email" in page
    assert "previous version of this site" in page
    assert "Send me a new link" in page


def test_the_button_mails_a_new_link(test_client, test_app, confirming, in_english):
    _carried_over(test_app)
    _sign_in(test_client)

    response = test_client.post(
        "/account/confirm-email?next=/account", follow_redirects=True
    )

    assert confirming.sent == [EMAIL, EMAIL]
    assert "A new link is on its way" in response.data.decode()


def test_pressing_it_again_soon_mails_nothing(
    test_client, test_app, confirming, in_english
):
    _carried_over(test_app)
    _sign_in(test_client)
    confirming.wait_refuses = True

    page = test_client.post("/account/confirm-email", follow_redirects=True)

    assert confirming.sent == [EMAIL]
    assert "No new link was sent" in page.data.decode()


def test_an_account_that_may_act_goes_on_where_it_was_heading(test_client, test_app):
    _add(test_app)
    _sign_in(test_client)

    response = test_client.get("/account/confirm-email?next=/account")

    assert response.status_code == 302
    assert response.headers["Location"].endswith("/account")


def test_the_account_page_lists_one_thing_to_do(test_client, test_app, confirming):
    _carried_over(test_app)
    _sign_in(test_client)

    page = test_client.get("/account").data.decode()

    assert "data-unconfirmed-email" in page
