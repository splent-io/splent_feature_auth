"""Sessions an account can end: a new password, switching it off, "sign out
everywhere", and logging out by POST.

A session and a "Remember me" cookie carried the account id alone, so they
lived until they expired (a year, for the cookie) whatever happened to the
account: a reset did not close the session of whoever had guessed the old
password. They now carry the account's session version, which those events
raise, and the cookie lasts AUTH_REMEMBER_DAYS.

Each "browser" here is its own test client, and no request runs inside an
app context the test holds open, since Flask-Login caches the user there.
"""

from datetime import timedelta

import pytest

from splent_framework.db import db
from splent_io.splent_feature_auth import user_for_session
from splent_io.splent_feature_auth.models import User

EMAIL = "ada@example.com"
PASSWORD = "analytical-engine"
NEW_PASSWORD = "difference-engine"


@pytest.fixture
def account(test_client, test_app):
    with test_app.app_context():
        user = User(email=EMAIL, password=PASSWORD)
        db.session.add(user)
        db.session.commit()
        return user.id


def _browser(test_app, remember=False):
    client = test_app.test_client()
    data = {"email": EMAIL, "password": PASSWORD}
    if remember:
        data["remember_me"] = "y"
    client.post("/login", data=data)
    return client


def _signed_in(client) -> bool:
    return client.get("/account").status_code == 200


def _version(test_app, user_id):
    with test_app.app_context():
        return db.session.get(User, user_id).session_version


def test_the_session_carries_the_session_version(test_app, account):
    with test_app.app_context():
        user = db.session.get(User, account)
        assert user.get_id() == f"{account}:{user.session_version}"
        assert user_for_session(user.get_id()) is not None
        assert user_for_session(f"{account}:{user.session_version + 1}") is None
        assert user_for_session("not-an-id") is None
        assert user_for_session(None) is None


def test_a_bare_id_is_honoured_only_until_the_sessions_are_ended(test_app, account):
    """What auth 1.21 kept, and what tests that write _user_id keep."""
    with test_app.app_context():
        assert user_for_session(str(account)) is not None
        db.session.get(User, account).revoke_sessions()
        db.session.commit()
        assert user_for_session(str(account)) is None


def test_a_new_password_closes_the_other_sessions_and_keeps_this_one(test_app, account):
    here = _browser(test_app)
    elsewhere = _browser(test_app)
    assert _signed_in(here) and _signed_in(elsewhere)

    here.post(
        "/account",
        data={
            "email": EMAIL,
            "current_password": PASSWORD,
            "new_password": NEW_PASSWORD,
            "confirm_password": NEW_PASSWORD,
        },
    )

    assert _signed_in(here)
    assert not _signed_in(elsewhere)


def test_changing_only_the_profile_closes_nothing(test_app, account):
    elsewhere = _browser(test_app)
    here = _browser(test_app)

    here.post("/account", data={"email": EMAIL})

    assert _signed_in(elsewhere)


def test_a_remembered_browser_is_forgotten_with_a_new_password(test_app, account):
    remembered = _browser(test_app, remember=True)
    assert remembered.get_cookie("remember_token") is not None
    # The session cookie goes (the browser was closed); the remember-me
    # cookie signs it in again.
    remembered.delete_cookie(test_app.config.get("SESSION_COOKIE_NAME", "session"))
    assert _signed_in(remembered)
    remembered.delete_cookie(test_app.config.get("SESSION_COOKIE_NAME", "session"))

    with test_app.app_context():
        db.session.get(User, account).set_password(NEW_PASSWORD)
        db.session.commit()

    assert not _signed_in(remembered)


def test_switching_an_account_off_and_on_does_not_bring_its_sessions_back(
    test_app, account
):
    browser = _browser(test_app)
    with test_app.app_context():
        db.session.get(User, account).disable()
        db.session.commit()
    assert not _signed_in(browser)

    with test_app.app_context():
        db.session.get(User, account).enable()
        db.session.commit()
    assert not _signed_in(browser)


def test_sign_out_everywhere_keeps_only_this_browser(test_app, account):
    elsewhere = _browser(test_app)
    here = _browser(test_app)
    before = _version(test_app, account)

    response = here.post("/account/sign-out-everywhere")

    assert response.status_code == 302
    assert _version(test_app, account) == before + 1
    assert _signed_in(here)
    assert not _signed_in(elsewhere)


def test_sign_out_everywhere_is_a_post(test_app, account):
    here = _browser(test_app)
    assert here.get("/account/sign-out-everywhere").status_code == 405


def test_the_remember_me_cookie_lasts_what_the_product_says(test_app, monkeypatch):
    assert test_app.config["AUTH_REMEMBER_DAYS"] >= 0
    days = test_app.config["AUTH_REMEMBER_DAYS"] or 1
    assert test_app.config["REMEMBER_COOKIE_DURATION"] == timedelta(days=days)
    # Never Flask-Login's year unless a product asks for it.
    assert test_app.config["REMEMBER_COOKIE_DURATION"] <= timedelta(days=365)


def test_without_remember_days_the_box_goes_and_no_cookie_is_set(
    test_app, account, monkeypatch, in_english
):
    monkeypatch.setitem(test_app.config, "AUTH_REMEMBER_DAYS", 0)
    client = test_app.test_client()
    with client.session_transaction() as session:
        session["locale"] = "en"

    assert b'name="remember_me"' not in client.get("/login").data
    client.post(
        "/login", data={"email": EMAIL, "password": PASSWORD, "remember_me": "y"}
    )
    assert _signed_in(client)
    assert client.get_cookie("remember_token") is None


# ── Logging out ──────────────────────────────────────────────────────────────


def test_logging_out_by_post_empties_the_session_but_the_language(test_app, account):
    browser = _browser(test_app)
    with browser.session_transaction() as session:
        session["locale"] = "es"
        session["identities_oauth"] = {"provider": "orcid", "mode": "sign_in"}

    response = browser.post("/logout")

    assert response.status_code == 302
    assert not _signed_in(browser)
    with browser.session_transaction() as session:
        assert session.get("locale") == "es"
        assert "identities_oauth" not in session


@pytest.mark.parametrize("method", ["post", "get"])
def test_logging_out_forgets_the_remember_me_cookie(test_app, account, method):
    """Emptying the session after logout_user() threw away its order to
    delete the cookie, so a browser signed in with "Remember me" was signed
    in again on the next page."""
    if method == "get" and not test_app.config["AUTH_LOGOUT_GET"]:
        pytest.skip("this product signs out by POST only")
    remembered = _browser(test_app, remember=True)
    assert remembered.get_cookie("remember_token") is not None

    getattr(remembered, method)("/logout")

    assert remembered.get_cookie("remember_token") is None
    assert not _signed_in(remembered)


def test_a_get_still_logs_out_while_the_transition_lasts(test_app, account):
    browser = _browser(test_app)
    assert test_app.config["AUTH_LOGOUT_GET"] in (True, False)
    if not test_app.config["AUTH_LOGOUT_GET"]:
        pytest.skip("this product signs out by POST only")
    browser.get("/logout")
    assert not _signed_in(browser)


def test_without_the_transition_a_get_only_asks(test_app, account, monkeypatch):
    monkeypatch.setitem(test_app.config, "AUTH_LOGOUT_GET", False)
    browser = _browser(test_app)

    page = browser.get("/logout")

    assert page.status_code == 200
    assert b'method="post"' in page.data
    assert _signed_in(browser)
    browser.post("/logout")
    assert not _signed_in(browser)
