"""Every login starts a new server-side session.

The session id a visitor had before logging in (from GET /login, for its
CSRF token) used to stay the same afterwards. An id an attacker obtained
anonymously and planted in a victim's browser then became the victim's
signed-in session: session fixation. auth now asks the session interface
for a new id whenever anyone logs in, through Flask-Login's user_logged_in,
so the login form, signup's automatic login and any other feature get it.
"""

import pytest
from flask import current_app

from splent_framework.db import db
from splent_io.splent_feature_auth.models import User

EMAIL = "rotation@example.com"
PASSWORD = "a long enough password"


def _session_cookie(client):
    name = current_app.config.get("SESSION_COOKIE_NAME", "session")
    cookie = client.get_cookie(name)
    return cookie.value if cookie else None


def _visit(client):
    """An anonymous visit that stores something, as the CSRF token of the
    login form does in production (the tests run with CSRF off)."""
    with client.session_transaction() as session:
        session["visited"] = True


@pytest.fixture
def account(test_app):
    with test_app.app_context():
        db.session.add(User(email=EMAIL, password=PASSWORD, active=True))
        db.session.commit()


def test_the_session_id_changes_at_login(test_client, account):
    if not hasattr(test_client.application.session_interface, "regenerate"):
        pytest.skip("this product keeps sessions in a signed cookie")
    with test_client.application.app_context():
        _visit(test_client)
        before = _session_cookie(test_client)
        test_client.post("/login", data={"email": EMAIL, "password": PASSWORD})
        after = _session_cookie(test_client)

    assert before and after
    assert before != after


def _stored(app, cookie_value):
    """What the server keeps under the session id a cookie carries."""
    interface = app.session_interface
    sid = cookie_value
    if getattr(interface, "use_signer", False):
        sid = interface._unsign(app, cookie_value)
    return interface._retrieve_session_data(interface._get_store_id(sid))


def test_the_planted_id_is_not_signed_in_afterwards(test_client, test_app, account):
    """Checked in the store itself: the requests of one test share an app
    context, so Flask-Login's per-request user cache cannot tell."""
    if not hasattr(test_app.session_interface, "regenerate"):
        pytest.skip("this product keeps sessions in a signed cookie")
    with test_app.app_context():
        _visit(test_client)
        planted = _session_cookie(test_client)
        test_client.post("/login", data={"email": EMAIL, "password": PASSWORD})
        current = _session_cookie(test_client)

        assert _stored(test_app, planted) is None
        assert _stored(test_app, current).get("_user_id")
