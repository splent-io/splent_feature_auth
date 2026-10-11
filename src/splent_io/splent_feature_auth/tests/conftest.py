from splent_framework.fixtures.fixtures import *  # noqa: F401,F403
import pytest
from splent_io.splent_feature_auth.models import User
from splent_io.splent_feature_auth.throttle import (
    login_account_throttle,
    login_address_throttle,
    login_source_throttle,
)
from splent_framework.db import db


@pytest.fixture(autouse=True)
def clean_login_throttle():
    """What the login throttle counts in the process outlives a database
    reset, so every test starts from nothing. The rows in the database go
    with it."""
    login_address_throttle.reset()
    login_account_throttle.reset()
    login_source_throttle.reset()
    yield
    login_address_throttle.reset()
    login_account_throttle.reset()
    login_source_throttle.reset()


@pytest.fixture(scope="function")
def auth_test_user(test_app):
    with test_app.app_context():
        user = User(email="user1@example.com", active=True)
        user.set_password("1234")
        db.session.add(user)
        db.session.commit()
        # Expunge so the object is usable outside the session context
        db.session.expunge(user)
        return user


@pytest.fixture(scope="function")
def logged_in_client(test_client, auth_test_user):
    test_client.post(
        "/login",
        data={"email": "user1@example.com", "password": "1234"},
        follow_redirects=True,
    )
    return test_client


@pytest.fixture(scope="function")
def inactive_user(test_app):
    with test_app.app_context():
        user = User(email="inactive@example.com", active=False)
        user.set_password("1234")
        db.session.add(user)
        db.session.commit()
        return user


@pytest.fixture
def in_english(test_app, test_client, monkeypatch):
    """The test client reads the site in English, the language these tests assert.

    A product speaks its own language (a Spanish wiki answers in Spanish), so a
    test that reads English text asks for it, the way the language switcher
    does, and English is offered for the length of the test if the product
    does not offer it.
    """
    supported = list(test_app.config.get("BABEL_SUPPORTED_LOCALES") or ["en"])
    if "en" not in supported:
        monkeypatch.setitem(
            test_app.config, "BABEL_SUPPORTED_LOCALES", [*supported, "en"]
        )
    with test_client.session_transaction() as session:
        session["locale"] = "en"
    return test_client
