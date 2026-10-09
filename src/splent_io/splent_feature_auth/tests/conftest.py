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
