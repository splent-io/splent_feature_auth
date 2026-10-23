"""Waiting for a confirmation and switched off are two states, on every screen.

active used to be one flag for both. Unticking it on the accounts screen
sent an account back to wait for a link, and a confirmation link still in a
mailbox reopened an account an administrator had closed. The login says
which of the two keeps an account out, the accounts screen lists them apart,
and its form sets each on its own.
"""

import re

import pytest

from splent_framework.db import db
from splent_io.splent_feature_auth.models import User, utcnow


@pytest.fixture
def requiring(test_app, monkeypatch):
    """A product that keeps unverified accounts out, whatever it installs."""
    monkeypatch.setitem(test_app.config, "AUTH_REQUIRE_VERIFIED_EMAIL", True)


@pytest.fixture
def admin_client(test_client, test_app, requiring):
    with test_app.app_context():
        db.session.add(
            User(email="admin@example.com", password="adminpass", role="admin")
        )
        db.session.commit()
    test_client.post(
        "/login", data={"email": "admin@example.com", "password": "adminpass"}
    )
    return test_client


def _add(test_app, email, **state):
    with test_app.app_context():
        user = User(email=email, password="analytical", **state)
        db.session.add(user)
        db.session.commit()
        return user.id


def _checkbox(page, name):
    """The <input> tag of the checkbox called ``name``."""
    return re.search(rf'<input[^>]*name="{name}"[^>]*>', page).group(0)


def _get(test_app, user_id):
    with test_app.app_context():
        return db.session.get(User, user_id)


def test_an_unverified_account_is_told_to_follow_its_link(
    test_client, test_app, requiring, in_english
):
    _add(test_app, "waiting@example.com", email_verified_at=None)

    page = test_client.post(
        "/login", data={"email": "waiting@example.com", "password": "analytical"}
    ).data.decode()

    assert 'data-reason="inactive"' in page
    assert test_client.get("/account").status_code == 302


def test_a_switched_off_account_is_told_to_ask_an_administrator(
    test_client, test_app, requiring, in_english
):
    _add(test_app, "off@example.com", disabled_at=utcnow())

    page = test_client.post(
        "/login", data={"email": "off@example.com", "password": "analytical"}
    ).data.decode()

    assert 'data-reason="inactive"' in page
    assert "Ask an administrator" in page


def test_the_list_tells_waiting_from_switched_off(admin_client, test_app, in_english):
    _add(test_app, "waiting@example.com", email_verified_at=None)
    _add(test_app, "off@example.com", disabled_at=utcnow())

    page = admin_client.get("/admin/users").data.decode()

    assert "Waiting for confirmation" in page
    assert "Inactive" in page


def test_saving_a_waiting_account_does_not_switch_it_off(admin_client, test_app):
    waiting = _add(test_app, "waiting@example.com", email_verified_at=None)
    form = admin_client.get(f"/admin/users/{waiting}/edit").data.decode()
    # Switched on, though it cannot sign in yet, and its address unconfirmed.
    assert "checked" in _checkbox(form, "active")
    assert "checked" not in _checkbox(form, "email_verified")

    admin_client.post(
        f"/admin/users/{waiting}/edit",
        data={"email": "waiting@example.com", "role": "staff", "active": "y"},
    )

    user = _get(test_app, waiting)
    assert user.role == "staff"
    assert user.disabled_at is None
    assert user.email_verified_at is None


def test_an_administrator_can_vouch_for_the_address(admin_client, test_app):
    waiting = _add(test_app, "waiting@example.com", email_verified_at=None)

    admin_client.post(
        f"/admin/users/{waiting}/edit",
        data={
            "email": "waiting@example.com",
            "role": "user",
            "active": "y",
            "email_verified": "y",
        },
    )

    assert _get(test_app, waiting).email_verified_at is not None


def test_switching_off_keeps_the_address_verified(admin_client, test_app):
    ada = _add(test_app, "ada@example.com")

    admin_client.post(
        f"/admin/users/{ada}/edit",
        data={"email": "ada@example.com", "role": "user", "email_verified": "y"},
    )

    user = _get(test_app, ada)
    assert user.disabled_at is not None
    assert user.email_verified_at is not None
