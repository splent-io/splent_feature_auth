"""The accounts screen and My account follow the product's password policy.

Both forms carried their own 8, so a product that wanted longer passwords,
or a second box to catch a typo, had to override them. They now ask
passwords.py, which reads AUTH_PASSWORD_MIN_LENGTH and AUTH_PASSWORD_CONFIRM.
The settings are changed on the product's config for one test at a time.
"""

import pytest

from splent_framework.db import db
from splent_io.splent_feature_auth.models import User

LONGER = 12


@pytest.fixture
def admin_client(test_client, test_app):
    with test_app.app_context():
        admin = User(
            email="admin@example.com", password="adminpass", role="admin", active=True
        )
        db.session.add(admin)
        db.session.commit()
    test_client.post(
        "/login", data={"email": "admin@example.com", "password": "adminpass"}
    )
    return test_client


@pytest.fixture
def reader_client(test_client, test_app):
    with test_app.app_context():
        reader = User(
            email="reader@example.com", password="original12", role="user", active=True
        )
        db.session.add(reader)
        db.session.commit()
    test_client.post(
        "/login", data={"email": "reader@example.com", "password": "original12"}
    )
    return test_client


@pytest.fixture
def longer_passwords(test_app, monkeypatch):
    monkeypatch.setitem(test_app.config, "AUTH_PASSWORD_MIN_LENGTH", LONGER)
    return LONGER


@pytest.fixture
def ask_twice(test_app, monkeypatch):
    monkeypatch.setitem(test_app.config, "AUTH_PASSWORD_CONFIRM", True)


@pytest.fixture
def ask_once(test_app, monkeypatch):
    """The default, set explicitly so a product that asks twice runs these too."""
    monkeypatch.setitem(test_app.config, "AUTH_PASSWORD_CONFIRM", False)


def _user(test_app, email):
    with test_app.app_context():
        return User.query.filter_by(email=email).first()


def _other(test_app, password="otherpass1"):
    with test_app.app_context():
        other = User(
            email="other@example.com", password=password, role="user", active=True
        )
        db.session.add(other)
        db.session.commit()
        return other.id


def _create(client, password, **extra):
    return client.post(
        "/admin/users/new",
        data={
            "email": "new@example.com",
            "password": password,
            "role": "user",
            "active": "y",
            **extra,
        },
    )


# ── The minimum ──────────────────────────────────────────────────────────────


def test_the_accounts_screen_refuses_less_than_the_product_minimum(
    admin_client, test_app, longer_passwords, in_english
):
    response = _create(admin_client, "a" * (LONGER - 1))

    assert _user(test_app, "new@example.com") is None
    assert f"at least {LONGER} characters" in response.get_data(as_text=True)


def test_the_accounts_screen_accepts_the_product_minimum(
    admin_client, test_app, longer_passwords, ask_once
):
    _create(admin_client, "a" * LONGER)

    assert _user(test_app, "new@example.com").check_password("a" * LONGER)


def test_the_accounts_screen_refuses_a_password_longer_than_the_maximum(
    admin_client, test_app, in_english
):
    response = _create(admin_client, "a" * 129)

    assert _user(test_app, "new@example.com") is None
    assert "at most 128 characters" in response.get_data(as_text=True)


def test_my_account_refuses_a_password_longer_than_the_maximum(reader_client, test_app):
    too_long = "a" * 129
    reader_client.post(
        "/account",
        data={
            "email": "reader@example.com",
            "current_password": "original12",
            "new_password": too_long,
            "confirm_password": too_long,
        },
    )

    assert _user(test_app, "reader@example.com").check_password("original12")


def test_a_new_password_set_by_an_administrator_follows_the_minimum(
    admin_client, test_app, longer_passwords
):
    other_id = _other(test_app)
    admin_client.post(
        f"/admin/users/{other_id}/edit",
        data={
            "email": "other@example.com",
            "role": "user",
            "active": "y",
            "new_password": "a" * (LONGER - 1),
        },
    )

    assert _user(test_app, "other@example.com").check_password("otherpass1")


def test_my_account_follows_the_minimum(reader_client, test_app, longer_passwords):
    too_short = "a" * (LONGER - 1)
    reader_client.post(
        "/account",
        data={
            "email": "reader@example.com",
            "current_password": "original12",
            "new_password": too_short,
            "confirm_password": too_short,
        },
    )

    assert _user(test_app, "reader@example.com").check_password("original12")


def test_an_existing_shorter_password_still_signs_in(
    test_client, test_app, longer_passwords
):
    """The rule applies when a password is set, never at login."""
    with test_app.app_context():
        db.session.add(
            User(email="old@example.com", password="eightchr", role="user", active=True)
        )
        db.session.commit()

    response = test_client.post(
        "/login", data={"email": "old@example.com", "password": "eightchr"}
    )

    assert response.status_code == 302


# ── Asking twice ─────────────────────────────────────────────────────────────


def test_the_accounts_screen_asks_once_by_default(admin_client, test_app, ask_once):
    other_id = _other(test_app)

    assert b'name="confirm_password"' not in admin_client.get("/admin/users/new").data
    assert (
        b'name="confirm_password"'
        not in admin_client.get(f"/admin/users/{other_id}/edit").data
    )


def test_the_accounts_screen_asks_twice_when_the_product_says_so(
    admin_client, test_app, ask_twice
):
    other_id = _other(test_app)

    assert b'name="confirm_password"' in admin_client.get("/admin/users/new").data
    assert (
        b'name="confirm_password"'
        in admin_client.get(f"/admin/users/{other_id}/edit").data
    )


def test_a_mismatch_creates_no_account(admin_client, test_app, ask_twice):
    _create(admin_client, "long-enough-1", confirm_password="long-enough-2")

    assert _user(test_app, "new@example.com") is None


def test_a_blank_repeat_creates_no_account(admin_client, test_app, ask_twice):
    _create(admin_client, "long-enough-1", confirm_password="")

    assert _user(test_app, "new@example.com") is None


def test_a_matching_repeat_creates_the_account(admin_client, test_app, ask_twice):
    _create(admin_client, "long-enough-1", confirm_password="long-enough-1")

    assert _user(test_app, "new@example.com").check_password("long-enough-1")


def test_an_administrator_mismatch_keeps_the_old_password(
    admin_client, test_app, ask_twice
):
    other_id = _other(test_app)
    admin_client.post(
        f"/admin/users/{other_id}/edit",
        data={
            "email": "other@example.com",
            "role": "user",
            "active": "y",
            "new_password": "long-enough-1",
            "confirm_password": "long-enough-2",
        },
    )

    assert _user(test_app, "other@example.com").check_password("otherpass1")


def test_editing_without_a_new_password_asks_for_no_repeat(
    admin_client, test_app, ask_twice
):
    other_id = _other(test_app)
    response = admin_client.post(
        f"/admin/users/{other_id}/edit",
        data={"email": "other@example.com", "role": "staff", "active": "y"},
    )

    assert response.status_code == 302
    edited = _user(test_app, "other@example.com")
    assert edited.role == "staff"
    assert edited.check_password("otherpass1")


def test_my_account_asks_twice_whatever_the_setting(reader_client, test_app, ask_once):
    """Turning the setting off never takes a box away from a form that had it."""
    assert b'name="confirm_password"' in reader_client.get("/account").data

    reader_client.post(
        "/account",
        data={
            "email": "reader@example.com",
            "current_password": "original12",
            "new_password": "chosenbyme1",
            "confirm_password": "",
        },
    )

    assert _user(test_app, "reader@example.com").check_password("original12")
