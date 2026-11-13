"""Changing your own password, without asking an administrator.

The accounts screen is for administrators, so before this existed a reader or
an editor could not change the password somebody else had chosen for them.
"""

import re

import pytest

from splent_framework.db import db
from splent_io.splent_feature_auth.models import User


def _sign_in(test_client, test_app, email, role="user", password="original12"):
    with test_app.app_context():
        user = User(email=email, password=password, role=role, active=True)
        db.session.add(user)
        db.session.commit()
    test_client.post("/login", data={"email": email, "password": password})
    return test_client


def _user(test_app, email):
    with test_app.app_context():
        return User.query.filter_by(email=email).first()


def test_anonymous_is_sent_to_login(test_client):
    assert test_client.get("/account").status_code in (302, 401)


@pytest.mark.parametrize("role", ["user", "staff", "admin"])
def test_every_signed_in_role_reaches_it(test_client, test_app, role):
    client = _sign_in(test_client, test_app, f"{role}@example.com", role=role)
    response = client.get("/account")
    assert response.status_code == 200
    assert b'name="new_password"' in response.data


def test_changes_the_password_and_the_new_one_works(test_client, test_app):
    client = _sign_in(test_client, test_app, "reader@example.com")
    response = client.post(
        "/account",
        data={
            "email": "reader@example.com",
            "current_password": "original12",
            "new_password": "chosenbyme1",
            "confirm_password": "chosenbyme1",
        },
        follow_redirects=False,
    )
    assert response.status_code == 302
    assert _user(test_app, "reader@example.com").check_password("chosenbyme1")

    client.get("/logout")
    assert (
        test_client.post(
            "/login", data={"email": "reader@example.com", "password": "chosenbyme1"}
        ).status_code
        == 302
    )


def test_the_current_password_is_required(test_client, test_app):
    client = _sign_in(test_client, test_app, "reader@example.com")
    client.post(
        "/account",
        data={
            "email": "reader@example.com",
            "current_password": "",
            "new_password": "chosenbyme1",
            "confirm_password": "chosenbyme1",
        },
    )
    assert _user(test_app, "reader@example.com").check_password("original12")


def test_a_wrong_current_password_changes_nothing(test_client, test_app):
    client = _sign_in(test_client, test_app, "reader@example.com")
    client.post(
        "/account",
        data={
            "email": "reader@example.com",
            "current_password": "notthisone",
            "new_password": "chosenbyme1",
            "confirm_password": "chosenbyme1",
        },
    )
    assert _user(test_app, "reader@example.com").check_password("original12")


def test_the_two_new_passwords_must_match(test_client, test_app):
    client = _sign_in(test_client, test_app, "reader@example.com")
    client.post(
        "/account",
        data={
            "email": "reader@example.com",
            "current_password": "original12",
            "new_password": "chosenbyme1",
            "confirm_password": "somethingelse1",
        },
    )
    assert _user(test_app, "reader@example.com").check_password("original12")


def test_a_short_new_password_is_refused(test_client, test_app):
    client = _sign_in(test_client, test_app, "reader@example.com")
    client.post(
        "/account",
        data={
            "email": "reader@example.com",
            "current_password": "original12",
            "new_password": "abc",
            "confirm_password": "abc",
        },
    )
    assert _user(test_app, "reader@example.com").check_password("original12")


def test_nobody_promotes_themselves_here(test_client, test_app):
    """The form carries no role and no active flag, and a posted one is ignored."""
    client = _sign_in(test_client, test_app, "reader@example.com")
    client.post(
        "/account",
        data={"email": "reader@example.com", "role": "admin", "active": "y"},
    )
    reader = _user(test_app, "reader@example.com")
    assert reader.role == "user"
    assert client.get("/admin/users").status_code == 403


def test_the_email_can_be_corrected_but_not_taken(test_client, test_app, monkeypatch):
    """Where nothing confirms addresses the new one applies at once, with
    the current password (test_address_change.py covers the rest)."""
    monkeypatch.delitem(test_app.splent_services, "ConfirmemailService", raising=False)
    with test_app.app_context():
        db.session.add(
            User(email="taken@example.com", password="whatever12", role="user")
        )
        db.session.commit()
    client = _sign_in(test_client, test_app, "reader@example.com")

    client.post(
        "/account",
        data={"email": "taken@example.com", "current_password": "original12"},
    )
    assert _user(test_app, "reader@example.com") is not None

    client.post(
        "/account",
        data={"email": "corrected@example.com", "current_password": "original12"},
    )
    assert _user(test_app, "corrected@example.com") is not None


def test_an_invalid_email_is_refused(test_client, test_app):
    client = _sign_in(test_client, test_app, "reader@example.com")
    client.post("/account", data={"email": "not an address"})
    assert _user(test_app, "reader@example.com") is not None


def test_the_new_password_says_what_it_has_to_be(test_client, test_app, in_english):
    # UXA-46: the least length is said before the password is typed.
    from splent_io.splent_feature_auth.passwords import min_length

    _sign_in(test_client, test_app, "rules@example.com")
    body = test_client.get("/account").data.decode()

    with test_app.app_context():
        least = min_length()
    assert f"At least {least} characters." in body
    field = re.search(r'<input[^>]*name="new_password"[^>]*>', body).group(0)
    assert "data-reveal" in field
