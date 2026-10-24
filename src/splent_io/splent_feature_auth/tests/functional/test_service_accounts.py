"""Accounts a program signs in with, marked by an administrator or the
terminal and by nobody else.

auth knew no service account, so the account a marketplace's client signs
in with lost its API tokens like a person's when its password was reset or
it was switched off. The flag lets the features that would cut a program
off spare it; only whoever runs the site sets it.
"""

import re

import pytest
from click.testing import CliRunner

from splent_framework.db import db
from splent_io.splent_feature_auth.commands import list_users, set_service_account
from splent_io.splent_feature_auth.models import User
from splent_io.splent_feature_auth.services import AuthenticationService

CLIENT = "marketplace@example.com"


@pytest.fixture
def admin_client(test_client):
    with test_client.application.app_context():
        db.session.add(
            User(email="boss@example.com", password="boss12345", role="admin")
        )
        db.session.add(User(email=CLIENT, password="machine123"))
        db.session.commit()
    test_client.post(
        "/login", data={"email": "boss@example.com", "password": "boss12345"}
    )
    return test_client


def _account(app, email):
    with app.app_context():
        return User.query.filter_by(email=email).first()


def test_a_new_account_is_a_person_s(test_client):
    with test_client.application.app_context():
        user = User(email="someone@example.com", password="someone123")
        db.session.add(user)
        db.session.commit()
        assert user.is_service_account is False


def test_the_accounts_screen_marks_and_unmarks_it(admin_client, in_english):
    app = admin_client.application
    client_id = _account(app, CLIENT).id

    admin_client.post(
        f"/admin/users/{client_id}/edit",
        data={"email": CLIENT, "role": "user", "active": "y", "service_account": "y"},
    )
    assert _account(app, CLIENT).is_service_account is True

    page = admin_client.get(f"/admin/users/{client_id}/edit").get_data(as_text=True)
    switch = re.search(r"<input[^>]*name=\"service_account\"[^>]*>", page).group(0)
    assert "checked" in switch

    listing = admin_client.get("/admin/users").get_data(as_text=True)
    row = listing.split(CLIENT, 1)[1].split("</tr>", 1)[0]
    assert "Service account" in row

    admin_client.post(
        f"/admin/users/{client_id}/edit",
        data={"email": CLIENT, "role": "user", "active": "y"},
    )
    assert _account(app, CLIENT).is_service_account is False


def test_the_accounts_screen_opens_one(admin_client):
    admin_client.post(
        "/admin/users/new",
        data={
            "email": "ci@example.com",
            "password": "pipeline123",
            "confirm_password": "pipeline123",
            "role": "user",
            "active": "y",
            "service_account": "y",
        },
    )
    assert _account(admin_client.application, "ci@example.com").is_service_account


def test_my_account_cannot_mark_itself(test_client):
    app = test_client.application
    with app.app_context():
        db.session.add(User(email=CLIENT, password="machine123"))
        db.session.commit()
    test_client.post("/login", data={"email": CLIENT, "password": "machine123"})

    test_client.post(
        "/account",
        data={
            "email": CLIENT,
            "service_account": "y",
            "is_service_account": "y",
        },
    )

    assert _account(app, CLIENT).is_service_account is False


def test_a_sign_up_cannot_ask_for_it(test_client):
    """Whatever a sign-up form or a provider passes on."""
    app = test_client.application
    with app.app_context():
        AuthenticationService().create_user(
            email="stranger@example.com",
            password="stranger123",
            is_service_account=True,
            service_account=True,
        )
    assert _account(app, "stranger@example.com").is_service_account is False


def test_the_terminal_marks_and_unmarks_it(test_client):
    app = test_client.application
    with app.app_context():
        db.session.add(User(email=CLIENT, password="machine123"))
        db.session.commit()
        marked = CliRunner().invoke(set_service_account, [CLIENT])
        listed = CliRunner().invoke(list_users, [])

    assert marked.exit_code == 0, marked.output
    assert "is now a service account" in marked.output
    assert "service" in listed.output.split(CLIENT, 1)[1].splitlines()[0]
    assert _account(app, CLIENT).is_service_account is True

    with app.app_context():
        unmarked = CliRunner().invoke(set_service_account, [CLIENT, "--off"])
    assert unmarked.exit_code == 0, unmarked.output
    assert _account(app, CLIENT).is_service_account is False


def test_the_terminal_refuses_an_unknown_address(test_client):
    with test_client.application.app_context():
        result = CliRunner().invoke(set_service_account, ["nobody@example.com"])
    assert result.exit_code == 1
    assert "No user with email" in result.output
