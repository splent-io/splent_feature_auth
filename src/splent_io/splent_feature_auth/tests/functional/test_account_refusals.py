"""What My account and the accounts screen say when a change is refused
(ID-15): in the reader's language, and never a 500 when two requests take
the same address at once."""

import pytest

from splent_framework.db import db
from splent_io.splent_feature_auth.models import User
from splent_io.splent_feature_auth.services import AuthenticationService

PASSWORD = "analytical-engine"


def _open(test_app, email, role="user"):
    with test_app.app_context():
        user = User(email=email, password=PASSWORD, role=role, active=True)
        db.session.add(user)
        db.session.commit()
        return user.id


def _sign_in(client, email):
    client.post("/login", data={"email": email, "password": PASSWORD})


def _email(test_app, user_id):
    with test_app.app_context():
        return db.session.get(User, user_id).email


@pytest.fixture
def in_spanish(test_app, test_client, monkeypatch):
    supported = list(test_app.config.get("BABEL_SUPPORTED_LOCALES") or ["en"])
    if "es" not in supported:
        monkeypatch.setitem(
            test_app.config, "BABEL_SUPPORTED_LOCALES", [*supported, "es"]
        )
    with test_client.session_transaction() as session:
        session["locale"] = "es"
    return test_client


@pytest.fixture
def no_confirmation(test_app, monkeypatch):
    """A product that confirms no addresses: a new one applies at once."""
    monkeypatch.delitem(test_app.splent_services, "ConfirmemailService", raising=False)


def test_a_wrong_current_password_is_said_in_spanish(test_client, test_app, in_spanish):
    _open(test_app, "ada@example.com")
    _sign_in(test_client, "ada@example.com")

    response = test_client.post(
        "/account",
        data={
            "email": "ada@example.com",
            "current_password": "not-it-at-all",
            "new_password": "a-brand-new-one",
            "confirm_password": "a-brand-new-one",
        },
        follow_redirects=True,
    )

    assert "La contraseña actual no es correcta." in response.data.decode()


def test_an_address_taken_meanwhile_is_a_refusal_not_a_500(
    test_client, test_app, in_english, no_confirmation, monkeypatch
):
    """The address was free when it was checked, and another account took it
    before the write: the unique key refuses, and the page says why."""
    ada = _open(test_app, "ada@example.com")
    _open(test_app, "taken@example.com")
    _sign_in(test_client, "ada@example.com")
    monkeypatch.setattr(
        AuthenticationService, "is_email_available", lambda self, e: True
    )

    response = test_client.post(
        "/account",
        data={"email": "taken@example.com", "current_password": PASSWORD},
        follow_redirects=True,
    )

    assert response.status_code == 200
    assert b"That email already has an account." in response.data
    assert _email(test_app, ada) == "ada@example.com"


def test_the_accounts_screen_refuses_an_address_taken_meanwhile(
    test_client, test_app, in_english, monkeypatch
):
    _open(test_app, "root@example.com", role="admin")
    ada = _open(test_app, "ada@example.com")
    _open(test_app, "taken@example.com")
    _sign_in(test_client, "root@example.com")
    monkeypatch.setattr(
        AuthenticationService, "is_email_available", lambda self, e: True
    )

    response = test_client.post(
        f"/admin/users/{ada}/edit",
        data={"email": "taken@example.com", "role": "user", "active": "y"},
        follow_redirects=True,
    )

    assert response.status_code == 200
    assert b"That email already has an account." in response.data
    assert _email(test_app, ada) == "ada@example.com"


def test_creating_an_account_with_a_taken_address_is_refused(test_client, test_app):
    from splent_io.splent_feature_auth.errors import EmailTaken

    _open(test_app, "ada@example.com")
    with test_app.app_context():
        with pytest.raises(EmailTaken):
            AuthenticationService().create_user(
                email="ada@example.com", password="x" * 12
            )
