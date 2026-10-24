"""The two gates other features put on their views: a confirmed address
(verified_email_required) and a recent sign-in (recent_login_required).

A throwaway app with a fake account, so each answer is read on its own: the
product's own pages are covered by the functional tests.
"""

import time

import pytest
from flask import Blueprint, Flask
from flask_babel import Babel
from flask_login import LoginManager, UserMixin, login_user

from splent_io.splent_feature_auth.decorators import (
    CODE_EMAIL_UNCONFIRMED,
    CODE_REAUTHENTICATION_REQUIRED,
    recent_login_required,
    verified_email_required,
)
from splent_io.splent_feature_auth.reauth import SESSION_KEY


class _Account(UserMixin):
    id = 1
    email = "someone@example.com"
    confirmed = True

    def may_act_sensitively(self):
        return _Account.confirmed


@pytest.fixture
def app():
    _Account.confirmed = True
    app = Flask(__name__)
    app.config.update(SECRET_KEY="test", AUTH_REAUTH_SECONDS=600)
    Babel(app)
    manager = LoginManager(app)
    manager.user_loader(lambda _id: _Account())

    # The two pages the gates send people to, by the endpoints auth gives them.
    auth = Blueprint("auth", __name__)
    auth.add_url_rule("/account/confirm-email", "confirm_email", lambda: "confirm")
    auth.add_url_rule("/account/reauthenticate", "reauthenticate", lambda: "again")
    app.register_blueprint(auth)

    @app.route("/publish", methods=["GET", "POST"])
    @verified_email_required
    def publish():
        return "published"

    @app.route("/link", methods=["GET", "POST"])
    @recent_login_required
    def link():
        return "linked"

    @app.route("/sign-in")
    def sign_in():
        login_user(_Account())
        return "in"

    return app


@pytest.fixture
def client(app):
    client = app.test_client()
    client.get("/sign-in")
    return client


# ── A confirmed address ──────────────────────────────────────────────────────


def test_a_confirmed_account_goes_through(client):
    assert client.get("/publish").data == b"published"


def test_an_unconfirmed_account_is_sent_to_confirm_and_back(client):
    _Account.confirmed = False

    response = client.get("/publish?draft=1")

    assert response.status_code == 303
    assert response.headers["Location"].startswith("/account/confirm-email?next=")
    assert "next=/publish?draft%3D1" in response.headers["Location"]


def test_a_post_comes_back_to_the_page_it_was_sent_from(client):
    _Account.confirmed = False

    response = client.post("/publish", headers={"Referer": "http://localhost/mine"})

    assert response.status_code == 303
    assert "next=/mine" in response.headers["Location"]


def test_a_post_from_another_site_comes_back_nowhere(client):
    _Account.confirmed = False

    response = client.post("/publish", headers={"Referer": "https://evil.example/x"})

    assert response.headers["Location"] == "/account/confirm-email"


def test_a_json_caller_gets_a_403_with_its_code(client):
    _Account.confirmed = False

    response = client.post("/publish", json={})

    assert response.status_code == 403
    assert response.json["code"] == CODE_EMAIL_UNCONFIRMED
    assert response.json["confirm_url"].startswith("/account/confirm-email")


def test_nobody_signed_in_meets_the_login_first(app):
    response = app.test_client().get("/publish")
    assert response.status_code == 401


# ── A recent sign-in ─────────────────────────────────────────────────────────


def _signed_in_at(client, moment):
    with client.session_transaction() as session:
        session[SESSION_KEY] = moment


def test_a_recent_sign_in_goes_through(client):
    _signed_in_at(client, int(time.time()) - 60)
    assert client.get("/link").data == b"linked"


def test_an_old_sign_in_is_asked_to_prove_it_again(client):
    _signed_in_at(client, int(time.time()) - 601)

    response = client.get("/link")

    assert response.status_code == 303
    assert response.headers["Location"] == "/account/reauthenticate?next=/link"


def test_a_session_restored_from_a_cookie_was_never_signed_in_to(client):
    with client.session_transaction() as session:
        session.pop(SESSION_KEY, None)

    assert client.get("/link").status_code == 303


def test_a_json_caller_gets_a_401_with_its_code(client):
    _signed_in_at(client, 0)

    response = client.post("/link", json={})

    assert response.status_code == 401
    assert response.json["code"] == CODE_REAUTHENTICATION_REQUIRED
