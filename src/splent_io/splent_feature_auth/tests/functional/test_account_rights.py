"""Deleting your own account and taking your data, from My account (ID-13).

Both ask for a sign-in made a moment ago, so a session left open on a
shared machine neither deletes the account nor hands its data over.
"""

import json
import time

import pytest

from splent_framework.db import db
from splent_io.splent_feature_auth import account_data
from splent_io.splent_feature_auth.models import User
from splent_io.splent_feature_auth.reauth import SESSION_KEY

EMAIL = "ada@example.com"
PASSWORD = "analytical-engine"


def _open(test_app, email=EMAIL, role="user"):
    with test_app.app_context():
        user = User(email=email, password=PASSWORD, role=role, active=True)
        db.session.add(user)
        db.session.commit()
        return user.id


@pytest.fixture
def signed_in(test_client, test_app, in_english):
    user_id = _open(test_app)
    test_client.post("/login", data={"email": EMAIL, "password": PASSWORD})
    return user_id


def _get(test_app, user_id):
    with test_app.app_context():
        return db.session.get(User, user_id)


def _long_ago(client):
    with client.session_transaction() as session:
        session[SESSION_KEY] = int(time.time()) - 24 * 3600


@pytest.fixture
def exporters(monkeypatch):
    """The registry as it is, restored after the test."""
    monkeypatch.setattr(account_data, "_exporters", dict(account_data._exporters))


# ── Deleting the account ──────────────────────────────────────────────


def test_my_account_offers_both(test_client, signed_in):
    body = test_client.get("/account").data.decode()

    assert 'href="/account/export"' in body
    assert 'href="/account/delete"' in body


def test_the_page_asks_for_the_address_again(test_client, signed_in):
    response = test_client.get("/account/delete")

    assert response.status_code == 200
    assert b"Type your email address to confirm" in response.data


def test_a_wrong_address_deletes_nothing(test_client, test_app, signed_in):
    response = test_client.post("/account/delete", data={"email": "eve@example.com"})

    assert response.status_code == 400
    assert b"exactly to confirm" in response.data
    assert _get(test_app, signed_in) is not None


def test_the_address_typed_again_deletes_the_account_and_signs_out(
    test_client, test_app, signed_in
):
    response = test_client.post("/account/delete", data={"email": " ADA@example.com "})

    assert response.status_code == 302
    assert _get(test_app, signed_in) is None
    assert test_client.get("/account").status_code in (302, 401)


def test_an_old_sign_in_is_asked_for_again(test_client, test_app, signed_in):
    _long_ago(test_client)

    response = test_client.post("/account/delete", data={"email": EMAIL})

    assert response.status_code == 303
    assert "/account/reauthenticate" in response.headers["Location"]
    assert _get(test_app, signed_in) is not None


def test_the_only_administrator_cannot_delete_itself(test_client, test_app, in_english):
    admin = _open(test_app, "root@example.com", role="admin")
    test_client.post("/login", data={"email": "root@example.com", "password": PASSWORD})

    response = test_client.post("/account/delete", data={"email": "root@example.com"})

    assert response.status_code == 400
    assert b"You are the only administrator" in response.data
    assert _get(test_app, admin) is not None


def test_an_administrator_with_a_colleague_can(test_client, test_app, in_english):
    _open(test_app, "colleague@example.com", role="admin")
    admin = _open(test_app, "root@example.com", role="admin")
    test_client.post("/login", data={"email": "root@example.com", "password": PASSWORD})

    test_client.post("/account/delete", data={"email": "root@example.com"})

    assert _get(test_app, admin) is None


def test_a_product_can_keep_deletion_with_the_administrators(
    test_client, test_app, signed_in, monkeypatch
):
    monkeypatch.setitem(test_app.config, "AUTH_SELF_DELETION", False)

    assert test_client.get("/account/delete").status_code == 404
    assert 'href="/account/delete"' not in test_client.get("/account").data.decode()


def test_rows_that_must_stay_are_said_and_nothing_is_deleted(
    test_client, test_app, signed_in, monkeypatch
):
    from splent_io.splent_feature_auth import routes as auth_routes
    from splent_io.splent_feature_auth.services import AccountInUseError

    def refuse(user):
        raise AccountInUseError("data_set")

    # On the instance the routes use, as the accounts screen's test does: a
    # patch of the class would miss an instance attribute that test leaves.
    monkeypatch.setattr(auth_routes.authentication_service, "delete_account", refuse)

    response = test_client.post("/account/delete", data={"email": EMAIL})

    assert response.status_code == 400
    assert b"has to stay where others cite it" in response.data
    assert b"data_set" not in response.data
    assert _get(test_app, signed_in) is not None


# ── Taking the data ──────────────────────────────────────────────────


def test_the_export_is_a_json_file_of_the_account(test_client, signed_in):
    response = test_client.get("/account/export")

    assert response.status_code == 200
    assert response.mimetype == "application/json"
    assert "attachment" in response.headers["Content-Disposition"]
    assert response.headers["Cache-Control"] == "no-store"
    data = json.loads(response.data)
    assert data["account"]["email"] == EMAIL
    assert data["account"]["id"] == signed_in
    assert data["exported_at"].endswith("+00:00")


def test_the_export_holds_no_secret(test_client, signed_in):
    text = test_client.get("/account/export").data.decode()

    assert PASSWORD not in text
    assert '"password":' not in text
    assert "session_version" not in text


def test_every_feature_that_registers_an_exporter_adds_its_part(
    test_client, signed_in, exporters
):
    account_data.register_account_exporter(
        "reports", lambda user: [{"title": "First", "owner": user.id}]
    )

    data = json.loads(test_client.get("/account/export").data)

    assert data["reports"] == [{"title": "First", "owner": signed_in}]


def test_a_part_that_fails_is_named_and_the_rest_exported(
    test_client, signed_in, exporters
):
    def broken(user):
        raise RuntimeError("the index is down")

    account_data.register_account_exporter("search", broken)

    data = json.loads(test_client.get("/account/export").data)

    assert data["incomplete"] == ["search"]
    assert data["account"]["email"] == EMAIL


def test_an_old_sign_in_is_asked_for_again_before_the_export(test_client, signed_in):
    _long_ago(test_client)

    response = test_client.get("/account/export")

    assert response.status_code == 303
    assert "/account/reauthenticate" in response.headers["Location"]
