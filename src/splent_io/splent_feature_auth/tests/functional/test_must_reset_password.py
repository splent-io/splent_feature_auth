"""An account that must choose a new password before it signs in again.

The migration of uvlhub.io finds accounts whose password someone else may
know (a reset link of the old site that went to another spelling of the
address, and was followed). auth had no way to say "this password opens
nothing until it is replaced", so the migrator gave them a password nobody
knows. must_reset_password says it: the right password signs nobody in, it
asks the feature that resets passwords for a link to the account's address,
and the new password chosen through it opens the account again.
"""

import re

import pytest
import sqlalchemy as sa
from click.testing import CliRunner

from splent_framework.db import db
from splent_io.splent_feature_auth.commands import list_users, require_password_reset
from splent_io.splent_feature_auth.models import User
from splent_io.splent_feature_auth.services import (
    PASSWORD_RESET_SERVICE,
    AuthenticationService,
)
from splent_io.splent_feature_auth.tokens import PASSWORD_RESET, OneTimeTokenService

OWNER = "owner@example.com"
PASSWORD = "known-to-others"


class _Reset:
    """The feature that resets passwords, as auth sees it: mails a link to
    the account an address belongs to (the real one issues it the same
    way, on auth's tokens)."""

    links = []

    def send_reset_password_mail(self, email):
        user = AuthenticationService().find_by_email(email)
        token = OneTimeTokenService().issue(user, PASSWORD_RESET, 3600, user.email)
        _Reset.links.append((user.email, token))
        return token


@pytest.fixture
def resetting(test_app, monkeypatch):
    """A product with a feature that resets passwords."""
    _Reset.links = []
    monkeypatch.setitem(test_app.splent_services, PASSWORD_RESET_SERVICE, _Reset)
    return _Reset.links


@pytest.fixture
def not_resetting(test_app, monkeypatch):
    monkeypatch.delitem(test_app.splent_services, PASSWORD_RESET_SERVICE, raising=False)


def _add(test_app, email=OWNER, **state):
    with test_app.app_context():
        user = User(email=email, password=PASSWORD, **state)
        db.session.add(user)
        db.session.commit()
        return user.id


def _get(test_app, user_id):
    with test_app.app_context():
        return db.session.get(User, user_id)


def _login(client, email=OWNER, password=PASSWORD):
    return client.post("/login", data={"email": email, "password": password})


def _signed_in(client) -> bool:
    return client.get("/account").status_code == 200


# ── The sign-in ──────────────────────────────────────────────────────────────


def test_the_right_password_mails_a_link_and_signs_nobody_in(
    test_client, test_app, resetting, in_english
):
    _add(test_app, must_reset_password=True)

    page = _login(test_client).get_data(as_text=True)

    assert 'data-reason="reset_required"' in page
    assert "We sent you a link to choose one." in page
    assert [email for email, _ in resetting] == [OWNER]
    assert not _signed_in(test_client)


def test_a_wrong_password_learns_nothing_and_mails_nothing(
    test_client, test_app, resetting, in_english
):
    _add(test_app, must_reset_password=True)

    page = _login(test_client, password="a-guess").get_data(as_text=True)

    assert 'data-reason="credentials"' in page
    assert "Your account needs a new password" not in page
    assert resetting == []


def test_signing_in_again_and_again_mails_one_link(
    test_client, test_app, resetting, in_english
):
    _add(test_app, must_reset_password=True)

    for _attempt in range(3):
        page = _login(test_client).get_data(as_text=True)
        assert "We sent you a link to choose one." in page

    assert len(resetting) == 1


def test_without_a_feature_that_resets_an_administrator_sets_it(
    test_client, test_app, not_resetting, in_english
):
    _add(test_app, must_reset_password=True)

    page = _login(test_client).get_data(as_text=True)

    assert 'data-reason="reset_required"' in page
    assert "Ask an administrator to set one." in page
    assert not _signed_in(test_client)


def test_the_new_password_from_the_link_opens_the_account(
    test_client, test_app, resetting
):
    user_id = _add(test_app, must_reset_password=True)
    _login(test_client)
    [(_email, token)] = resetting

    with test_app.app_context():
        user = AuthenticationService().reset_password_with_token(token, "chosen-anew")
        assert user is not None and user.must_reset_password is False

    assert not _signed_in(test_client)
    _login(test_client, password="chosen-anew")
    assert _signed_in(test_client)
    assert _get(test_app, user_id).must_reset_password is False


def test_a_migration_sets_it_with_a_plain_update(test_client, test_app, resetting):
    """What uvlhub's migrator writes, with SQLAlchemy Core and no model."""
    _add(test_app)
    with test_app.app_context():
        with db.engine.begin() as connection:
            connection.execute(
                sa.text(
                    "UPDATE `user` SET must_reset_password = 1 WHERE email = :email"
                ),
                {"email": OWNER},
            )
        db.session.remove()

    _login(test_client)

    assert not _signed_in(test_client)
    assert [email for email, _ in resetting] == [OWNER]


def test_asking_for_it_ends_the_sessions_the_account_has(
    test_client, test_app, resetting
):
    user_id = _add(test_app)
    _login(test_client)
    assert _signed_in(test_client)

    with test_app.app_context():
        db.session.get(User, user_id).must_reset_password = True
        db.session.commit()
    assert not _signed_in(test_client)

    # Taken back without a new password, the sessions stay ended.
    with test_app.app_context():
        db.session.get(User, user_id).must_reset_password = False
        db.session.commit()
    assert not _signed_in(test_client)


def test_it_is_not_active_in_python_or_in_sql(clean_database, test_app):
    user_id = _add(test_app, must_reset_password=True)
    with test_app.app_context():
        user = db.session.get(User, user_id)
        assert user.active is False
        assert user.awaiting_email_verification is False
        assert User.query.filter_by(active=True).all() == []
        assert User.query.filter_by(active=False).one().id == user_id


# ── Who sets it ──────────────────────────────────────────────────────────────


@pytest.fixture
def admin_client(test_client, test_app):
    with test_app.app_context():
        db.session.add(
            User(email="boss@example.com", password="boss12345", role="admin")
        )
        db.session.commit()
    test_client.post(
        "/login", data={"email": "boss@example.com", "password": "boss12345"}
    )
    return test_client


def _checkbox(page, name):
    return re.search(rf'<input[^>]*name="{name}"[^>]*>', page).group(0)


def test_the_accounts_screen_asks_for_it_and_takes_it_back(
    admin_client, test_app, in_english
):
    user_id = _add(test_app)

    admin_client.post(
        f"/admin/users/{user_id}/edit",
        data={
            "email": OWNER,
            "role": "user",
            "active": "y",
            "must_reset_password": "y",
        },
    )
    assert _get(test_app, user_id).must_reset_password is True

    page = admin_client.get(f"/admin/users/{user_id}/edit").get_data(as_text=True)
    assert "checked" in _checkbox(page, "must_reset_password")
    listing = admin_client.get("/admin/users").get_data(as_text=True)
    assert "Must choose a new password" in listing.split(OWNER, 1)[1].split("</tr>")[0]

    admin_client.post(
        f"/admin/users/{user_id}/edit",
        data={"email": OWNER, "role": "user", "active": "y"},
    )
    assert _get(test_app, user_id).must_reset_password is False


def test_a_password_the_administrator_sets_with_it_is_one_to_replace(
    admin_client, test_app
):
    user_id = _add(test_app)

    admin_client.post(
        f"/admin/users/{user_id}/edit",
        data={
            "email": OWNER,
            "role": "user",
            "active": "y",
            "new_password": "temporary-1",
            "confirm_password": "temporary-1",
            "must_reset_password": "y",
        },
    )

    user = _get(test_app, user_id)
    assert user.check_password("temporary-1")
    assert user.must_reset_password is True


def test_a_new_account_can_be_opened_with_it(admin_client, test_app):
    admin_client.post(
        "/admin/users/new",
        data={
            "email": "new@example.com",
            "password": "temporary-1",
            "confirm_password": "temporary-1",
            "role": "user",
            "active": "y",
            "must_reset_password": "y",
        },
    )
    with test_app.app_context():
        user = AuthenticationService().find_by_email("new@example.com")
        assert user.must_reset_password is True


def test_an_administrator_cannot_ask_it_of_their_own_account(
    admin_client, test_app, in_english
):
    with test_app.app_context():
        boss = AuthenticationService().find_by_email("boss@example.com").id

    page = admin_client.post(
        f"/admin/users/{boss}/edit",
        data={
            "email": "boss@example.com",
            "role": "admin",
            "active": "y",
            "must_reset_password": "y",
        },
    ).get_data(as_text=True)

    assert "You cannot ask your own account for a new password here." in page
    assert _get(test_app, boss).must_reset_password is False


def test_my_account_cannot_ask_it_of_itself(test_client, test_app):
    user_id = _add(test_app)
    _login(test_client)

    test_client.post("/account", data={"email": OWNER, "must_reset_password": "y"})

    assert _get(test_app, user_id).must_reset_password is False


def test_a_sign_up_cannot_ask_for_it(clean_database, test_app):
    with test_app.app_context():
        user = AuthenticationService().create_user(
            email="stranger@example.com",
            password="stranger123",
            must_reset_password=True,
        )
        assert user.must_reset_password is False


def test_the_terminal_asks_for_it_and_takes_it_back(clean_database, test_app):
    user_id = _add(test_app)
    with test_app.app_context():
        asked = CliRunner().invoke(require_password_reset, [OWNER])
        listed = CliRunner().invoke(list_users, [])

    assert asked.exit_code == 0, asked.output
    assert "has to choose a new password" in asked.output
    assert "new password" in listed.output.split(OWNER, 1)[1].splitlines()[0]
    assert _get(test_app, user_id).must_reset_password is True

    with test_app.app_context():
        taken_back = CliRunner().invoke(require_password_reset, [OWNER, "--off"])
    assert taken_back.exit_code == 0, taken_back.output
    assert _get(test_app, user_id).must_reset_password is False


def test_the_terminal_refuses_an_unknown_address(clean_database, test_app):
    with test_app.app_context():
        result = CliRunner().invoke(require_password_reset, ["nobody@example.com"])
    assert result.exit_code == 1
    assert "No user with email" in result.output
