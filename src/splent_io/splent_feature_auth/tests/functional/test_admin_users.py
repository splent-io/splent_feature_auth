"""The accounts screen an administrator uses to let colleagues in.

The generic CRUD could create an account but never give it a role, so every
colleague created there met a 403 at the panel door. These pin the flow the
panel now offers: create with a role, deactivate, set a new password, and
never lock yourself out.
"""

import pytest

from splent_framework.db import db
from splent_io.splent_feature_auth.models import User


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
def plain_client(test_client, test_app):
    with test_app.app_context():
        user = User(
            email="plain@example.com", password="plainpass", role="user", active=True
        )
        db.session.add(user)
        db.session.commit()
    test_client.post(
        "/login", data={"email": "plain@example.com", "password": "plainpass"}
    )
    return test_client


def _user(test_app, email):
    with test_app.app_context():
        return User.query.filter_by(email=email).first()


def test_the_screen_is_for_administrators_only(plain_client, test_client):
    assert plain_client.get("/admin/users").status_code == 403
    plain_client.get("/logout")
    assert test_client.get("/admin/users").status_code in (302, 401)


def test_lists_accounts_with_their_role(admin_client):
    response = admin_client.get("/admin/users")
    assert response.status_code == 200
    assert b"admin@example.com" in response.data
    assert b"/admin/users/new" in response.data


def test_creates_an_administrator_who_can_log_in_and_reach_the_panel(
    admin_client, test_client, test_app
):
    response = admin_client.post(
        "/admin/users/new",
        data={
            "email": "colleague@example.com",
            "password": "colleague1",
            "role": "admin",
            "active": "y",
        },
        follow_redirects=False,
    )
    assert response.status_code == 302
    created = _user(test_app, "colleague@example.com")
    assert created.role == "admin"
    assert created.active is True
    assert created.check_password("colleague1")

    admin_client.get("/logout")
    login = test_client.post(
        "/login", data={"email": "colleague@example.com", "password": "colleague1"}
    )
    assert login.status_code == 302
    assert test_client.get("/admin/users").status_code == 200


def test_refuses_a_duplicate_email(admin_client, test_app):
    response = admin_client.post(
        "/admin/users/new",
        data={
            "email": "admin@example.com",
            "password": "whatever1",
            "role": "user",
            "active": "y",
        },
        follow_redirects=True,
    )
    assert response.status_code == 200
    with test_app.app_context():
        assert User.query.filter_by(email="admin@example.com").count() == 1


def test_refuses_a_short_password(admin_client, test_app):
    admin_client.post(
        "/admin/users/new",
        data={
            "email": "short@example.com",
            "password": "abc",
            "role": "user",
            "active": "y",
        },
    )
    assert _user(test_app, "short@example.com") is None


def test_edits_role_status_and_password(admin_client, test_client, test_app):
    with test_app.app_context():
        other = User(
            email="other@example.com", password="otherpass", role="user", active=True
        )
        db.session.add(other)
        db.session.commit()
        other_id = other.id

    response = admin_client.post(
        f"/admin/users/{other_id}/edit",
        data={
            "email": "other@example.com",
            "role": "staff",
            "new_password": "renewed12",
        },
        follow_redirects=False,
    )
    assert response.status_code == 302
    edited = _user(test_app, "other@example.com")
    assert edited.role == "staff"
    assert edited.active is False
    assert edited.check_password("renewed12")

    # Deactivated means the door is shut, whatever the password.
    admin_client.get("/logout")
    login = test_client.post(
        "/login", data={"email": "other@example.com", "password": "renewed12"}
    )
    assert login.status_code == 200


def test_a_blank_new_password_keeps_the_current_one(admin_client, test_app):
    with test_app.app_context():
        other = User(
            email="keep@example.com", password="keepthis1", role="user", active=True
        )
        db.session.add(other)
        db.session.commit()
        other_id = other.id
    admin_client.post(
        f"/admin/users/{other_id}/edit",
        data={
            "email": "keep@example.com",
            "role": "user",
            "active": "y",
            "new_password": "",
        },
    )
    assert _user(test_app, "keep@example.com").check_password("keepthis1")


def test_an_administrator_cannot_lock_themselves_out(admin_client, test_app):
    me = _user(test_app, "admin@example.com")
    admin_client.post(
        f"/admin/users/{me.id}/edit",
        data={"email": "admin@example.com", "role": "user", "active": "y"},
    )
    assert _user(test_app, "admin@example.com").role == "admin"
    admin_client.post(
        f"/admin/users/{me.id}/edit",
        data={"email": "admin@example.com", "role": "admin"},
    )
    assert _user(test_app, "admin@example.com").active is True


def test_unknown_account_is_a_404(admin_client):
    assert admin_client.get("/admin/users/99999/edit").status_code == 404
