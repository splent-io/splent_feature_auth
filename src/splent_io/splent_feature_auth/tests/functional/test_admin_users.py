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


# A request that should set a password sends the repeat too. The form only
# reads it in a product that sets AUTH_PASSWORD_CONFIRM, so these pass in
# every product (test_password_policy.py covers the setting itself).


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
            "confirm_password": "colleague1",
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
            "confirm_password": "whatever1",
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
            "confirm_password": "renewed12",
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


# ── Roles the vocabulary does not know ───────────────────────────────────────
#
# The terminal now refuses a role outside models.ROLES, but a database can
# still hold one: written by an earlier release of set-role, by hand, or by an
# import. The panel used to list such an account as a plain user and, worse,
# preselect Administrator on its edit form, so saving anything else about it
# promoted it.


def _role_block(html):
    """The markup between the role select and its help text."""
    return html.split('name="role"', 1)[1].split("form-text", 1)[0]


def _email_block(html):
    return html.split('name="email"', 1)[1].split("col-md-6", 1)[0]


@pytest.fixture
def editor_id(test_app):
    with test_app.app_context():
        editor = User(
            email="editor@example.com",
            password="editorpass",
            role="editor",
            active=True,
        )
        db.session.add(editor)
        db.session.commit()
        return editor.id


def test_lists_an_unknown_role_as_stored(admin_client, editor_id):
    response = admin_client.get("/admin/users")
    assert b">editor<" in response.data


def test_the_edit_form_keeps_an_unknown_role_selected(admin_client, editor_id):
    response = admin_client.get(f"/admin/users/{editor_id}/edit")
    role = _role_block(response.get_data(as_text=True))
    assert '<option selected value="editor">editor</option>' in role
    assert 'selected value="admin"' not in role


def test_saving_something_else_keeps_an_unknown_role(admin_client, test_app, editor_id):
    response = admin_client.post(
        f"/admin/users/{editor_id}/edit",
        data={"email": "editor@example.com", "role": "editor", "active": "y"},
    )
    assert response.status_code == 302
    assert _user(test_app, "editor@example.com").role == "editor"


def test_a_role_outside_the_choices_is_refused_under_the_field(admin_client, test_app):
    with test_app.app_context():
        other = User(
            email="other@example.com", password="otherpass", role="user", active=True
        )
        db.session.add(other)
        db.session.commit()
        other_id = other.id
    response = admin_client.post(
        f"/admin/users/{other_id}/edit",
        data={"email": "other@example.com", "role": "hacker", "active": "y"},
    )
    assert response.status_code == 200
    assert "text-danger" in _role_block(response.get_data(as_text=True))
    assert _user(test_app, "other@example.com").role == "user"


# ── The address, as typed ────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "address",
    [
        "not-an-email",
        "someone@",
        "@example.com",
        "someone@localhost",
        "some one@example.com",
    ],
)
def test_refuses_an_implausible_email(admin_client, test_app, address):
    response = admin_client.post(
        "/admin/users/new",
        data={"email": address, "password": "whatever1", "role": "user", "active": "y"},
    )
    assert response.status_code == 200
    assert "text-danger" in _email_block(response.get_data(as_text=True))
    with test_app.app_context():
        assert User.query.count() == 1


def test_strips_the_spaces_around_the_email(admin_client, test_app):
    response = admin_client.post(
        "/admin/users/new",
        data={
            "email": "  spaced@example.com  ",
            "password": "whatever1",
            "confirm_password": "whatever1",
            "role": "user",
            "active": "y",
        },
    )
    assert response.status_code == 302
    assert _user(test_app, "spaced@example.com") is not None


# ── Removing an account ──────────────────────────────────────────────────────
#
# Deactivating is the usual answer and keeps the trail of who wrote what, so
# the list offers that first. Deleting is for the account created by mistake,
# and it must refuse the one thing an administrator cannot undo from here.


def test_deletes_an_account(admin_client, test_app):
    with test_app.app_context():
        other = User(email="gone@example.com", password="whatever12", role="user")
        db.session.add(other)
        db.session.commit()
        other_id = other.id
    response = admin_client.post(
        f"/admin/users/{other_id}/delete", follow_redirects=False
    )
    assert response.status_code == 302
    assert _user(test_app, "gone@example.com") is None


def test_an_administrator_cannot_delete_themselves(admin_client, test_app):
    me = _user(test_app, "admin@example.com")
    admin_client.post(f"/admin/users/{me.id}/delete")
    assert _user(test_app, "admin@example.com") is not None


def test_deleting_an_unknown_account_is_a_404(admin_client):
    assert admin_client.post("/admin/users/99999/delete").status_code == 404


def test_a_plain_account_cannot_delete_anyone(plain_client, test_app):
    with test_app.app_context():
        other = User(email="safe@example.com", password="whatever12", role="user")
        db.session.add(other)
        db.session.commit()
        other_id = other.id
    assert plain_client.post(f"/admin/users/{other_id}/delete").status_code == 403
    assert _user(test_app, "safe@example.com") is not None


def test_the_list_offers_delete_for_others_but_not_for_you(admin_client, test_app):
    with test_app.app_context():
        db.session.add(
            User(email="other2@example.com", password="whatever12", role="user")
        )
        db.session.commit()
        other_id = _user(test_app, "other2@example.com").id
        me_id = _user(test_app, "admin@example.com").id
    html = admin_client.get("/admin/users").get_data(as_text=True)
    assert f"/admin/users/{other_id}/delete" in html
    assert f"/admin/users/{me_id}/delete" not in html


@pytest.mark.usefixtures("in_english")
def test_an_address_cannot_break_out_of_the_delete_confirmation(admin_client, test_app):
    """Public signup accepts quotes, plus signs and backticks in the local
    part, and the address was written into an inline confirm('...'), where
    the browser decoded &#39; back into a quote before the script ran. The
    question is now the framework's data-confirm: an escaped attribute that
    no handler of the page runs."""
    hostile = "x'+alert`1`+'\"<b>@example.com"
    with test_app.app_context():
        db.session.add(User(email=hostile, password="irrelevant1", active=True))
        db.session.commit()

    html = admin_client.get("/admin/users").get_data(as_text=True)

    import html as html_module
    import re

    assert "onsubmit=" not in html
    questions = [
        html_module.unescape(q)
        for q in re.findall(r'data-confirm="([^"]*)"', html)
        if "for good?" in html_module.unescape(q)
    ]
    assert [q for q in questions if hostile in q] == [f"Delete {hostile} for good?"]


def test_the_accounts_come_a_page_at_a_time(admin_client, test_app):
    """It drew every account there was in one table."""
    with test_app.app_context():
        for name in ("second", "third"):
            db.session.add(
                User(email=f"{name}@example.com", password="pass1234", active=True)
            )
        db.session.commit()

    first = admin_client.get("/admin/users?per_page=2").get_data(as_text=True)
    second = admin_client.get("/admin/users?per_page=2&page=2").get_data(as_text=True)

    # The signed-in administrator's address is in the header of both.
    assert "second@example.com" in first and "third@example.com" not in first
    assert "third@example.com" in second and "second@example.com" not in second
    assert 'class="pagination' in first
