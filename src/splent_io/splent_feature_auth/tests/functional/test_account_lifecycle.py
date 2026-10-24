"""Closing an account other features still hold data for, and logging in to
one that is not open yet.

Deleting an account that owned API tokens answered 500: the token rows
still pointed at it and the database refused. Features now hear about the
deletion before it happens (the user-deleting signal) and remove what is
theirs, and whatever the database still refuses becomes a message.
"""

import pytest
from sqlalchemy import text

from splent_framework.db import db
from splent_framework.signals.registry import get_signal
from splent_io.splent_feature_auth import routes as auth_routes
from splent_io.splent_feature_auth.models import User
from splent_io.splent_feature_auth.services import AccountInUseError


@pytest.fixture
def admin_client(test_client, test_app):
    with test_app.app_context():
        db.session.add(
            User(email="admin@example.com", password="adminpass", role="admin")
        )
        db.session.add(User(email="leaving@example.com", password="leaving123"))
        db.session.commit()
    test_client.post(
        "/login", data={"email": "admin@example.com", "password": "adminpass"}
    )
    return test_client


def _id_of(test_app, email):
    with test_app.app_context():
        user = User.query.filter_by(email=email).first()
        return user.id if user else None


@pytest.fixture
def heard():
    """What the user-deleting signal carried, while the test runs."""
    calls = []

    def receiver(sender, user, session, **kwargs):
        calls.append((user.email, session))

    signal = get_signal("user-deleting")
    signal.connect(receiver)
    yield calls
    signal.disconnect(receiver)


def test_auth_announces_a_deletion_from_the_accounts_screen(
    admin_client, test_app, heard
):
    user_id = _id_of(test_app, "leaving@example.com")
    response = admin_client.post(f"/admin/users/{user_id}/delete")

    assert response.status_code == 302
    assert [email for email, _session in heard] == ["leaving@example.com"]
    assert heard[0][1] is not None
    assert _id_of(test_app, "leaving@example.com") is None


def test_auth_announces_a_deletion_whoever_makes_it(test_client, test_app, heard):
    """The generic CRUD and the terminal delete with the session directly,
    and the features holding data for the account must hear about those too."""
    with test_app.app_context():
        db.session.add(User(email="leaving@example.com", password="leaving123"))
        db.session.commit()
        user = User.query.filter_by(email="leaving@example.com").first()
        db.session.delete(user)
        db.session.commit()

    assert [email for email, _session in heard] == ["leaving@example.com"]


def test_a_refused_deletion_is_a_message_not_a_500(admin_client, test_app, monkeypatch):
    def refuse(user):
        raise AccountInUseError("widget_ledger")

    monkeypatch.setattr(auth_routes.authentication_service, "delete_account", refuse)
    user_id = _id_of(test_app, "leaving@example.com")

    response = admin_client.post(f"/admin/users/{user_id}/delete")
    assert response.status_code == 302

    listing = admin_client.get("/admin/users")
    assert listing.status_code == 200
    assert b"alert-danger" in listing.data
    assert b"widget_ledger" in listing.data


# ── Refused for real ─────────────────────────────────────────────────────────
#
# The test above stands in for the database. These let it refuse: a table of
# a feature that does not clear its rows when an account goes, and the
# marketplace's product lines when spl_registry is installed.


@pytest.fixture
def ledger(test_app, admin_client):
    """A row in a table no feature clears, pointing at leaving@example.com."""
    user_id = _id_of(test_app, "leaving@example.com")
    with test_app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("DROP TABLE IF EXISTS widget_ledger"))
            conn.execute(
                text(
                    "CREATE TABLE widget_ledger ("
                    " id INTEGER PRIMARY KEY,"
                    " owner_id INTEGER NOT NULL,"
                    " CONSTRAINT widget_ledger_owner FOREIGN KEY (owner_id)"
                    " REFERENCES `user` (id))"
                )
            )
            conn.execute(
                text("INSERT INTO widget_ledger (id, owner_id) VALUES (1, :o)"),
                {"o": user_id},
            )
    yield user_id
    with test_app.app_context():
        db.session.remove()
        with db.engine.begin() as conn:
            conn.execute(text("DROP TABLE IF EXISTS widget_ledger"))


@pytest.mark.usefixtures("in_english")
def test_an_account_the_database_will_not_let_go_of_is_explained(
    admin_client, test_app, ledger
):
    response = admin_client.post(f"/admin/users/{ledger}/delete")
    assert response.status_code == 302

    listing = admin_client.get("/admin/users").get_data(as_text=True)
    assert "alert-danger" in listing
    assert "widget_ledger" in listing
    assert "Deactivate the account instead" in listing
    assert _id_of(test_app, "leaving@example.com") == ledger


def test_an_account_that_owns_product_lines_is_explained_not_a_500(
    admin_client, test_app
):
    if "spl" not in db.metadata.tables:
        pytest.skip("spl_registry is not installed in this product")
    from splent_io.splent_feature_spl_registry.models import Spl

    user_id = _id_of(test_app, "leaving@example.com")
    with test_app.app_context():
        db.session.add(Spl(name="owned-line", owner_id=user_id))
        db.session.commit()

    response = admin_client.post(f"/admin/users/{user_id}/delete")
    assert response.status_code == 302

    listing = admin_client.get("/admin/users").get_data(as_text=True)
    assert "alert-danger" in listing
    assert "Deactivate the account instead" in listing
    assert _id_of(test_app, "leaving@example.com") == user_id


# ── Logging in to an account that is not open ────────────────────────────────


def test_the_right_password_on_a_closed_account_says_so(test_client, inactive_user):
    response = test_client.post(
        "/login", data={"email": "inactive@example.com", "password": "1234"}
    )
    assert response.status_code == 200
    assert b'data-reason="inactive"' in response.data


def test_a_wrong_password_on_a_closed_account_is_just_wrong(test_client, inactive_user):
    response = test_client.post(
        "/login", data={"email": "inactive@example.com", "password": "nope"}
    )
    assert b'data-reason="credentials"' in response.data
    assert b'data-reason="inactive"' not in response.data


def test_login_errors_are_styled_as_errors_in_any_shell(test_client):
    response = test_client.post("/login", data={"email": "", "password": ""})
    # text-danger is what the admin shell (Bootstrap) colours, form-error what
    # the public theme colours. Both, so the errors read as errors anywhere.
    assert b'class="form-error text-danger' in response.data


# ── The way back to the panel ────────────────────────────────────────────────
#
# Who may open the panel is the admin feature's call, asked through its
# service. These stand in for its answer, so they pin what auth does with it
# whichever admin release the product runs.


class _PanelSaysNo:
    @staticmethod
    def can_open_panel(account):
        return False


class _PanelSaysYes:
    @staticmethod
    def can_open_panel(account):
        return True


@pytest.fixture
def panel_answer(test_app, monkeypatch):
    def set_answer(service):
        monkeypatch.setitem(test_app.splent_services, "AdminService", service)

    return set_answer


def test_no_way_to_a_panel_the_account_cannot_open(logged_in_client, panel_answer):
    panel_answer(_PanelSaysNo)
    response = logged_in_client.get("/account")
    assert response.status_code == 200
    assert b'<li class="breadcrumb-item"><a href="/admin">' not in response.data


def test_the_way_back_to_the_panel_for_those_it_lets_in(logged_in_client, panel_answer):
    if "admin.dashboard" not in logged_in_client.application.view_functions:
        pytest.skip("the app under test has no admin panel")
    panel_answer(_PanelSaysYes)
    response = logged_in_client.get("/account")
    assert b'<li class="breadcrumb-item"><a href="/admin">' in response.data
