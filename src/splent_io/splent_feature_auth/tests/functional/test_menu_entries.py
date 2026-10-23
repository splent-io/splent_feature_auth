"""Who sees auth's menu entries, in the product under test.

The registry decides per request from the section, the roles and the
role_required of the screen, so these ask it the way a shell does, through
menu_sections() and user_menu_sections(). The product's hide and order are
set aside, so a product that hides one of these entries (uvlhub hides My
account) does not decide the outcome.
"""

import pytest
from flask_login import login_user

from splent_framework.db import db
from splent_framework.nav.menu_registry import (
    LAYOUT_MENU_CONFIG,
    menu_sections,
    user_menu_sections,
)
from splent_io.splent_feature_auth.models import User


@pytest.fixture(autouse=True)
def no_product_layout(test_app, monkeypatch):
    monkeypatch.setitem(test_app.config, LAYOUT_MENU_CONFIG, {})


@pytest.fixture
def account(test_client, test_app):
    """Makes an account in a clean database and returns its id."""

    def make(role):
        with test_app.app_context():
            user = User(
                email=f"{role}@example.com",
                password="password12",
                role=role,
                active=True,
            )
            db.session.add(user)
            db.session.commit()
            return user.id

    return make


def _resolve(test_app, sections, user_id=None, path="/"):
    with test_app.test_request_context(path):
        if user_id is not None:
            login_user(db.session.get(User, user_id))
        return sections()


def _keys(resolved):
    return {s["key"]: [e["key"] for e in s["entries"]] for s in resolved}


def test_a_visitor_is_offered_the_login(test_app, test_client):
    sidebar = _keys(_resolve(test_app, menu_sections))
    user_menu = _keys(_resolve(test_app, user_menu_sections))

    assert "login" in sidebar["anonymous"]
    assert "user_login" in user_menu["anonymous"]
    assert "account" not in sidebar
    assert "account" not in user_menu


def test_an_account_is_offered_its_own_page_and_the_way_out(test_app, account):
    user_id = account("user")
    sidebar = _keys(_resolve(test_app, menu_sections, user_id))
    user_menu = _keys(_resolve(test_app, user_menu_sections, user_id))

    mine = sidebar["account"]
    assert mine.index("auth_my_account") < mine.index("logout")
    assert "user_logout" in user_menu["account"]
    assert "anonymous" not in sidebar
    assert "anonymous" not in user_menu


@pytest.mark.parametrize("role", ["user", "staff"])
def test_the_accounts_screen_is_not_offered_to_others(test_app, account, role):
    sidebar = _keys(_resolve(test_app, menu_sections, account(role)))

    assert "auth_users" not in sidebar.get("admin", [])


def test_the_accounts_screen_is_offered_to_an_administrator(test_app, account):
    sidebar = _keys(_resolve(test_app, menu_sections, account("admin")))

    assert "auth_users" in sidebar["admin"]


def test_the_accounts_entry_is_current_on_the_new_account_screen(test_app, account):
    resolved = _resolve(test_app, menu_sections, account("admin"), "/admin/users/new")
    current = [e for s in resolved for e in s["entries"] if e["active"]]

    assert [e["key"] for e in current] == ["auth_users"]
    assert current[0]["aria_current"] == "page"
