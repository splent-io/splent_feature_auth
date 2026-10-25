"""auth's entries in the application shell's menus.

A product hides and orders them by key in [tool.splent.layout.menu], so the
keys, sections and order are pinned here: renaming one would quietly undo
what every product wrote about it. The registry is emptied for each test and
the product's entries are back when it ends.
"""

import pytest

from splent_framework.nav import menu_registry
from splent_io.splent_feature_auth import _register_menus


@pytest.fixture
def registered(monkeypatch):
    monkeypatch.setattr(menu_registry, "_items", {})
    monkeypatch.setattr(menu_registry, "_user_items", {})
    _register_menus()


def _entries(items):
    return [(i.key, i.section, i.order, i.endpoint, i.icon) for i in items]


def test_the_sidebar_entries(registered):
    assert _entries(menu_registry.get_menu_items()) == [
        ("login", "anonymous", 10, "auth.login", "log-in"),
        ("auth_users", "admin", 20, "auth.admin_users", "users"),
        ("auth_my_account", "account", 50, "auth.my_account", "user"),
        ("logout", "account", 900, "auth.logout", "log-out"),
    ]


def test_the_user_menu_entries(registered):
    """My account is in the user menu too, where the shell keeps what is
    about the person signed in (ID-13)."""
    assert _entries(menu_registry.get_user_menu_items()) == [
        ("user_login", "anonymous", 10, "auth.login", "log-in"),
        ("user_my_account", "account", 50, "auth.my_account", "settings"),
        ("user_logout", "account", 900, "auth.logout", "log-out"),
    ]


def test_my_account_is_current_on_its_pages(registered):
    entries = {i.key: i for i in menu_registry.get_user_menu_items()}
    sidebar = {i.key: i for i in menu_registry.get_menu_items()}
    for entry in (entries["user_my_account"], sidebar["auth_my_account"]):
        assert {"auth.delete_account", "auth.export_account"} <= set(entry.match)


def test_the_user_menu_keys_carry_the_prefix(registered):
    """hide and order apply to both menus, so a key the two shared would
    hide or move both entries at once."""
    sidebar = {item.key for item in menu_registry.get_menu_items()}
    user_menu = {item.key for item in menu_registry.get_user_menu_items()}

    assert all(key.startswith("user_") for key in user_menu)
    assert not sidebar & user_menu


def test_the_accounts_entry_takes_the_roles_of_its_screen(registered):
    """No roles of its own: role_required on the accounts screen decides, so
    the entry never offers a door that answers 403."""
    users = next(i for i in menu_registry.get_menu_items() if i.key == "auth_users")

    assert users.roles is None
    assert users.match == ("auth.admin_users",)
