"""auth's pages extend shell(), so they render where the product says.

The login page extends shell('login'): AUTH_LOGIN_LAYOUT when the product
names one, else the application shell. The other pages extend shell('app'),
which SPLENT_SHELL_APP may point at another layout. A stand-in layout is
served for these tests next to the product's templates.
"""

import pytest
from jinja2 import ChoiceLoader, DictLoader

from splent_framework.db import db
from splent_io.splent_feature_auth.models import User

STAND_IN = "auth_test_shell.html"
STAND_IN_SOURCE = (
    '<!doctype html><main id="auth-test-shell">{% block content %}{% endblock %}</main>'
)


@pytest.fixture
def stand_in_layout(test_app, monkeypatch):
    monkeypatch.setattr(
        test_app,
        "jinja_loader",
        ChoiceLoader([DictLoader({STAND_IN: STAND_IN_SOURCE}), test_app.jinja_loader]),
    )


@pytest.fixture
def no_layouts(test_app, monkeypatch):
    """Neither setting, whatever the product under test sets.

    Empty strings, not None: shell() reads the environment when the config
    holds None, and [tool.splent.config] puts a product's AUTH_LOGIN_LAYOUT
    there.
    """
    for key in ("AUTH_LOGIN_LAYOUT", "SPLENT_SHELL_APP"):
        monkeypatch.setitem(test_app.config, key, "")
        monkeypatch.delenv(key, raising=False)


def _sign_in(test_client, test_app, role="user"):
    with test_app.app_context():
        db.session.add(
            User(email="me@example.com", password="password12", role=role, active=True)
        )
        db.session.commit()
    test_client.post(
        "/login", data={"email": "me@example.com", "password": "password12"}
    )
    return test_client


def test_the_login_renders_in_the_application_shell_by_default(
    test_client, no_layouts, stand_in_layout
):
    page = test_client.get("/login").get_data(as_text=True)

    assert 'class="form-page"' in page
    assert 'id="auth-test-shell"' not in page


def test_the_login_renders_in_the_layout_the_product_names(
    test_client, test_app, no_layouts, stand_in_layout, monkeypatch
):
    monkeypatch.setitem(test_app.config, "AUTH_LOGIN_LAYOUT", STAND_IN)

    page = test_client.get("/login").get_data(as_text=True)

    assert 'id="auth-test-shell"' in page
    assert 'class="form-page"' in page


def test_the_login_follows_the_application_shell_without_a_layout_of_its_own(
    test_client, test_app, no_layouts, stand_in_layout, monkeypatch
):
    monkeypatch.setitem(test_app.config, "SPLENT_SHELL_APP", STAND_IN)

    page = test_client.get("/login").get_data(as_text=True)

    assert 'id="auth-test-shell"' in page


@pytest.mark.parametrize(
    "path, role",
    [("/account", "user"), ("/admin/users", "admin"), ("/admin/users/new", "admin")],
)
def test_the_signed_in_pages_follow_the_application_shell(
    test_client, test_app, no_layouts, stand_in_layout, monkeypatch, path, role
):
    client = _sign_in(test_client, test_app, role)
    monkeypatch.setitem(test_app.config, "SPLENT_SHELL_APP", STAND_IN)

    response = client.get(path)

    assert response.status_code == 200
    assert 'id="auth-test-shell"' in response.get_data(as_text=True)
