"""
Functional tests for the auth login flow.

Tests use Flask's test client to exercise full HTTP
request/response cycles (GET, POST, redirects, rendered HTML).

They assert where the request lands, never the wording of the error. The
message is translated, so a product running in Spanish renders
"Credenciales incorrectas" and an assertion on the English string fails
without anything being broken. Landing back on the login form is the
behaviour that actually matters.
"""

import pytest
from flask import url_for


def test_login_success(test_client, auth_test_user):
    response = test_client.post(
        "/login",
        data={"email": "user1@example.com", "password": "1234"},
    )
    # Where it lands is the product's landing page, which another feature
    # may serve; what auth owes is a way out of the form, signed in.
    assert response.status_code == 302
    assert response.headers["Location"] != url_for("auth.login")
    assert test_client.get("/account").status_code == 200


def test_login_unsuccessful_bad_email(test_client):
    response = test_client.post(
        "/login",
        data={"email": "bademail@example.com", "password": "test1234"},
        follow_redirects=True,
    )
    assert response.request.path == url_for("auth.login")


def test_login_unsuccessful_bad_password(test_client, auth_test_user):
    response = test_client.post(
        "/login",
        data={"email": "user1@example.com", "password": "wrongpass"},
        follow_redirects=True,
    )
    assert response.request.path == url_for("auth.login")


# ── Where the login sends you ────────────────────────────────────────────────
#
# A reader who met a gate arrives with ?next=<the page>, and must end up
# there. Only a path on this site qualifies; the rest of the shapes are what
# an open redirect is made of and land on the landing page instead.


def _landing(test_app):
    from splent_io.splent_feature_auth.routes import landing_url

    with test_app.test_request_context():
        return landing_url()


def test_login_honours_a_relative_next(test_client, auth_test_user):
    response = test_client.post(
        "/login",
        data={
            "email": "user1@example.com",
            "password": "1234",
            "next": "/admin/courses",
        },
    )
    assert response.status_code == 302
    assert response.headers["Location"] == "/admin/courses"


def test_next_from_the_query_string_is_carried_by_the_form(test_client):
    response = test_client.get("/login?next=/admin/courses")
    assert response.status_code == 200
    assert b'name="next"' in response.data
    assert b'value="/admin/courses"' in response.data


def test_next_survives_a_failed_attempt(test_client, auth_test_user):
    response = test_client.post(
        "/login",
        data={
            "email": "user1@example.com",
            "password": "wrongpass",
            "next": "/admin/courses",
        },
    )
    assert response.status_code == 200
    assert b'value="/admin/courses"' in response.data

    response = test_client.post(
        "/login",
        data={
            "email": "user1@example.com",
            "password": "1234",
            "next": "/admin/courses",
        },
    )
    assert response.headers["Location"] == "/admin/courses"


@pytest.mark.parametrize(
    "candidate",
    [
        "https://elsewhere.example/admin",
        "//elsewhere.example/admin",
        "/\\elsewhere.example",
        "admin/courses",
        "javascript:alert(1)",
    ],
)
def test_anything_but_a_path_on_this_site_lands_on_the_landing_page(
    test_client, test_app, auth_test_user, candidate
):
    response = test_client.post(
        f"/login?next={candidate}",
        data={"email": "user1@example.com", "password": "1234", "next": candidate},
    )
    assert response.status_code == 302
    assert response.headers["Location"] == _landing(test_app)


def test_login_without_next_lands_on_the_landing_page(
    test_client, test_app, auth_test_user
):
    response = test_client.post(
        "/login", data={"email": "user1@example.com", "password": "1234"}
    )
    assert response.status_code == 302
    assert response.headers["Location"] == _landing(test_app)


# ── The login page for someone already in ────────────────────────────────────


def test_a_signed_in_reader_is_sent_on_not_shown_a_404(logged_in_client, test_app):
    response = logged_in_client.get("/login")
    assert response.status_code == 302
    assert response.headers["Location"] == _landing(test_app)


# ── Remember me ──────────────────────────────────────────────────────────────


def _remember_cookie(response):
    return [
        c
        for c in response.headers.getlist("Set-Cookie")
        if c.startswith("remember_token=")
    ]


def test_the_box_decides_whether_the_session_outlives_the_browser(
    test_client, auth_test_user
):
    response = test_client.post(
        "/login", data={"email": "user1@example.com", "password": "1234"}
    )
    assert response.status_code == 302
    assert _remember_cookie(response) == []

    test_client.get("/logout")
    response = test_client.post(
        "/login",
        data={"email": "user1@example.com", "password": "1234", "remember_me": "y"},
    )
    assert response.status_code == 302
    assert len(_remember_cookie(response)) == 1


# ── The address, as typed ────────────────────────────────────────────────────


def test_spaces_around_the_email_are_forgiven(test_client, auth_test_user):
    response = test_client.post(
        "/login", data={"email": "  user1@example.com  ", "password": "1234"}
    )
    assert response.status_code == 302
    assert response.headers["Location"] != url_for("auth.login")


# ── The message a gate leaves ────────────────────────────────────────────────


@pytest.mark.parametrize(
    "locale, expected",
    [
        ("en", "Please log in to access this page."),
        ("es", "Inicia sesión para acceder a esta página."),
    ],
)
def test_the_gate_message_speaks_the_readers_language(
    test_client, test_app, monkeypatch, locale, expected
):
    # The product decides which languages it offers, and the one this suite
    # runs in may offer English alone. Offering both here is what lets the
    # reader's choice matter at all.
    monkeypatch.setitem(test_app.config, "BABEL_SUPPORTED_LOCALES", ["en", "es"])
    with test_client.session_transaction() as session:
        session["locale"] = locale
    response = test_client.get("/admin/users", follow_redirects=True)
    assert response.request.path == url_for("auth.login")
    assert expected in response.get_data(as_text=True)


def test_the_login_form_lets_the_browser_fill_it_and_show_the_password(test_client):
    # UXA-45: an email field a password manager recognises, the current
    # password marked as such, and a button that shows it (data-reveal).
    import re

    body = test_client.get("/login").data.decode()
    email = re.search(r'<input[^>]*name="email"[^>]*>', body).group(0)
    password = re.search(r'<input[^>]*name="password"[^>]*>', body).group(0)

    assert 'type="email"' in email and 'autocomplete="username"' in email
    assert 'autocomplete="current-password"' in password
    assert "data-reveal" in password
