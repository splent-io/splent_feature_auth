"""The optional breach check of the password policy (ID-7).

Off by default. On, a password whose SHA-1 suffix Have I Been Pwned lists
under its five-character prefix is refused, and only that prefix leaves the
server. Nothing here reaches the network: the range API is replaced.
"""

import hashlib
import io
import logging

import pytest
from flask import Flask
from flask_babel import Babel

from splent_io.splent_feature_auth import passwords
from splent_io.splent_feature_auth.passwords import (
    PasswordPolicy,
    breach_check_enabled,
    breached_suffixes,
    is_breached,
    password_problem,
)

BREACHED = "password1234"
DIGEST = hashlib.sha1(BREACHED.encode()).hexdigest().upper()


def _app(**config):
    app = Flask(__name__)
    app.config.update(config)
    Babel(app)
    return app


class _Answer(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.fixture
def range_api(monkeypatch):
    """The range API, answering for BREACHED's prefix with its suffix, a
    padding line and another breach. Records every URL asked."""
    asked = []

    def urlopen(request, timeout=None):
        asked.append((request.full_url, dict(request.header_items()), timeout))
        body = f"{DIGEST[5:]}:3861493\r\n{'0' * 35}:0\r\nABCDEF0123456789ABCDEF0123456789ABC:2"
        return _Answer(body.encode())

    monkeypatch.setattr(passwords.urllib.request, "urlopen", urlopen)
    return asked


def test_it_is_off_unless_the_product_turns_it_on(range_api):
    with _app().app_context():
        assert breach_check_enabled() is False
        assert password_problem(BREACHED) is None
    assert range_api == []


def test_a_breached_password_is_refused(range_api):
    with _app(AUTH_PASSWORD_BREACH_CHECK=True).app_context():
        assert "data breach" in password_problem(BREACHED)


def test_only_the_five_character_prefix_leaves_the_server(range_api):
    with _app(
        AUTH_PASSWORD_BREACH_CHECK=True, AUTH_PASSWORD_BREACH_TIMEOUT=2
    ).app_context():
        is_breached(BREACHED)

    [(url, headers, timeout)] = range_api
    assert url == "https://api.pwnedpasswords.com/range/" + DIGEST[:5]
    assert DIGEST[5:] not in url
    assert headers.get("Add-padding") == "true"
    assert timeout == 2


def test_a_padding_line_is_no_breach(range_api):
    with _app(AUTH_PASSWORD_BREACH_CHECK=True).app_context():
        suffixes = breached_suffixes(DIGEST[:5])
    assert DIGEST[5:] in suffixes
    assert "0" * 35 not in suffixes


def test_a_password_not_listed_is_accepted(range_api):
    with _app(AUTH_PASSWORD_BREACH_CHECK=True).app_context():
        assert password_problem("a-password-nobody-leaked-9") is None


def test_the_length_is_told_before_anyone_is_asked(range_api):
    with _app(AUTH_PASSWORD_BREACH_CHECK=True).app_context():
        assert "at least" in password_problem("short")
    assert range_api == []


def test_a_service_that_does_not_answer_lets_the_password_through(monkeypatch, caplog):
    def urlopen(request, timeout=None):
        raise TimeoutError("timed out")

    monkeypatch.setattr(passwords.urllib.request, "urlopen", urlopen)
    with _app(AUTH_PASSWORD_BREACH_CHECK=True).app_context():
        with caplog.at_level(logging.WARNING):
            assert password_problem(BREACHED) is None
    assert "could not be asked" in caplog.text


def test_another_copy_of_the_range_api_can_be_named(range_api):
    with _app(
        AUTH_PASSWORD_BREACH_CHECK=True,
        AUTH_PASSWORD_BREACH_URL="https://mirror.internal/range/",
    ).app_context():
        is_breached(BREACHED)
    assert range_api[0][0].startswith("https://mirror.internal/range/")


def test_the_form_validator_asks_once_for_both_boxes(range_api):
    from werkzeug.datastructures import MultiDict
    from wtforms import Form, PasswordField

    class Twice(Form):
        password = PasswordField(validators=[PasswordPolicy()])
        confirm = PasswordField(validators=[PasswordPolicy(repeats="password")])

    with _app(AUTH_PASSWORD_BREACH_CHECK=True).app_context():
        form = Twice(MultiDict({"password": BREACHED, "confirm": BREACHED}))
        assert form.validate() is False
        assert "data breach" in form.password.errors[0]
        assert form.confirm.errors == []
    assert len(range_api) == 1
