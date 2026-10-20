"""The password policy every form and command that sets a password applies.

These build throwaway Flask apps on purpose: the policy reads nothing but
current_app.config, and changing the shared product fixture would leak a
longer minimum into every other test.
"""

import pytest
from flask import Flask
from flask_babel import Babel
from werkzeug.datastructures import MultiDict
from wtforms import Form, PasswordField
from wtforms.validators import DataRequired, Optional

from splent_io.splent_feature_auth.config import inject_config
from splent_io.splent_feature_auth.passwords import (
    MIN_LENGTH_FLOOR,
    PasswordPolicy,
    confirmation_required,
    min_length,
    password_problem,
)


def _app(**config):
    app = Flask(__name__)
    app.config.update(config)
    Babel(app)
    return app


# ── The length ───────────────────────────────────────────────────────────────


def test_outside_an_app_the_floor_applies():
    assert min_length() == MIN_LENGTH_FLOOR == 8
    assert password_problem("1234567") is not None
    assert password_problem("12345678") is None


def test_the_product_can_ask_for_more():
    with _app(AUTH_PASSWORD_MIN_LENGTH=12).app_context():
        assert min_length() == 12
        problem = password_problem("a" * 11)
        assert problem is not None and "12" in problem
        assert password_problem("a" * 12) is None


@pytest.mark.parametrize("configured", [4, 0, -3, "nonsense", None])
def test_never_below_the_floor(configured):
    with _app(AUTH_PASSWORD_MIN_LENGTH=configured).app_context():
        assert min_length() == MIN_LENGTH_FLOOR
        assert password_problem("1234567") is not None


def test_a_missing_password_is_too_short():
    assert password_problem(None) is not None
    assert password_problem("") is not None


# ── The second copy ──────────────────────────────────────────────────────────


def test_no_confirmation_means_nothing_to_compare():
    assert password_problem("long-enough-1") is None


def test_a_different_confirmation_is_refused():
    problem = password_problem("long-enough-1", "long-enough-2")
    assert problem is not None
    assert problem != password_problem("short")


def test_a_blank_confirmation_does_not_match():
    assert password_problem("long-enough-1", "") is not None


def test_the_same_confirmation_is_accepted():
    assert password_problem("long-enough-1", "long-enough-1") is None


def test_the_length_is_reported_before_the_mismatch():
    assert password_problem("short", "other") == password_problem("short")


def test_asking_twice_is_off_unless_the_product_turns_it_on():
    assert confirmation_required() is False
    with _app().app_context():
        assert confirmation_required() is False
    with _app(AUTH_PASSWORD_CONFIRM=True).app_context():
        assert confirmation_required() is True


# ── The validator ────────────────────────────────────────────────────────────


class _SetPassword(Form):
    password = PasswordField(validators=[DataRequired(), PasswordPolicy()])
    confirm = PasswordField(validators=[PasswordPolicy(repeats="password")])


class _ChangePassword(Form):
    password = PasswordField(validators=[Optional(), PasswordPolicy()])
    confirm = PasswordField(validators=[PasswordPolicy(repeats="password")])


def _form(cls, **data):
    form = cls(MultiDict(data))
    form.validate()
    return form


def test_validator_refuses_a_short_password_under_its_own_box():
    form = _form(_SetPassword, password="short", confirm="short")
    assert form.password.errors
    assert not form.confirm.errors


def test_validator_puts_a_mismatch_under_the_repeat():
    form = _form(_SetPassword, password="long-enough-1", confirm="long-enough-2")
    assert not form.password.errors
    assert form.confirm.errors


def test_validator_accepts_a_good_pair():
    form = _SetPassword(
        MultiDict({"password": "long-enough-1", "confirm": "long-enough-1"})
    )
    assert form.validate()


def test_validator_leaves_an_optional_password_alone_when_blank():
    form = _ChangePassword(MultiDict({"password": "", "confirm": ""}))
    assert form.validate()


def test_validator_follows_the_product_minimum():
    with _app(AUTH_PASSWORD_MIN_LENGTH=12).app_context():
        form = _form(_SetPassword, password="a" * 11, confirm="a" * 11)
        assert form.password.errors


# ── The settings ─────────────────────────────────────────────────────────────


@pytest.fixture
def env(monkeypatch):
    monkeypatch.delenv("AUTH_PASSWORD_MIN_LENGTH", raising=False)
    monkeypatch.delenv("AUTH_PASSWORD_CONFIRM", raising=False)
    return monkeypatch


def _injected():
    app = Flask(__name__)
    inject_config(app)
    return app.config


def test_settings_default_to_eight_and_asking_once(env):
    config = _injected()
    assert config["AUTH_PASSWORD_MIN_LENGTH"] == 8
    assert config["AUTH_PASSWORD_CONFIRM"] is False


def test_settings_read_from_the_environment(env):
    env.setenv("AUTH_PASSWORD_MIN_LENGTH", "12")
    env.setenv("AUTH_PASSWORD_CONFIRM", "true")
    config = _injected()
    assert config["AUTH_PASSWORD_MIN_LENGTH"] == 12
    assert config["AUTH_PASSWORD_CONFIRM"] is True


@pytest.mark.parametrize("value", ["6", "0", "-1", "twelve", ""])
def test_a_minimum_below_the_floor_or_unreadable_becomes_the_floor(env, value):
    env.setenv("AUTH_PASSWORD_MIN_LENGTH", value)
    assert _injected()["AUTH_PASSWORD_MIN_LENGTH"] == 8


@pytest.mark.parametrize("value", ["false", "0", "no", "", "maybe"])
def test_asking_twice_needs_a_clear_yes(env, value):
    env.setenv("AUTH_PASSWORD_CONFIRM", value)
    assert _injected()["AUTH_PASSWORD_CONFIRM"] is False
