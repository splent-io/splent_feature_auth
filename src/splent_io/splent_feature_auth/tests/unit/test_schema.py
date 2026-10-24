"""[tool.splent.config_schema] says what config.py and the panel say.

The schema is what product:validate checks a product's value against and
what the framework resolves at boot, so every key of [tool.splent.config]
is in it, its defaults are the ones inject_config falls back to, and what
the settings panel edits is bound at runtime.
"""

import tomllib
from datetime import timedelta
from pathlib import Path

import pytest
from flask import Flask

from splent_io.splent_feature_auth.config import inject_config, remember_for
from splent_io.splent_feature_auth.passwords import MAX_LENGTH, MIN_LENGTH_FLOOR

schema = pytest.importorskip("splent_framework.params.schema")

PYPROJECT = Path(__file__).resolve().parents[5] / "pyproject.toml"
PANEL = {"AUTH_NAV_LOGIN", "AUTH_FOOTER_LOGIN"}
# Read where inject_config does not reach: the migrations read theirs from
# the environment when they run, and click reads AUTH_NEW_USER_PASSWORD when
# create-user runs.
OUTSIDE_THE_APP = {
    "AUTH_MIGRATION_LEGACY_ROLE",
    "AUTH_MIGRATION_INACTIVE_ACCOUNTS",
    "AUTH_NEW_USER_PASSWORD",
}


@pytest.fixture
def data():
    if not PYPROJECT.is_file():
        pytest.skip("an installed package ships no pyproject.toml")
    with open(PYPROJECT, "rb") as handle:
        return tomllib.load(handle)


@pytest.fixture
def declared(data):
    return schema.read_pyproject("splent_feature_auth", data)


def test_the_schema_can_be_used(declared):
    assert declared.errors == []


def test_every_setting_is_declared(declared, data):
    """AUTH_REQUIRE_VERIFIED_EMAIL is declared in the schema alone: unset
    means "ask whether confirmemail is installed", which a bool's default
    cannot say. So is AUTH_NEW_USER_PASSWORD, a credential no committed file
    gives a value."""
    config = set(data["tool"]["splent"]["config"])
    alone = {"AUTH_REQUIRE_VERIFIED_EMAIL", "AUTH_NEW_USER_PASSWORD"}
    assert set(declared.params) == config | alone
    for key in alone:
        assert declared.params[key].default is schema.MISSING


def test_the_defaults_are_the_ones_inject_config_keeps(declared, monkeypatch):
    for key in declared.params:
        monkeypatch.delenv(key, raising=False)
    app = Flask(__name__)
    inject_config(app)
    for key, param in declared.params.items():
        default = None if param.default is schema.MISSING else param.default
        if key in OUTSIDE_THE_APP:
            # Unset leaves the decision to the migration
            # (auth0002_role.legacy_role, auth0004_account_state) or the
            # password to the prompt.
            assert default in ("", None)
            continue
        if key == "AUTH_LANDING_ENDPOINT":
            # A product's config.py sets it, and inject_config leaves it
            # alone so that value stands on a framework without schemas.
            # Unset, landing_url falls back to the same endpoint.
            assert key not in app.config
            assert default == "public.index"
            continue
        if key == "AUTH_LOGIN_LAYOUT":
            # An empty layout is None in app.config, which shell('login')
            # reads as the application shell, as it reads "".
            default = default or None
        assert default == app.config[key], key


def test_the_panel_settings_are_bound_at_runtime(declared):
    runtime = {k for k, p in declared.params.items() if p.bind == "runtime"}
    assert runtime == PANEL


def test_the_shortest_password_is_held_between_the_floor_and_the_longest(declared):
    param = declared.params["AUTH_PASSWORD_MIN_LENGTH"]
    assert (param.min, param.max) == (MIN_LENGTH_FLOOR, MAX_LENGTH)
    with pytest.raises(schema.ParamError, match="got 6"):
        param.convert(6)


@pytest.mark.parametrize("value", ["admin", "staff", "user", ""])
def test_the_legacy_role_is_a_role_or_nothing(declared, value):
    assert declared.params["AUTH_MIGRATION_LEGACY_ROLE"].convert(value) == value


def test_a_legacy_role_that_is_not_one_is_refused(declared):
    with pytest.raises(schema.ParamError, match="got 'editor'"):
        declared.params["AUTH_MIGRATION_LEGACY_ROLE"].convert("editor")


def test_the_cookie_lasts_the_resolved_days_over_a_stale_environment(
    declared, monkeypatch
):
    """A docker/.env merged before the product set 7 still says 30, the
    default. The framework resolves the product's 7 right after
    inject_config, and the cookie lasts 7 days, not 30."""
    runtime = pytest.importorskip("splent_framework.params.runtime")
    app = Flask(__name__)
    registry = runtime.ParamRegistry({"AUTH_REMEMBER_DAYS": 7})
    registry.add(declared)
    app.extensions[runtime.PARAMS_KEY] = registry
    for key in declared.params:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("AUTH_REMEMBER_DAYS", "30")

    inject_config(app)
    runtime.resolve_feature(app, "splent_io.splent_feature_auth")
    remember_for(app)

    assert app.config["AUTH_REMEMBER_DAYS"] == 7
    assert app.config["REMEMBER_COOKIE_DURATION"] == timedelta(days=7)


@pytest.mark.parametrize("value", ["pending", "disabled", ""])
def test_an_inactive_account_is_pending_disabled_or_undecided(declared, value):
    param = declared.params["AUTH_MIGRATION_INACTIVE_ACCOUNTS"]
    assert param.convert(value) == value
    assert param.bind == "deploy"


def test_an_inactive_account_read_as_anything_else_is_refused(declared):
    with pytest.raises(schema.ParamError, match="got 'closed'"):
        declared.params["AUTH_MIGRATION_INACTIVE_ACCOUNTS"].convert("closed")


def test_the_landing_endpoint_is_an_endpoint(declared):
    param = declared.params["AUTH_LANDING_ENDPOINT"]
    assert param.convert("marketplace.index") == "marketplace.index"
    with pytest.raises(schema.ParamError):
        param.convert("/marketplace")


def test_the_new_user_password_is_a_secret_the_deployment_gives(declared):
    param = declared.params["AUTH_NEW_USER_PASSWORD"]
    assert param.secret
    assert param.bind == "deploy"
