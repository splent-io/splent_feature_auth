"""The login page has room for what other features add to it.

Sign-in providers (ORCID, GitHub) and a hint under a wrong password had no
slot in auth, so a product that wanted them had to override the whole login
template, and in every other product they were missing.

The slots are emptied for each test, so what the product under test has
installed into them (a provider feature, say) does not decide the outcome.
"""

import pytest

from splent_framework.hooks import template_hooks
from splent_framework.hooks.template_hooks import register_template_hook
from splent_io.splent_feature_auth.throttle import login_address_throttle

SLOTS = ("auth.login.providers", "auth.login.error_hint")


def _provider():
    return '<a class="provider" href="/provider/login">Provider</a>'


def _hint():
    return '<p class="hint">This account signs in with a provider.</p>'


@pytest.fixture
def empty_slots(monkeypatch):
    """Both slots empty for the length of the test, every other slot as the
    product left it, and the registry restored afterwards."""
    monkeypatch.setattr(
        template_hooks,
        "_hooks",
        {
            name: list(callbacks)
            for name, callbacks in template_hooks._hooks.items()
            if name not in SLOTS
        },
    )


@pytest.fixture
def slots(empty_slots):
    register_template_hook("auth.login.providers", _provider)
    register_template_hook("auth.login.error_hint", _hint)


def _wrong_password(client, password="wrongpass"):
    return client.post(
        "/login", data={"email": "user1@example.com", "password": password}
    )


def test_providers_render_under_the_form(test_client, slots):
    page = test_client.get("/login").get_data(as_text=True)

    assert 'class="provider"' in page
    assert "login-providers" in page
    assert page.index('name="submit"') < page.index('class="provider"')


def test_without_providers_there_is_no_empty_block(test_client, empty_slots):
    page = test_client.get("/login").get_data(as_text=True)

    assert "login-providers" not in page


def test_a_provider_that_renders_nothing_leaves_no_block(test_client, empty_slots):
    """A provider that is installed but not configured declines with ""."""
    register_template_hook("auth.login.providers", lambda: "")

    page = test_client.get("/login").get_data(as_text=True)

    assert "login-providers" not in page


def test_the_hint_shows_under_a_wrong_password(test_client, slots, auth_test_user):
    page = _wrong_password(test_client).get_data(as_text=True)

    assert 'data-reason="credentials"' in page
    assert 'class="hint"' in page


def test_no_hint_on_a_page_without_an_error(test_client, slots):
    page = test_client.get("/login").get_data(as_text=True)

    assert 'class="hint"' not in page


def test_no_hint_for_an_account_that_is_not_active(test_client, slots, inactive_user):
    """The right password on a closed account is told why, and nothing else."""
    page = test_client.post(
        "/login", data={"email": "inactive@example.com", "password": "1234"}
    ).get_data(as_text=True)

    assert 'data-reason="inactive"' in page
    assert 'class="hint"' not in page


def test_no_hint_when_the_attempts_are_spent(test_client, slots, auth_test_user):
    if not login_address_throttle.max_attempts:
        pytest.skip("this product turns the address budget off")
    for _ in range(login_address_throttle.max_attempts):
        _wrong_password(test_client)

    refused = _wrong_password(test_client)

    assert refused.status_code == 429
    assert 'class="hint"' not in refused.get_data(as_text=True)
