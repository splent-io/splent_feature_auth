"""
Unit tests for the login throttle: which account a bucket counts against
and the login form's budgets. How a budget is counted, shared by every
worker, is the framework's (splent_framework.ratelimit) and tested there.
"""

from splent_framework.ratelimit import EXTENSION

from splent_io.splent_feature_auth import throttle as throttle_module
from splent_io.splent_feature_auth.models import ThrottleFailure


# ── Which account a bucket counts against ────────────────────────────
#
# Login finds an account by its canonical address, so full-width and
# upper-case spellings reach the same account as "user1@example.com". A
# bucket keyed on the typed text gave every spelling a fresh budget. Buckets
# are keyed on the account the address resolves to instead, whatever
# resolves it.


def test_an_address_an_account_holds_is_counted_against_that_account(monkeypatch):
    monkeypatch.setattr(throttle_module, "_account_id", lambda email: 7)

    assert throttle_module.account_identity("user1@example.com") == "user:7"
    assert throttle_module.account_identity("üser1@example.com") == "user:7"


def test_an_address_no_account_holds_is_counted_as_typed_normalised(monkeypatch):
    monkeypatch.setattr(throttle_module, "_account_id", lambda email: None)
    identity = throttle_module.account_identity

    assert identity(" ＵＳＥＲ1@Example.COM ") == identity("user1@example.com")
    assert identity("Straße@example.com") == identity("STRASSE@example.com")
    # Typed text can never pass for an account's identity.
    assert identity("user:7") != "user:7"


def test_without_an_application_the_typed_address_is_used(monkeypatch):
    assert throttle_module._account_id("user1@example.com") is None
    assert throttle_module.account_identity("User1@Example.com").startswith("typed:")


# ── The address on its own, for one address spraying many accounts ──


def test_the_login_form_has_a_budget_for_one_address_on_its_own():
    assert throttle_module.login_source_throttle.namespace not in (
        throttle_module.login_address_throttle.namespace,
        throttle_module.login_account_throttle.namespace,
    )


def test_the_product_sets_every_login_budget():
    class App:
        extensions = {}
        config = {
            "AUTH_LOGIN_MAX_ATTEMPTS": 3,
            "AUTH_LOGIN_MAX_ACCOUNT_ATTEMPTS": 30,
            "AUTH_LOGIN_MAX_ADDRESS_ATTEMPTS": 300,
            "AUTH_LOGIN_WINDOW_SECONDS": 60,
        }

    saved = [
        (t, t.max_attempts, t.window_seconds)
        for t in (
            throttle_module.login_address_throttle,
            throttle_module.login_account_throttle,
            throttle_module.login_source_throttle,
        )
    ]
    try:
        throttle_module.configure_from_app(App())
        assert throttle_module.login_address_throttle.max_attempts == 3
        assert throttle_module.login_account_throttle.max_attempts == 30
        assert throttle_module.login_source_throttle.max_attempts == 300
        assert throttle_module.login_source_throttle.window_seconds == 60
        # Every feature of the product counts in this feature's table.
        assert App.extensions[EXTENSION] is ThrottleFailure.__table__
    finally:
        for throttle, attempts, window in saved:
            throttle.max_attempts, throttle.window_seconds = attempts, window


def test_the_default_address_budget_tolerates_a_campus_nat():
    """Far above what the people behind one NAT mistype in a window, and far
    above the budget one address has against one account."""
    assert throttle_module.LOGIN_MAX_ADDRESS_ATTEMPTS >= 10 * (
        throttle_module.LOGIN_MAX_ATTEMPTS
    )
