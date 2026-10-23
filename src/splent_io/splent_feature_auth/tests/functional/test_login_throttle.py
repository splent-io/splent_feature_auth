"""
Functional tests for the throttle on the HTML login form.

The production rehearsal sent thirty wrong passwords to POST /login in five
seconds and then logged in with the right one: nothing counted. These drive
the form the way that rehearsal did.

The budgets are read from the throttles rather than written here, so a
product that sets AUTH_LOGIN_MAX_ATTEMPTS to something else runs the same
tests against its own numbers. Assertions are on status codes, headers and
the data-reason the form carries, never on the translated wording.
"""

import pytest
import sqlalchemy as sa

from splent_framework.db import db
from splent_io.splent_feature_auth.models import ThrottleFailure, User, canonical_email
from splent_io.splent_feature_auth.throttle import (
    login_account_throttle,
    login_address_throttle,
    login_source_throttle,
)

EMAIL = "user1@example.com"
PASSWORD = "1234"


def attempt(client, password, address="10.0.0.1", email=EMAIL):
    return client.post(
        "/login",
        data={"email": email, "password": password},
        environ_overrides={"REMOTE_ADDR": address},
    )


def budget():
    return login_address_throttle.max_attempts


@pytest.fixture
def small_account_budget():
    """The account budget, shrunk so a pool of addresses reaches it fast."""
    saved = login_account_throttle.max_attempts
    login_account_throttle.max_attempts = 4
    yield 4
    login_account_throttle.max_attempts = saved


@pytest.fixture
def small_source_budget():
    """The budget of one address on its own, shrunk so a test reaches it."""
    saved = login_source_throttle.max_attempts
    login_source_throttle.max_attempts = 5
    yield 5
    login_source_throttle.max_attempts = saved


def _rows(app):
    with app.app_context():
        with db.engine.connect() as connection:
            return connection.execute(
                sa.select(sa.func.count()).select_from(ThrottleFailure.__table__)
            ).scalar_one()


# ── The address bucket, before the password is checked ───────────────


def test_repeated_wrong_passwords_are_refused_with_429(test_client, auth_test_user):
    for _ in range(budget()):
        response = attempt(test_client, "wrong")
        assert response.status_code == 200
        assert b'data-reason="credentials"' in response.data

    refused = attempt(test_client, "wrong")

    assert refused.status_code == 429
    assert int(refused.headers["Retry-After"]) > 0
    # The form again, with the reason, so the person can try once the wait
    # is over without going looking for it.
    assert b'data-reason="throttled"' in refused.data
    assert b'name="password"' in refused.data


def test_the_wait_is_within_the_window(test_client, auth_test_user):
    for _ in range(budget()):
        attempt(test_client, "wrong")

    refused = attempt(test_client, "wrong")

    assert (
        0
        < int(refused.headers["Retry-After"])
        <= (login_address_throttle.window_seconds)
    )


def test_guessing_right_after_the_budget_is_not_rewarded(test_client, auth_test_user):
    for _ in range(budget()):
        attempt(test_client, "wrong")

    refused = attempt(test_client, PASSWORD)

    assert refused.status_code == 429
    # Still a guest: the account page sends them back to the login.
    assert test_client.get("/account").status_code == 302


def test_the_right_password_from_another_address_still_works(
    test_client, auth_test_user
):
    """A guesser spends their own budget, not the owner's."""
    for _ in range(budget()):
        attempt(test_client, "wrong", address="203.0.113.66")

    owner = attempt(test_client, PASSWORD, address="198.51.100.7")

    assert owner.status_code == 302


def test_people_behind_one_address_do_not_share_a_budget(test_client, auth_test_user):
    """A campus NAT puts hundreds of people behind one address."""
    for _ in range(budget()):
        attempt(test_client, "wrong", email="someone-else@example.com")

    neighbour = attempt(test_client, PASSWORD)

    assert neighbour.status_code == 302


def test_an_account_waiting_for_activation_spends_nothing(test_client, inactive_user):
    """The right password on a closed account is not a guess."""
    for _ in range(budget() + 2):
        response = attempt(test_client, PASSWORD, email="inactive@example.com")
        assert response.status_code == 200
        assert b'data-reason="inactive"' in response.data


# ── The account bucket, only after wrong credentials ─────────────────


def test_a_pool_of_addresses_meets_the_account_bucket(
    test_client, auth_test_user, small_account_budget
):
    statuses = [
        attempt(test_client, f"guess {index}", address=f"10.1.0.{index}").status_code
        for index in range(small_account_budget + 2)
    ]

    assert statuses[: small_account_budget - 1] == [200] * (small_account_budget - 1)
    assert statuses[small_account_budget - 1 :] == [429] * 3


def test_the_account_bucket_refusal_carries_retry_after(
    test_client, auth_test_user, small_account_budget
):
    for index in range(small_account_budget):
        refused = attempt(test_client, "wrong", address=f"10.2.0.{index}")

    assert refused.status_code == 429
    assert int(refused.headers["Retry-After"]) > 0
    assert b'data-reason="throttled"' in refused.data


def test_the_account_bucket_never_refuses_the_right_password(
    test_client, auth_test_user, small_account_budget
):
    for index in range(small_account_budget * 3):
        attempt(test_client, "wrong", address=f"10.3.0.{index}")

    owner = attempt(test_client, PASSWORD, address="198.51.100.8")

    assert owner.status_code == 302


# ── A success clears what was counted ────────────────────────────────


def test_a_success_clears_the_account_bucket(
    test_client, auth_test_user, small_account_budget
):
    for index in range(small_account_budget - 1):
        attempt(test_client, "wrong", address=f"10.4.0.{index}")
    assert attempt(test_client, PASSWORD, address="198.51.100.9").status_code == 302
    test_client.get("/logout")

    statuses = [
        attempt(test_client, "wrong", address=f"10.5.0.{index}").status_code
        for index in range(small_account_budget - 1)
    ]

    assert statuses == [200] * (small_account_budget - 1)


def test_a_success_clears_the_address_bucket(test_client, auth_test_user):
    for _ in range(budget() - 1):
        attempt(test_client, "wrong")
    assert attempt(test_client, PASSWORD).status_code == 302
    test_client.get("/logout")

    for _ in range(budget() - 1):
        assert attempt(test_client, "wrong").status_code == 200


def test_failures_are_counted_in_the_database(test_client, auth_test_user):
    """One row per bucket per failure: the address and account one, the
    account one and the one for the address on its own."""
    for _ in range(3):
        attempt(test_client, "wrong")

    assert _rows(test_client.application) == 9
    assert login_address_throttle.size() == 0
    assert login_account_throttle.size() == 0
    assert login_source_throttle.size() == 0


def test_nothing_the_caller_typed_is_stored(test_client, auth_test_user):
    attempt(test_client, "wrong", address="192.0.2.55")

    with test_client.application.app_context():
        with db.engine.connect() as connection:
            buckets = connection.execute(
                sa.select(ThrottleFailure.__table__.c.bucket)
            ).scalars()
            stored = " ".join(buckets)
    assert "192.0.2.55" not in stored
    assert EMAIL not in stored


# ── Another spelling of the same address ─────────────────────────────
#
# The account is looked up by its canonical address (NFKC and casefold), so
# the full-width and upper-case spellings log in to user1@example.com.
# Buckets keyed on the typed text gave every such spelling a fresh budget.
# "üser1@example.com" is another address: it reaches no account (see
# test_an_accented_spelling_is_another_address).

VARIANTS = ("üser1@example.com", "\uff55ser1@example.com", "USER1@EXAMPLE.COM")


def _resolves(app, typed):
    with app.app_context():
        return (
            User.query.filter_by(email_canonical=canonical_email(typed)).first()
            is not None
        )


def test_an_accented_spelling_is_another_address(test_client, auth_test_user):
    """MariaDB's collation ignores accents, and the login used to compare
    under it, so "üser1@example.com" signed in to user1@example.com. A reset
    link asked for that spelling went to it, for the other account."""
    response = attempt(test_client, PASSWORD, email="üser1@example.com")

    assert b'data-reason="credentials"' in response.data
    assert test_client.get("/account").status_code == 302


@pytest.mark.parametrize("variant", VARIANTS)
def test_another_spelling_of_the_address_meets_the_same_budget(
    test_client, auth_test_user, variant
):
    if not _resolves(test_client.application, variant):
        pytest.skip("this database compares addresses exactly")
    for _ in range(budget()):
        attempt(test_client, "wrong")

    guess = attempt(test_client, "wrong", email=variant)
    right = attempt(test_client, PASSWORD, email=variant)

    assert guess.status_code == 429
    assert right.status_code == 429
    assert test_client.get("/account").status_code == 302


def test_spellings_from_a_pool_of_addresses_meet_the_account_bucket(
    test_client, auth_test_user, small_account_budget
):
    spellings = [v for v in VARIANTS if _resolves(test_client.application, v)]
    if not spellings:
        pytest.skip("this database compares addresses exactly")
    statuses = [
        attempt(
            test_client,
            "wrong",
            address=f"10.6.0.{index}",
            email=spellings[index % len(spellings)],
        ).status_code
        for index in range(small_account_budget)
    ]

    assert statuses[-1] == 429


# ── One address against many accounts ────────────────────────────────


def test_one_address_spraying_many_accounts_is_refused(
    test_client, auth_test_user, small_source_budget
):
    """One password tried against many accounts never reaches the per
    account budgets, so the address on its own has a budget too."""
    statuses = [
        attempt(test_client, "Summer2026", email=f"person{index}@example.com")
        for index in range(small_source_budget)
    ]
    assert [s.status_code for s in statuses] == [200] * small_source_budget

    refused = attempt(test_client, "Summer2026", email="person99@example.com")

    assert refused.status_code == 429
    assert int(refused.headers["Retry-After"]) > 0
    assert b'data-reason="throttled"' in refused.data


def test_the_spraying_budget_belongs_to_that_address_alone(
    test_client, auth_test_user, small_source_budget
):
    for index in range(small_source_budget):
        attempt(test_client, "Summer2026", email=f"person{index}@example.com")

    elsewhere = attempt(test_client, PASSWORD, address="198.51.100.11")

    assert elsewhere.status_code == 302


def test_a_success_does_not_clear_the_spraying_budget(
    test_client, auth_test_user, small_source_budget
):
    """A sprayer holding one account of their own must not reset it."""
    for index in range(small_source_budget - 1):
        attempt(test_client, "Summer2026", email=f"person{index}@example.com")
    assert attempt(test_client, PASSWORD).status_code == 302
    test_client.get("/logout")

    attempt(test_client, "Summer2026", email="person98@example.com")
    refused = attempt(test_client, "Summer2026", email="person99@example.com")

    assert refused.status_code == 429


# ── Before the migration has run ─────────────────────────────────────


@pytest.fixture
def without_the_table(test_client):
    """The image is deployed, db:upgrade has not run yet."""
    app = test_client.application
    with app.app_context():
        ThrottleFailure.__table__.drop(db.engine)
    yield
    login_address_throttle.reset()
    login_account_throttle.reset()
    login_source_throttle.reset()
    with app.app_context():
        ThrottleFailure.__table__.create(db.engine, checkfirst=True)


def test_without_the_table_the_login_still_works(
    test_client, auth_test_user, without_the_table
):
    assert attempt(test_client, PASSWORD).status_code == 302


def test_without_the_table_each_worker_still_throttles(
    test_client, auth_test_user, without_the_table
):
    for _ in range(budget()):
        assert attempt(test_client, "wrong").status_code == 200

    refused = attempt(test_client, "wrong")

    assert refused.status_code == 429
    assert int(refused.headers["Retry-After"]) > 0
    assert login_address_throttle.size() == 1
    # And the owner, from elsewhere, is still let in.
    assert attempt(test_client, PASSWORD, address="198.51.100.10").status_code == 302
