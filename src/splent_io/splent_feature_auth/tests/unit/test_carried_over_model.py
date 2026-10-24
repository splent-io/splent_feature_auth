"""What an account carried over from an older site may do, as the model
answers it (MIG-13, DM-2)."""

import pytest
from flask import Flask

from splent_io.splent_feature_auth.models import (
    ORIGIN_LEGACY,
    VERIFIED_BY_LINK,
    User,
    utcnow,
)


def _app(**config):
    app = Flask(__name__)
    app.config.update(config)
    app.splent_services = {}
    return app


@pytest.mark.parametrize("required", [True, False])
def test_a_carried_over_account_signs_in_unconfirmed(required):
    user = User(
        email="a@example.com", account_origin=ORIGIN_LEGACY, email_verified_at=None
    )
    with _app(AUTH_REQUIRE_VERIFIED_EMAIL=required).app_context():
        assert user.active is True
        assert user.is_legacy_unconfirmed is True
        assert user.awaiting_email_verification is False
        assert user.may_act_sensitively() is False


def test_switched_off_it_stays_out():
    user = User(
        email="a@example.com",
        account_origin=ORIGIN_LEGACY,
        email_verified_at=None,
        disabled_at=utcnow(),
    )
    with _app(AUTH_REQUIRE_VERIFIED_EMAIL=True).app_context():
        assert user.active is False


def test_confirmed_it_may_do_anything():
    user = User(
        email="a@example.com", account_origin=ORIGIN_LEGACY, email_verified_at=None
    )
    user.mark_email_verified(via=VERIFIED_BY_LINK)
    with _app(AUTH_REQUIRE_VERIFIED_EMAIL=True).app_context():
        assert user.is_legacy_unconfirmed is False
        assert user.may_act_sensitively() is True
    assert user.email_verified_via == VERIFIED_BY_LINK


@pytest.mark.parametrize(
    "required, verified, expected",
    [
        (True, True, True),
        (False, True, True),
        # Where unverified accounts sign in, nothing could confirm them,
        # and an account opened here acts as it always did.
        (False, False, True),
    ],
)
def test_an_account_opened_here_acts_as_it_always_did(required, verified, expected):
    user = User(
        email="a@example.com",
        email_verified_at=utcnow() if verified else None,
    )
    with _app(AUTH_REQUIRE_VERIFIED_EMAIL=required).app_context():
        assert user.may_act_sensitively() is expected
        assert user.is_legacy_unconfirmed is False


def test_the_first_proof_is_kept():
    user = User(email="a@example.com", email_verified_at=None)
    first = utcnow()
    user.mark_email_verified(via="orcid", at=first)
    user.mark_email_verified(via=VERIFIED_BY_LINK)
    assert (user.email_verified_at, user.email_verified_via) == (first, "orcid")


def test_forgetting_the_proof_forgets_how_too():
    user = User(email="a@example.com", email_verified_at=None)
    user.mark_email_verified(via=VERIFIED_BY_LINK)
    user.forget_email_verification()
    assert user.email_verified_at is None
    assert user.email_verified_via is None
