"""Accounts carried over from an older site, on the database (MIG-13).

Sign-in finds them in SQL whatever the product asks of addresses, the
migration's proofs confirm them, and every way an account is opened records
where it came from, how its address was proved and whether its password is
one somebody knows.
"""

from datetime import datetime, timedelta, timezone

import pytest

from splent_framework.db import db
from splent_io.splent_feature_auth.models import (
    ORIGIN_LEGACY,
    ORIGIN_LOCAL,
    VERIFIED_BY_ADMIN,
    VERIFIED_BY_LEGACY_GITHUB,
    VERIFIED_BY_LEGACY_RESET,
    VERIFIED_BY_LINK,
    VERIFIED_BY_RESET,
    User,
)
from splent_io.splent_feature_auth.repositories import UserRepository
from splent_io.splent_feature_auth.services import AuthenticationService
from splent_io.splent_feature_auth.tokens import (
    EMAIL_CONFIRM,
    PASSWORD_RESET,
    OneTimeTokenService,
)


@pytest.fixture
def requiring(test_app, monkeypatch):
    monkeypatch.setitem(test_app.config, "AUTH_REQUIRE_VERIFIED_EMAIL", True)


@pytest.fixture
def carried(test_client, test_app):
    with test_app.app_context():
        user = User(
            email="carried@example.com",
            password="carried-over-1",
            account_origin=ORIGIN_LEGACY,
            email_verified_at=None,
        )
        db.session.add(user)
        db.session.commit()
        return user.id


def test_sign_in_finds_it_in_sql_where_addresses_must_be_confirmed(
    test_app, carried, requiring
):
    with test_app.app_context():
        db.session.add(
            User(email="new@example.com", password="x" * 8, email_verified_at=None)
        )
        db.session.commit()
        repository = UserRepository()
        assert repository.get_by_email("carried@example.com").id == carried
        assert repository.get_by_email("new@example.com") is None
        assert repository.get_by_email("new@example.com", active=False) is not None


@pytest.mark.parametrize("proof", [VERIFIED_BY_LEGACY_RESET, VERIFIED_BY_LEGACY_GITHUB])
def test_a_proof_confirms_it_as_of_when_it_was_made(test_app, carried, proof):
    when = datetime(2025, 3, 14, 9, 26, tzinfo=timezone(timedelta(hours=2)))
    with test_app.app_context():
        user = db.session.get(User, carried)
        AuthenticationService().record_legacy_proof(user, proof, when)
        db.session.expire_all()
        user = db.session.get(User, carried)
        assert user.email_verified_at == datetime(2025, 3, 14, 7, 26)
        assert user.email_verified_via == proof
        assert user.may_act_sensitively() is True


def test_a_proof_never_replaces_an_earlier_one(test_app, carried):
    with test_app.app_context():
        user = db.session.get(User, carried)
        service = AuthenticationService()
        service.record_legacy_proof(
            user, VERIFIED_BY_LEGACY_RESET, datetime(2024, 1, 1)
        )
        service.record_legacy_proof(
            user, VERIFIED_BY_LEGACY_GITHUB, datetime(2025, 1, 1)
        )
        assert user.email_verified_via == VERIFIED_BY_LEGACY_RESET
        assert user.email_verified_at == datetime(2024, 1, 1)


@pytest.mark.parametrize("proof", ["confirmemail", "legacy_orcid", None])
def test_only_the_migration_s_proofs_are_proofs(test_app, carried, proof):
    with test_app.app_context():
        user = db.session.get(User, carried)
        with pytest.raises(ValueError):
            AuthenticationService().record_legacy_proof(
                user, proof, datetime(2024, 1, 1)
            )
        assert user.email_verified_at is None


def test_an_account_opened_here_has_no_proof_to_record(test_client, test_app):
    with test_app.app_context():
        user = User(email="here@example.com", password="x" * 8, email_verified_at=None)
        db.session.add(user)
        db.session.commit()
        with pytest.raises(ValueError):
            AuthenticationService().record_legacy_proof(
                user, VERIFIED_BY_LEGACY_RESET, datetime(2024, 1, 1)
            )


def test_a_proof_needs_its_date(test_app, carried):
    with test_app.app_context():
        with pytest.raises(ValueError):
            AuthenticationService().record_legacy_proof(
                db.session.get(User, carried), VERIFIED_BY_LEGACY_RESET, None
            )


# ── Where every account comes from ───────────────────────────────────────────


def test_a_sign_up_is_local_and_unproved(test_client, test_app):
    with test_app.app_context():
        user = AuthenticationService().create_user(
            email="signup@example.com", password="sign-me-up"
        )
        assert user.account_origin == ORIGIN_LOCAL
        assert user.email_verified_via is None
        assert user.has_usable_password is True


def test_a_provider_account_carries_the_provider(test_client, test_app):
    with test_app.app_context():
        user = AuthenticationService().create_user(
            email="orcid@example.com",
            password="unknown-to-anyone",
            provider="orcid",
            email_verified=True,
            email_verified_via="orcid",
            usable_password=False,
        )
        db.session.expire_all()
        user = db.session.get(User, user.id)
        assert user.account_origin == "orcid"
        assert user.email_verified_via == "orcid"
        assert user.has_usable_password is False
        assert not user.check_password("unknown-to-anyone")


def test_what_create_user_keeps_is_not_passed_on(test_client, test_app):
    from splent_io.splent_feature_auth.signals import user_registered

    heard = []

    def listener(sender, user, **kwargs):
        heard.append(kwargs)

    user_registered.connect(listener)
    try:
        with test_app.app_context():
            AuthenticationService().create_user(
                email="quiet@example.com",
                password="sign-me-up",
                account_origin="github",
                email_verified_via="github",
                usable_password=False,
                provider="github",
            )
    finally:
        user_registered.disconnect(listener)
    [kwargs] = heard
    assert kwargs == {"provider": "github"}


def test_an_administrator_vouches_for_the_address(test_client, test_app):
    with test_app.app_context():
        service = AuthenticationService()
        user = service.create_account(
            email="made@example.com", password="made-by-admin", role="user"
        )
        assert user.email_verified_via == VERIFIED_BY_ADMIN
        service.update_account(
            user, email=user.email, role="user", active=True, email_verified=False
        )
        assert (user.email_verified_at, user.email_verified_via) == (None, None)
        service.update_account(
            user, email=user.email, role="user", active=True, email_verified=True
        )
        assert user.email_verified_via == VERIFIED_BY_ADMIN


def test_a_followed_link_says_which(test_app, carried):
    with test_app.app_context():
        user = db.session.get(User, carried)
        service = AuthenticationService()
        token = OneTimeTokenService().issue(
            user, EMAIL_CONFIRM, 3600, target=user.email
        )
        assert (
            service.confirm_email_with_token(token).email_verified_via
            == VERIFIED_BY_LINK
        )


def test_a_reset_link_confirms_the_address_it_reached(test_app, carried):
    with test_app.app_context():
        user = db.session.get(User, carried)
        token = OneTimeTokenService().issue(
            user, PASSWORD_RESET, 3600, target=user.email
        )
        user = AuthenticationService().reset_password_with_token(token, "a-new-one-1")
        assert user.email_verified_via == VERIFIED_BY_RESET
        assert user.is_legacy_unconfirmed is False
