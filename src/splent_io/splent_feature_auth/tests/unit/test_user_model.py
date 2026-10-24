import pytest
from flask import Flask

from splent_framework.services.service_locator import register_service
from splent_io.splent_feature_auth.models import (
    EMAIL_CONFIRMATION_SERVICE,
    User,
    canonical_email,
    utcnow,
)


def test_password_is_hashed_by_the_constructor():
    user = User(email="a@example.com", password="secret")
    assert user.password != "secret"
    assert user.check_password("secret") is True
    assert user.check_password("other") is False


def test_a_stored_clear_text_password_never_matches_and_never_raises():
    # What an INSERT by hand or an old panel leaves behind. It used to make
    # werkzeug raise, and the login page answered 500 to that account.
    user = User(email="a@example.com")
    user.password = "secret"
    assert user.check_password("secret") is False


def test_an_empty_or_missing_hash_is_a_wrong_password():
    user = User(email="a@example.com")
    user.password = ""
    assert user.check_password("anything") is False
    user.password = None
    assert user.check_password("anything") is False


# ── The address every lookup compares ───────────────────────────────────────


@pytest.mark.parametrize(
    "typed",
    [
        "user1@example.com",
        "USER1@Example.COM",
        " user1@example.com ",
        "ｕser1@example.com",  # full-width u
        "ＵＳＥＲ１@ｅｘａｍｐｌｅ.ｃｏｍ",
    ],
)
def test_case_width_and_spaces_fold_to_one_address(typed):
    assert canonical_email(typed) == "user1@example.com"


@pytest.mark.parametrize(
    "typed",
    [
        "üser1@example.com",
        "user1@exämple.com",
        "usér1@example.com",
        "üser1@example.com",
    ],
)
def test_an_accented_spelling_is_another_address(typed):
    # MariaDB's collation took these for user1@example.com.
    assert canonical_email(typed) != "user1@example.com"


def test_a_composed_and_a_decomposed_accent_are_one_address():
    assert canonical_email("üser@example.com") == canonical_email("üser@example.com")


def test_no_address_has_no_canonical_form():
    assert canonical_email(None) is None
    assert canonical_email("   ") is None


def test_the_canonical_address_follows_the_address():
    user = User(email="Ada@Example.com", password="secret")
    assert user.email_canonical == "ada@example.com"
    user.email = "GRACE@example.com"
    assert user.email_canonical == "grace@example.com"
    user.email = None
    assert user.email_canonical is None


# ── Verified, switched off, and whether it may sign in ──────────────────────


@pytest.fixture
def app():
    return Flask(__name__)


@pytest.fixture
def confirming_app(app):
    register_service(app, EMAIL_CONFIRMATION_SERVICE, object)
    return app


def test_an_account_created_directly_is_vouched_for(app):
    with app.app_context():
        user = User(email="a@example.com", password="secret")
        assert user.email_verified_at is not None
        assert user.disabled_at is None
        assert user.active is True


def test_an_unverified_account_signs_in_where_nothing_confirms(app):
    with app.app_context():
        user = User(email="a@example.com", email_verified_at=None)
        assert user.active is True
        assert user.awaiting_email_verification is False


def test_an_unverified_account_waits_where_addresses_are_confirmed(confirming_app):
    with confirming_app.app_context():
        user = User(email="a@example.com", email_verified_at=None)
        assert user.active is False
        assert user.awaiting_email_verification is True
        user.mark_email_verified()
        assert user.active is True


def test_a_switched_off_account_stays_out_whatever_its_address(confirming_app):
    with confirming_app.app_context():
        user = User(email="a@example.com", password="secret")
        user.disable()
        assert user.active is False
        assert user.awaiting_email_verification is False
        # Confirming the address is no way back in.
        user.mark_email_verified()
        assert user.active is False
        user.enable()
        assert user.active is True


def test_the_setting_wins_over_the_installed_features(confirming_app):
    confirming_app.config["AUTH_REQUIRE_VERIFIED_EMAIL"] = False
    with confirming_app.app_context():
        assert User(email="a@example.com", email_verified_at=None).active is True


def test_active_true_still_opens_an_account_the_old_way(confirming_app):
    with confirming_app.app_context():
        user = User(email="a@example.com", email_verified_at=None)
        user.disable()
        user.active = True
        assert user.disabled_at is None
        assert user.email_verified_at is not None
        assert user.active is True


def test_active_false_still_switches_an_account_off(app):
    with app.app_context():
        user = User(email="a@example.com", active=False)
        assert user.disabled_at is not None
        assert user.active is False


# ── Session versions ─────────────────────────────────────────────────────────


def test_switching_an_account_off_ends_its_sessions():
    user = User(email="a@example.com", password="secret", disabled_at=None)
    before = user.session_version or 1
    user.disable()
    assert user.session_version == before + 1
    # Switching off what is already off changes nothing more.
    user.disable()
    assert user.session_version == before + 1
    # Nor does switching it on again bring the sessions back.
    user.enable()
    assert user.session_version == before + 1


def test_writing_disabled_at_directly_ends_the_sessions_too():
    """The admin panel's generic CRUD writes the column, not disable()."""
    user = User(email="a@example.com", password="secret", disabled_at=None)
    before = user.session_version or 1
    user.disabled_at = utcnow()
    assert user.session_version == before + 1


def test_a_new_password_ends_the_sessions_and_the_first_one_does_not():
    user = User(email="a@example.com", password="secret")
    first = user.session_version
    assert user.password_changed_at is not None
    user.set_password("another-one")
    assert (user.session_version or 1) == (first or 1) + 1


# ── A new password before the next sign-in ──────────────────────────────────


def test_an_account_that_must_choose_a_new_password_stays_out(app):
    with app.app_context():
        user = User(email="a@example.com", password="secret", must_reset_password=True)
        assert user.must_reset_password is True
        assert user.active is False
        assert user.awaiting_email_verification is False
        # The first password, the one it was created with, is not the new
        # one it waits for; the next one is.
        user.set_password("chosen-anew")
        assert user.must_reset_password is False
        assert user.active is True


def test_asking_for_a_new_password_ends_the_sessions():
    user = User(email="a@example.com", password="secret", must_reset_password=False)
    before = user.session_version or 1
    user.must_reset_password = True
    assert user.session_version == before + 1
    # Taking it back does not bring them back, nor asks again.
    user.must_reset_password = False
    assert user.session_version == before + 1


# ── One-time tokens ──────────────────────────────────────────────────────────


def test_a_token_is_stored_as_its_sha256():
    import hashlib

    from splent_io.splent_feature_auth.tokens import digest

    assert digest("abc") == hashlib.sha256(b"abc").hexdigest()
    assert len(digest("anything")) == 64


def test_a_token_needs_a_purpose():
    from splent_io.splent_feature_auth.tokens import OneTimeTokenService

    with pytest.raises(ValueError):
        OneTimeTokenService(session=object()).issue(User(email="a@b.c"), "", 60)
