"""One-time tokens on MariaDB: stored as a digest, spent once, even at once.

The reset link was a signed value that worked until it expired however
often it was followed, and checking it was used, then marking it, left a
window two requests could both pass. A token is now spent by one
conditional UPDATE in the transaction that makes its change, and the
database lets only one request through.
"""

import threading
from datetime import timedelta

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import Session

from splent_framework.db import db
from splent_io.splent_feature_auth.models import AuthToken, User, utcnow
from splent_io.splent_feature_auth.services import AuthenticationService
from splent_io.splent_feature_auth.tokens import (
    EMAIL_CONFIRM,
    PASSWORD_RESET,
    OneTimeTokenService,
    digest,
)


@pytest.fixture
def ada(test_app):
    with test_app.app_context():
        db.session.query(AuthToken).delete()
        db.session.query(User).delete()
        user = User(email="ada@example.com", password="analytical")
        db.session.add(user)
        db.session.commit()
        yield user
        db.session.rollback()
        db.session.query(AuthToken).delete()
        db.session.query(User).delete()
        db.session.commit()


def test_only_the_digest_is_stored(ada):
    raw = OneTimeTokenService().issue(ada, PASSWORD_RESET, 3600)
    stored = db.session.query(AuthToken).one()
    assert stored.token_hash == digest(raw)
    assert raw not in (stored.token_hash, stored.target)
    assert len(raw) >= 43  # 32 random bytes


def test_a_token_is_spent_once(ada):
    tokens = OneTimeTokenService()
    raw = tokens.issue(ada, PASSWORD_RESET, 3600)

    assert tokens.find(raw, PASSWORD_RESET) is not None
    assert tokens.redeem(raw, PASSWORD_RESET).user_id == ada.id
    db.session.commit()
    assert tokens.redeem(raw, PASSWORD_RESET) is None
    assert tokens.find(raw, PASSWORD_RESET) is None
    assert tokens.lookup(raw, PASSWORD_RESET).is_used


def test_a_token_only_works_for_its_purpose(ada):
    tokens = OneTimeTokenService()
    raw = tokens.issue(ada, EMAIL_CONFIRM, 3600)
    assert tokens.redeem(raw, PASSWORD_RESET) is None
    assert tokens.redeem(raw, EMAIL_CONFIRM) is not None


def test_an_expired_token_is_not_spent_and_says_so(ada):
    tokens = OneTimeTokenService()
    raw = tokens.issue(ada, PASSWORD_RESET, 3600)
    db.session.query(AuthToken).update({"expires_at": utcnow() - timedelta(seconds=1)})
    db.session.commit()

    assert tokens.redeem(raw, PASSWORD_RESET) is None
    stored = tokens.lookup(raw, PASSWORD_RESET)
    assert stored.is_expired() and not stored.is_used


def test_following_one_link_spends_the_others(ada):
    tokens = OneTimeTokenService()
    older = tokens.issue(ada, PASSWORD_RESET, 3600)
    newer = tokens.issue(ada, PASSWORD_RESET, 3600)
    other = tokens.issue(ada, EMAIL_CONFIRM, 3600)

    tokens.redeem(newer, PASSWORD_RESET)
    db.session.commit()

    assert tokens.find(older, PASSWORD_RESET) is None
    # Another purpose is another matter.
    assert tokens.find(other, EMAIL_CONFIRM) is not None


def test_a_rolled_back_change_keeps_the_token(ada):
    tokens = OneTimeTokenService()
    raw = tokens.issue(ada, PASSWORD_RESET, 3600)
    assert tokens.redeem(raw, PASSWORD_RESET) is not None
    db.session.rollback()
    assert tokens.find(raw, PASSWORD_RESET) is not None


def test_two_requests_at_once_spend_it_once(test_app, ada):
    raw = OneTimeTokenService().issue(ada, PASSWORD_RESET, 3600)
    first = OneTimeTokenService().redeem(raw, PASSWORD_RESET)
    assert first is not None
    outcome = {}
    engine = db.engine

    def second_request():
        # Its own connection, as another worker would have. Its UPDATE waits
        # for the first transaction to end.
        with Session(engine) as other:
            outcome["token"] = OneTimeTokenService(other).redeem(raw, PASSWORD_RESET)
            other.commit()

    worker = threading.Thread(target=second_request)
    worker.start()
    worker.join(timeout=1)
    assert worker.is_alive(), "the second redemption should wait for the first"
    db.session.commit()
    worker.join(timeout=30)

    assert not worker.is_alive()
    assert outcome["token"] is None


def test_purging_removes_only_what_expired(ada):
    tokens = OneTimeTokenService()
    live = tokens.issue(ada, PASSWORD_RESET, 3600)
    tokens.issue(ada, EMAIL_CONFIRM, 3600)
    db.session.query(AuthToken).filter(AuthToken.purpose == EMAIL_CONFIRM).update(
        {"expires_at": utcnow() - timedelta(days=1)}
    )
    db.session.commit()

    assert tokens.purge() == 1
    db.session.commit()
    assert [t.token_hash for t in db.session.query(AuthToken)] == [digest(live)]


def test_an_account_that_goes_takes_its_tokens(ada):
    OneTimeTokenService().issue(ada, PASSWORD_RESET, 3600)
    AuthenticationService().delete_account(db.session.get(User, ada.id))
    assert db.session.query(AuthToken).count() == 0


# ── A reset link, spent with the password it sets ───────────────────────────


def test_a_reset_link_sets_the_password_and_ends_the_sessions(ada):
    raw = OneTimeTokenService().issue(ada, PASSWORD_RESET, 3600, target=ada.email)
    db.session.query(User).update({"email_verified_at": None})
    db.session.commit()
    before = db.session.get(User, ada.id).session_version

    user = AuthenticationService().reset_password_with_token(raw, "a-new-secret")

    assert user is not None
    assert user.check_password("a-new-secret")
    assert user.session_version == before + 1
    # The link reached the address, which is proof it is the owner's.
    assert user.email_verified_at is not None
    assert AuthenticationService().reset_password_with_token(raw, "again-123") is None


def test_a_reset_link_to_an_address_the_account_left_opens_nothing(ada):
    raw = OneTimeTokenService().issue(ada, PASSWORD_RESET, 3600, target=ada.email)
    db.session.get(User, ada.id).email = "grace@example.com"
    db.session.commit()

    assert (
        AuthenticationService().reset_password_with_token(raw, "new-secret-1") is None
    )
    assert db.session.get(User, ada.id).check_password("analytical")


def test_a_reset_link_does_not_open_a_switched_off_account(ada):
    raw = OneTimeTokenService().issue(ada, PASSWORD_RESET, 3600, target=ada.email)
    db.session.get(User, ada.id).disable()
    db.session.commit()

    assert (
        AuthenticationService().reset_password_with_token(raw, "new-secret-1") is None
    )
    # Nothing was spent either.
    assert OneTimeTokenService().find(raw, PASSWORD_RESET) is not None


def test_a_new_password_elsewhere_spends_the_reset_links(ada):
    raw = OneTimeTokenService().issue(ada, PASSWORD_RESET, 3600, target=ada.email)
    user = db.session.get(User, ada.id)
    AuthenticationService().change_own_account(
        user,
        email=user.email,
        current_password="analytical",
        new_password="changed-here-1",
    )
    assert OneTimeTokenService().find(raw, PASSWORD_RESET) is None


def test_the_table_has_the_indexes_the_lookups_use(test_app):
    with test_app.app_context():
        indexes = {
            i["name"]: i for i in sa.inspect(db.engine).get_indexes("auth_token")
        }
    assert indexes["uq_auth_token_hash"]["unique"]
    assert indexes["ix_auth_token_user_purpose"]["column_names"] == [
        "user_id",
        "purpose",
    ]


# ── A confirmation link, spent with the address it confirms ─────────────────


def _unverified(user_id):
    user = db.session.get(User, user_id)
    user.email_verified_at = None
    db.session.commit()
    return user


def test_a_confirmation_link_confirms_the_address_and_ends_the_sessions(ada):
    user = _unverified(ada.id)
    before = user.session_version
    raw = OneTimeTokenService().issue(user, EMAIL_CONFIRM, 3600, target=user.email)

    confirmed = AuthenticationService().confirm_email_with_token(raw)

    assert confirmed.email_verified_at is not None
    assert confirmed.session_version == before + 1
    assert AuthenticationService().confirm_email_with_token(raw) is None


def test_a_confirmation_link_never_switches_an_account_on(ada):
    user = _unverified(ada.id)
    user.disable()
    db.session.commit()
    raw = OneTimeTokenService().issue(user, EMAIL_CONFIRM, 3600, target=user.email)

    confirmed = AuthenticationService().confirm_email_with_token(raw)

    assert confirmed.email_verified_at is not None
    assert confirmed.disabled_at is not None
    assert confirmed.active is False


def test_a_reset_link_is_not_a_confirmation_link(ada):
    user = _unverified(ada.id)
    raw = OneTimeTokenService().issue(user, PASSWORD_RESET, 3600, target=user.email)

    assert AuthenticationService().confirm_email_with_token(raw) is None
    assert db.session.get(User, ada.id).email_verified_at is None
