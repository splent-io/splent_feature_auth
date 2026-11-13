"""Addresses compare exactly in the database, and every lookup still folds
case and width (DM-15, ID-2).

``email`` kept the table's collation, which ignores case, accents and width,
so its unique key refused "áda@example.com" next to "ada@example.com",
which auth's own lookups treat as two addresses, and a migration writing
accounts with SQL met that refusal where auth would have made none. Both
columns are utf8mb4_bin now. These tests check every place an address is
compared: the sign-in, the sign-up's availability, the reset and the
confirmation links, the accounts screen, the terminal and the keys.
"""

import pytest
import sqlalchemy as sa
from click.testing import CliRunner
from flask_babel import force_locale

from splent_framework.db import db
from splent_io.splent_feature_auth.commands import set_role
from splent_io.splent_feature_auth.models import User, canonical_email
from splent_io.splent_feature_auth.repositories import UserRepository
from splent_io.splent_feature_auth.services import AuthenticationService
from splent_io.splent_feature_auth.tokens import (
    EMAIL_CHANGE,
    EMAIL_CONFIRM,
    PASSWORD_RESET,
    OneTimeTokenService,
)

ADA = "ada@example.com"
ACCENTED = "ádá@example.com"
PASSWORD = "analytical"


@pytest.fixture
def ada(test_client, test_app):
    with test_app.app_context():
        user = User(email=ADA, password=PASSWORD)
        db.session.add(user)
        db.session.commit()
        return user.id


def _collation(column):
    return db.session.execute(
        sa.text(
            "SELECT COLLATION_NAME FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'user' "
            "AND COLUMN_NAME = :column"
        ),
        {"column": column},
    ).scalar_one()


def _insert(email):
    """An account as a migration writes it: SQL, no model."""
    with db.engine.begin() as connection:
        connection.execute(
            sa.text(
                "INSERT INTO `user` (email, email_canonical, password, created_at) "
                "VALUES (:email, :canonical, 'x', NOW())"
            ),
            {"email": email, "canonical": canonical_email(email)},
        )


def test_both_columns_compare_bytes(test_app, ada):
    with test_app.app_context():
        assert _collation("email") == "utf8mb4_bin"
        assert _collation("email_canonical") == "utf8mb4_bin"


class TestTheKeys:
    def test_the_same_address_again_is_refused_by_its_key(self, test_app, ada):
        with test_app.app_context():
            with pytest.raises(sa.exc.IntegrityError, match="'email'"):
                _insert(ADA)

    def test_another_case_is_refused_by_the_canonical_key(self, test_app, ada):
        with test_app.app_context():
            with pytest.raises(sa.exc.IntegrityError, match="uq_user_email_canonical"):
                _insert("ADA@Example.com")

    def test_an_accented_spelling_is_another_address(self, test_app, ada):
        with test_app.app_context():
            _insert(ACCENTED)
            assert {u.email for u in User.query.all()} == {ADA, ACCENTED}


class TestTheSignIn:
    def test_another_case_signs_in(self, test_client, ada):
        test_client.post(
            "/login", data={"email": "ADA@Example.COM", "password": PASSWORD}
        )
        assert test_client.get("/account").status_code == 200

    def test_an_accented_spelling_signs_nobody_in(self, test_client, test_app, ada):
        with test_app.app_context():
            _insert(ACCENTED)
        page = test_client.post(
            "/login", data={"email": ACCENTED, "password": PASSWORD}
        ).get_data(as_text=True)
        assert 'data-reason="credentials"' in page
        assert test_client.get("/account").status_code != 200


class TestTheSignUp:
    def test_another_case_is_taken(self, test_app, ada):
        with test_app.app_context():
            assert (
                AuthenticationService().is_email_available("ADA@EXAMPLE.COM") is False
            )

    def test_an_accented_spelling_is_free_and_opens_its_own_account(
        self, test_app, ada
    ):
        with test_app.app_context():
            service = AuthenticationService()
            assert service.is_email_available(ACCENTED) is True
            other = service.create_user(email=ACCENTED, password=PASSWORD)
            assert other.id != ada
            assert service.find_by_email(ACCENTED).id == other.id
            assert service.find_by_email("ADA@example.com").id == ada


class TestTheLinks:
    def test_a_reset_link_finds_the_account_by_any_case(self, test_app, ada):
        with test_app.app_context():
            service = AuthenticationService()
            user = service.find_by_email("Ada@Example.com")
            raw = OneTimeTokenService().issue(user, PASSWORD_RESET, 3600, user.email)
            db.session.commit()
            assert service.reset_password_with_token(raw, "chosen-anew").id == ada

    def test_a_link_mailed_to_an_accented_spelling_opens_nothing(self, test_app, ada):
        with test_app.app_context():
            user = db.session.get(User, ada)
            raw = OneTimeTokenService().issue(user, PASSWORD_RESET, 3600, ACCENTED)
            db.session.commit()
            assert (
                AuthenticationService().reset_password_with_token(raw, "x" * 12) is None
            )

    def test_a_confirmation_link_follows_the_canonical_address(self, test_app, ada):
        with test_app.app_context():
            user = db.session.get(User, ada)
            user.forget_email_verification()
            raw = OneTimeTokenService().issue(
                user, EMAIL_CONFIRM, 3600, "ADA@EXAMPLE.COM"
            )
            db.session.commit()
            confirmed = AuthenticationService().confirm_email_with_token(raw)
            assert confirmed is not None and confirmed.is_email_verified

    def test_a_new_address_may_be_an_accented_spelling_of_another(self, test_app, ada):
        with test_app.app_context():
            other = User(email="other@example.com", password=PASSWORD)
            db.session.add(other)
            db.session.commit()
            other.pending_email = ACCENTED
            raw = OneTimeTokenService().issue(other, EMAIL_CHANGE, 3600, ACCENTED)
            db.session.commit()
            moved, _old = AuthenticationService().confirm_email_change_with_token(raw)
            assert moved.email == ACCENTED

    def test_a_new_address_in_another_case_of_a_taken_one_is_dropped(
        self, test_app, ada
    ):
        with test_app.app_context():
            other = User(email="other@example.com", password=PASSWORD)
            db.session.add(other)
            db.session.commit()
            other.pending_email = "ADA@example.com"
            raw = OneTimeTokenService().issue(
                other, EMAIL_CHANGE, 3600, "ADA@example.com"
            )
            db.session.commit()
            assert AuthenticationService().confirm_email_change_with_token(raw) is None
            assert db.session.get(User, other.id).email == "other@example.com"


class TestTheAdministration:
    def test_the_accounts_screen_refuses_another_case(self, test_app, ada):
        # The message is asserted in English, whatever the product speaks.
        with test_app.test_request_context("/"), force_locale("en"):
            with pytest.raises(ValueError, match="already has an account"):
                AuthenticationService().create_account(
                    email="ADA@example.com", password=PASSWORD, role="user"
                )

    def test_the_accounts_screen_opens_an_accented_spelling(self, test_app, ada):
        with test_app.app_context():
            user = AuthenticationService().create_account(
                email=ACCENTED, password=PASSWORD, role="user"
            )
            assert user.id != ada

    def test_the_terminal_finds_the_account_by_any_case(self, test_app, ada):
        with test_app.app_context():
            result = CliRunner().invoke(set_role, ["ADA@EXAMPLE.COM", "staff"])
            assert result.exit_code == 0, result.output
            assert UserRepository().find_by_email(ADA).role == "staff"
