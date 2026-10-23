"""Lookups by address and the two facts that keep an account out, on MariaDB.

The address is compared on its canonical form under utf8mb4_bin, so an
accented spelling never finds another account the way the table's collation
did. Whether an account may sign in is computed in SQL as in Python:
switched on, and verified where the product asks for it.
"""

import pytest

from splent_framework.db import db
from splent_io.splent_feature_auth.models import User, utcnow
from splent_io.splent_feature_auth.repositories import UserRepository
from splent_io.splent_feature_auth.services import AuthenticationService


@pytest.fixture
def accounts(test_app, monkeypatch):
    monkeypatch.setitem(test_app.config, "AUTH_REQUIRE_VERIFIED_EMAIL", True)
    with test_app.app_context():
        db.session.add_all(
            [
                User(email="ada@example.com", password="analytical"),
                User(
                    email="waiting@example.com",
                    password="analytical",
                    email_verified_at=None,
                ),
                User(
                    email="off@example.com",
                    password="analytical",
                    disabled_at=utcnow(),
                ),
            ]
        )
        db.session.commit()
        yield
        db.session.query(User).delete()
        db.session.commit()


@pytest.mark.parametrize(
    "typed",
    ["ada@example.com", "ADA@Example.COM", " ada@example.com", "ａda@example.com"],
)
def test_every_spelling_that_folds_to_the_address_finds_it(test_app, accounts, typed):
    with test_app.app_context():
        assert UserRepository().find_by_email(typed).email == "ada@example.com"
        assert AuthenticationService().is_email_available(typed) is False


@pytest.mark.parametrize("typed", ["áda@example.com", "adä@example.com"])
def test_an_accented_spelling_finds_nothing(test_app, accounts, typed):
    with test_app.app_context():
        assert UserRepository().find_by_email(typed) is None
        assert UserRepository().get_by_email(typed) is None


def test_sign_in_reads_switched_on_and_verified_in_sql(test_app, accounts):
    with test_app.app_context():
        repo = UserRepository()
        assert repo.get_by_email("ada@example.com").email == "ada@example.com"
        assert repo.get_by_email("waiting@example.com") is None
        assert repo.get_by_email("off@example.com") is None
        closed = {u.email for u in User.query.filter_by(active=False)}
        assert closed == {"waiting@example.com", "off@example.com"}


def test_without_the_requirement_an_unverified_account_signs_in(
    test_app, accounts, monkeypatch
):
    monkeypatch.setitem(test_app.config, "AUTH_REQUIRE_VERIFIED_EMAIL", False)
    with test_app.app_context():
        assert UserRepository().get_by_email("waiting@example.com") is not None
        assert UserRepository().get_by_email("off@example.com") is None


def test_the_reason_an_account_is_closed_needs_its_password(test_app, accounts):
    with test_app.app_context():
        service = AuthenticationService()
        assert (
            service.closed_reason("waiting@example.com", "analytical") == "unverified"
        )
        assert service.closed_reason("off@example.com", "analytical") == "disabled"
        assert service.closed_reason("off@example.com", "wrong") is None
        assert service.closed_reason("ada@example.com", "analytical") is None


def test_two_spellings_of_one_address_cannot_both_have_an_account(test_app, accounts):
    with test_app.app_context():
        with pytest.raises(ValueError):
            AuthenticationService().create_account(
                email="ADA@example.com", password="analytical", role="user"
            )


def test_signing_in_records_when(test_app, test_client, accounts):
    test_client.post(
        "/login", data={"email": "ADA@example.com", "password": "analytical"}
    )
    with test_app.app_context():
        user = UserRepository().find_by_email("ada@example.com")
        assert user.last_login_at is not None
