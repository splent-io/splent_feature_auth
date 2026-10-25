"""How an account starts and how it ends.

A self-registered account used to be created inactive whatever the product
installed, waiting for an e-mail confirmation that only a confirmation
feature sends. A product without one handed every new reader an account
that could never log in. The account is now active unless a confirmation
step is installed, and that question has one explicit answer.

Active was also one flag for two facts, a confirmed address and an account
switched on. A new account is created switched on with its address
unverified, and whether that keeps it out is the product's call.

Deleting an account that other features still point at used to answer 500.
The refusal is now a domain error the screen can explain.
"""

from unittest.mock import MagicMock

import pytest
from flask import Flask
from sqlalchemy.exc import IntegrityError

from splent_framework.services.service_locator import register_service
from splent_io.splent_feature_auth.models import User
from splent_io.splent_feature_auth.services import (
    EMAIL_CONFIRMATION_SERVICE,
    AccountInUseError,
    AuthenticationService,
    email_confirmation_installed,
)


@pytest.fixture
def app():
    return Flask(__name__)


def _created_with(repo):
    return repo.create.call_args.kwargs


def _free_repository():
    """A repository in which no account has the address yet: create_user
    refuses a taken one before it writes (EmailTaken)."""
    repo = MagicMock()
    repo.email_exists.return_value = False
    return repo


def test_without_a_confirmation_step_nothing_waits(app):
    with app.app_context():
        assert email_confirmation_installed() is False


def test_a_registered_confirmation_service_is_the_step(app):
    register_service(app, EMAIL_CONFIRMATION_SERVICE, object)
    with app.app_context():
        assert email_confirmation_installed() is True


def _opens(app, created) -> bool:
    """Whether an account created with these values may sign in."""
    with app.app_context():
        return User(**{k: v for k, v in created.items() if k != "password"}).active


def test_a_new_account_is_active_when_nothing_confirms_it(app):
    repo = _free_repository()
    with app.app_context():
        AuthenticationService(user_repository=repo).create_user(
            email="new@example.com", password="secret123"
        )
    created = _created_with(repo)
    # A stranger typed the address: unverified, but nothing keeps it out.
    assert created["email_verified_at"] is None
    assert created.get("disabled_at") is None
    assert created["role"] == "user"
    assert _opens(app, created) is True


def test_a_new_account_waits_when_a_confirmation_step_is_installed(app):
    register_service(app, EMAIL_CONFIRMATION_SERVICE, object)
    repo = _free_repository()
    with app.app_context():
        AuthenticationService(user_repository=repo).create_user(
            email="new@example.com", password="secret123"
        )
    created = _created_with(repo)
    assert created["email_verified_at"] is None
    # Waiting for its link, not switched off: the link opens it.
    assert created.get("disabled_at") is None
    assert _opens(app, created) is False


def test_an_address_a_provider_vouched_for_opens_verified(app):
    register_service(app, EMAIL_CONFIRMATION_SERVICE, object)
    repo = _free_repository()
    with app.app_context():
        AuthenticationService(user_repository=repo).create_user(
            email="new@example.com", password="secret123", email_verified=True
        )
    created = _created_with(repo)
    assert created["email_verified_at"] is not None
    assert _opens(app, created) is True
    # The signal still carries it to the listeners of user-registered.
    assert "email_verified" not in created


def test_the_product_can_require_a_verified_address_without_a_feature(app):
    app.config["AUTH_REQUIRE_VERIFIED_EMAIL"] = True
    repo = _free_repository()
    with app.app_context():
        AuthenticationService(user_repository=repo).create_user(
            email="new@example.com", password="secret123"
        )
    assert _opens(app, _created_with(repo)) is False


def test_the_caller_can_still_decide(app):
    repo = _free_repository()
    with app.app_context():
        AuthenticationService(user_repository=repo).create_user(
            email="new@example.com", password="secret123", active=False
        )
    created = _created_with(repo)
    # Nothing could confirm it, so closed means switched off.
    assert created["disabled_at"] is not None
    assert _opens(app, created) is False


def test_an_inactive_new_account_waits_for_its_link_where_there_is_one(app):
    register_service(app, EMAIL_CONFIRMATION_SERVICE, object)
    repo = _free_repository()
    with app.app_context():
        AuthenticationService(user_repository=repo).create_user(
            email="new@example.com", password="secret123", active=False
        )
    created = _created_with(repo)
    assert created.get("disabled_at") is None
    assert created["email_verified_at"] is None


def test_active_true_opens_the_account_verified(app):
    register_service(app, EMAIL_CONFIRMATION_SERVICE, object)
    repo = _free_repository()
    with app.app_context():
        AuthenticationService(user_repository=repo).create_user(
            email="new@example.com", password="secret123", active=True
        )
    assert _opens(app, _created_with(repo)) is True


def test_deleting_an_account_still_referenced_is_a_domain_refusal():
    repo = _free_repository()
    repo.session.commit.side_effect = IntegrityError("DELETE", {}, Exception("fk"))
    service = AuthenticationService(user_repository=repo)
    with pytest.raises(AccountInUseError):
        service.delete_account(MagicMock())
    repo.session.rollback.assert_called_once()


# ── Telling a closed account from a wrong password ──────────────────────────


def _repo_with(account):
    repo = _free_repository()
    repo.get_by_email.return_value = account
    return repo


def test_an_inactive_account_with_the_right_password_is_pending():
    account = MagicMock()
    account.check_password.return_value = True
    repo = _repo_with(account)

    service = AuthenticationService(user_repository=repo)
    assert service.is_pending_activation("new@example.com", "right") is True
    repo.get_by_email.assert_called_with("new@example.com", active=False)


def test_a_wrong_password_reveals_nothing_about_the_account():
    account = MagicMock()
    account.check_password.return_value = False
    service = AuthenticationService(user_repository=_repo_with(account))
    assert service.is_pending_activation("new@example.com", "wrong") is False


def test_an_unknown_address_is_not_pending():
    service = AuthenticationService(user_repository=_repo_with(None))
    assert service.is_pending_activation("nobody@example.com", "x") is False


# ── Which rows are in the way ────────────────────────────────────────────────

MYSQL_REFUSAL = (
    "(pymysql.err.IntegrityError) (1451, 'Cannot delete or update a parent row: "
    "a foreign key constraint fails (`app_db`.`api_token`, CONSTRAINT "
    "`api_token_ibfk_1` FOREIGN KEY (`user_id`) REFERENCES `user` (`id`))')"
)
POSTGRES_REFUSAL = (
    '(psycopg2.errors.ForeignKeyViolation) update or delete on table "user" '
    'violates foreign key constraint "spl_owner_id_fkey" on table "spl"\n'
    'DETAIL:  Key (id)=(3) is still referenced from table "spl".'
)


def _refusal(text):
    return IntegrityError("DELETE FROM user", {}, Exception(text))


@pytest.mark.parametrize(
    "text, table",
    [
        (MYSQL_REFUSAL, "api_token"),
        (POSTGRES_REFUSAL, "spl"),
        ("FOREIGN KEY constraint failed", None),
    ],
)
def test_the_referencing_table_is_read_from_the_driver(text, table):
    from splent_io.splent_feature_auth.services import referencing_table

    assert referencing_table(_refusal(text)) == table


def test_the_refusal_names_the_rows_in_the_way():
    repo = _free_repository()
    repo.session.commit.side_effect = _refusal(MYSQL_REFUSAL)
    with pytest.raises(AccountInUseError) as raised:
        AuthenticationService(user_repository=repo).delete_account(MagicMock())
    assert raised.value.table == "api_token"
