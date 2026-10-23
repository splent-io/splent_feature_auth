"""feature:auth create-user, the way to put the first user in production."""

from pathlib import Path
from unittest.mock import MagicMock, patch

from click.testing import CliRunner
from flask import Flask
from flask_babel import Babel

from splent_io.splent_feature_auth import passwords
from splent_io.splent_feature_auth.commands import create_user

SERVICE = "splent_io.splent_feature_auth.services.AuthenticationService"


def _service(available=True):
    service = MagicMock()
    service.is_email_available.return_value = available
    return service


def test_prompts_for_the_password_without_echo_and_creates_an_active_user():
    service = _service()
    with patch(SERVICE, return_value=service):
        result = CliRunner().invoke(
            create_user, ["admin@example.com"], input="s3cret-long\ns3cret-long\n"
        )
    assert result.exit_code == 0, result.output
    assert "s3cret-long" not in result.output
    service.create_account.assert_called_once_with(
        email="admin@example.com", password="s3cret-long", role="user", active=True
    )
    assert "Created user admin@example.com with role user" in result.output


def test_password_and_role_as_options_for_scripts():
    service = _service()
    with patch(SERVICE, return_value=service):
        result = CliRunner().invoke(
            create_user,
            [
                " admin@example.com ",
                "--password",
                "pw-longer-than-8",
                "--role",
                "admin",
            ],
        )
    assert result.exit_code == 0, result.output
    service.create_account.assert_called_once_with(
        email="admin@example.com",
        password="pw-longer-than-8",
        role="admin",
        active=True,
    )


def test_password_from_the_environment():
    service = _service()
    with patch(SERVICE, return_value=service):
        result = CliRunner().invoke(
            create_user,
            ["ops@example.com"],
            env={"AUTH_NEW_USER_PASSWORD": "from-env"},
        )
    assert result.exit_code == 0, result.output
    assert service.create_account.call_args.kwargs["password"] == "from-env"


def test_refuses_a_duplicate_before_asking_for_a_password():
    service = _service(available=False)
    with patch(SERVICE, return_value=service):
        result = CliRunner().invoke(create_user, ["user1@example.com"])
    assert result.exit_code == 1
    assert "already exists" in result.output
    assert "Password" not in result.output
    service.create_account.assert_not_called()


def test_mismatched_confirmation_asks_again():
    service = _service()
    with patch(SERVICE, return_value=service):
        result = CliRunner().invoke(
            create_user,
            ["a@example.com"],
            input="one-long-pw\ntwo-long-pw\nsame-long-pw\nsame-long-pw\n",
        )
    assert result.exit_code == 0, result.output
    assert service.create_account.call_args.kwargs["password"] == "same-long-pw"


def test_refuses_an_empty_password():
    service = _service()
    with patch(SERVICE, return_value=service):
        result = CliRunner().invoke(create_user, ["a@example.com", "--password", ""])
    assert result.exit_code == 1
    assert "cannot be empty" in result.output
    service.create_account.assert_not_called()


# ── Roles outside the vocabulary ─────────────────────────────────────────────
#
# Any string used to be accepted, so a typo left an account with a role no
# gate knows: it reads as a plain user everywhere, with no hint why.


def test_create_user_refuses_a_role_outside_the_vocabulary():
    service = _service()
    with patch(SERVICE, return_value=service):
        result = CliRunner().invoke(
            create_user,
            ["a@example.com", "--password", "pw-longer-than-8", "--role", "admn"],
        )
    assert result.exit_code == 2
    assert "'admn' is not a role" in result.output
    assert "admin, staff, user" in result.output
    assert "--role" in result.output
    service.create_account.assert_not_called()


def test_create_user_refuses_the_role_before_asking_for_a_password():
    service = _service()
    with patch(SERVICE, return_value=service):
        result = CliRunner().invoke(create_user, ["a@example.com", "--role", "root"])
    assert result.exit_code == 2
    assert "Password" not in result.output
    service.create_account.assert_not_called()


def test_create_user_takes_a_role_however_it_is_spelled():
    service = _service()
    with patch(SERVICE, return_value=service):
        result = CliRunner().invoke(
            create_user,
            ["a@example.com", "--password", "pw-longer-than-8", "--role", " Staff "],
        )
    assert result.exit_code == 0, result.output
    assert service.create_account.call_args.kwargs["role"] == "staff"


def test_set_role_refuses_a_role_outside_the_vocabulary():
    from splent_io.splent_feature_auth.commands import set_role

    with patch("splent_io.splent_feature_auth.commands.User") as user_model:
        result = CliRunner().invoke(set_role, ["a@example.com", "editor"])
    assert result.exit_code == 2
    assert "'editor' is not a role" in result.output
    assert "admin, staff, user" in result.output
    # Refused before the account is even looked up.
    user_model.query.filter_by.assert_not_called()


def test_set_role_changes_a_known_role():
    from splent_io.splent_feature_auth.commands import set_role

    account = MagicMock(role="user")
    with (
        patch("splent_io.splent_feature_auth.commands.UserRepository") as repo,
        patch("splent_io.splent_feature_auth.commands.db") as db,
    ):
        repo.return_value.find_by_email.return_value = account
        result = CliRunner().invoke(set_role, ["a@example.com", "admin"])
    assert result.exit_code == 0, result.output
    # Looked up as login looks it up, by the canonical address.
    repo.return_value.find_by_email.assert_called_once_with("a@example.com")
    assert account.role == "admin"
    db.session.commit.assert_called_once()
    assert "role user -> admin" in result.output


# ── The same password rule as the forms ──────────────────────────────────────
#
# The account forms want at least 8 characters, and the operator's commands
# took a 3-character password for create-user and 1 for set-password.


def test_create_user_refuses_a_short_password():
    service = _service()
    with patch(SERVICE, return_value=service):
        result = CliRunner().invoke(
            create_user, ["a@example.com", "--password", "1234567"]
        )
    assert result.exit_code == 1
    assert "at least 8 characters" in result.output
    service.create_account.assert_not_called()


def test_set_password_refuses_a_short_password():
    from splent_io.splent_feature_auth.commands import set_password

    result = CliRunner().invoke(set_password, ["a@example.com", "--password", "short"])
    assert result.exit_code == 1
    assert "at least 8 characters" in result.output


def test_create_user_refuses_a_password_longer_than_the_maximum():
    service = _service()
    with patch(SERVICE, return_value=service):
        result = CliRunner().invoke(
            create_user, ["a@example.com", "--password", "a" * 129]
        )
    assert result.exit_code == 1
    assert "at most 128 characters" in result.output
    service.create_account.assert_not_called()


def test_set_password_refuses_a_password_longer_than_the_maximum():
    from splent_io.splent_feature_auth.commands import set_password

    with patch("splent_io.splent_feature_auth.commands.User") as user_model:
        result = CliRunner().invoke(
            set_password, ["a@example.com", "--password", "a" * 129]
        )
    assert result.exit_code == 1
    assert "at most 128 characters" in result.output
    user_model.query.filter_by.assert_not_called()


# ── The product's policy, worded for the terminal ────────────────────────────
#
# The commands apply passwords.py, the same policy as the pages, so a product
# that asks for longer passwords gets them from the terminal too. The message
# stays in English like the rest of the commands' output, even in a product
# whose default language is another.

TRANSLATIONS = str(Path(passwords.__file__).parent / "translations")


def _spanish_app(**config):
    app = Flask(__name__)
    app.config.update(config)
    Babel(app, default_locale="es", default_translation_directories=TRANSLATIONS)
    return app


def test_create_user_follows_the_product_minimum():
    service = _service()
    with (
        _spanish_app(AUTH_PASSWORD_MIN_LENGTH=12).app_context(),
        patch(SERVICE, return_value=service),
    ):
        # The product speaks Spanish, so a page would say it in Spanish.
        assert "caracteres" in passwords.password_problem("a" * 11)
        result = CliRunner().invoke(
            create_user, ["a@example.com", "--password", "a" * 11]
        )
    assert result.exit_code == 1
    assert "at least 12 characters" in result.output
    service.create_account.assert_not_called()


def test_create_user_takes_a_password_of_the_product_minimum():
    service = _service()
    with (
        _spanish_app(AUTH_PASSWORD_MIN_LENGTH=12).app_context(),
        patch(SERVICE, return_value=service),
    ):
        result = CliRunner().invoke(
            create_user, ["a@example.com", "--password", "a" * 12]
        )
    assert result.exit_code == 0, result.output
    service.create_account.assert_called_once()


def test_set_password_follows_the_product_minimum():
    from splent_io.splent_feature_auth.commands import set_password

    with (
        _spanish_app(AUTH_PASSWORD_MIN_LENGTH=12).app_context(),
        patch("splent_io.splent_feature_auth.commands.User") as user_model,
    ):
        result = CliRunner().invoke(
            set_password, ["a@example.com", "--password", "a" * 11]
        )
    assert result.exit_code == 1
    assert "at least 12 characters" in result.output
    user_model.query.filter_by.assert_not_called()
