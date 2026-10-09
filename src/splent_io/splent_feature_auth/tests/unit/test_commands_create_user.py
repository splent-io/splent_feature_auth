"""feature:auth create-user, the way to put the first user in production."""

from unittest.mock import MagicMock, patch

from click.testing import CliRunner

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
        patch("splent_io.splent_feature_auth.commands.User") as user_model,
        patch("splent_io.splent_feature_auth.commands.db") as db,
    ):
        user_model.query.filter_by.return_value.first.return_value = account
        result = CliRunner().invoke(set_role, ["a@example.com", "admin"])
    assert result.exit_code == 0, result.output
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
