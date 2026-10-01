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
            create_user, ["admin@example.com"], input="s3cret\ns3cret\n"
        )
    assert result.exit_code == 0, result.output
    assert "s3cret" not in result.output
    service.create_account.assert_called_once_with(
        email="admin@example.com", password="s3cret", role="user", active=True
    )
    assert "Created user admin@example.com with role user" in result.output


def test_password_and_role_as_options_for_scripts():
    service = _service()
    with patch(SERVICE, return_value=service):
        result = CliRunner().invoke(
            create_user,
            [" admin@example.com ", "--password", "pw", "--role", "admin"],
        )
    assert result.exit_code == 0, result.output
    service.create_account.assert_called_once_with(
        email="admin@example.com", password="pw", role="admin", active=True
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
            create_user, ["a@example.com"], input="one\ntwo\npw\npw\n"
        )
    assert result.exit_code == 0, result.output
    assert service.create_account.call_args.kwargs["password"] == "pw"


def test_refuses_an_empty_password():
    service = _service()
    with patch(SERVICE, return_value=service):
        result = CliRunner().invoke(create_user, ["a@example.com", "--password", ""])
    assert result.exit_code == 1
    assert "cannot be empty" in result.output
    service.create_account.assert_not_called()
