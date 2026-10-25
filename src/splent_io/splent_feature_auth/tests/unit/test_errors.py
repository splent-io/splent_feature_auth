"""The refusals of an account change (errors.py, ID-15): each a class with a
message in the reader's language and a code, still a ValueError, and the
unique key a concurrent request broke told apart by its name."""

import pytest
from flask_babel import force_locale

from splent_io.splent_feature_auth.errors import (
    AccountError,
    AccountInUseError,
    EmailTaken,
    LastAdministrator,
    WrongPassword,
    email_taken_by,
    violated_key,
)


class _Driver(Exception):
    """What a DBAPI raises: its message, and PostgreSQL's diag."""

    def __init__(self, text, constraint=None):
        super().__init__(text)
        if constraint:
            self.diag = type("Diag", (), {"constraint_name": constraint})()


class _IntegrityError(Exception):
    def __init__(self, orig):
        super().__init__(str(orig))
        self.orig = orig


def test_a_refusal_is_still_a_value_error():
    with pytest.raises(ValueError):
        raise EmailTaken()


def test_every_refusal_has_a_code_and_a_message():
    for error in (EmailTaken(), WrongPassword(), LastAdministrator()):
        assert isinstance(error, AccountError)
        assert error.code and error.code != AccountError.code
        assert str(error)


def test_the_message_reads_in_the_language_of_the_request(test_app):
    with test_app.test_request_context("/"):
        with force_locale("es"):
            assert str(EmailTaken()) == "Ya hay una cuenta con esa dirección de correo."
        with force_locale("en"):
            assert str(EmailTaken()) == "That email already has an account."


def test_outside_a_request_it_reads_in_english():
    assert str(WrongPassword()) == "The current password is not right."


def test_account_in_use_names_the_table_when_it_is_known(test_app):
    with test_app.test_request_context("/"), force_locale("en"):
        assert "data_set" in str(AccountInUseError("data_set"))
        assert AccountInUseError("data_set").table == "data_set"
        assert AccountInUseError().table is None


@pytest.mark.parametrize(
    "orig, key",
    [
        (_Driver("(1062, \"Duplicate entry 'a@b.c' for key 'email'\")"), "email"),
        (
            _Driver("(1062, \"Duplicate entry 'a@b.c' for key 'user.email'\")"),
            "email",
        ),
        (
            _Driver(
                "(1062, \"Duplicate entry 'a@b.c' for key 'uq_user_email_canonical'\")"
            ),
            "uq_user_email_canonical",
        ),
        (_Driver("UNIQUE constraint failed: user.email"), "user.email"),
        (
            _Driver("duplicate key value", "uq_user_email_canonical"),
            "uq_user_email_canonical",
        ),
        (_Driver("Cannot add or update a child row"), None),
    ],
)
def test_the_key_a_unique_violation_names(orig, key):
    assert violated_key(_IntegrityError(orig)) == key


def test_only_an_address_key_is_an_address_taken():
    taken = _IntegrityError(_Driver("Duplicate entry 'x' for key 'email'"))
    other = _IntegrityError(_Driver("Duplicate entry 'x' for key 'uq_auth_token_hash'"))

    assert email_taken_by(taken)
    assert not email_taken_by(other)
