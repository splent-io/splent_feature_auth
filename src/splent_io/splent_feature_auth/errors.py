"""What an account change can be refused for, as exceptions (ID-15).

The service used to raise ``ValueError("That email already has an account.")``
and the pages flashed ``_(str(exc))``: gettext of a string nobody had marked
for the catalog, so the message reached a Spanish reader in English. Each
refusal is now a class with its message marked for translation, read in the
language of the request whenever it is shown (``str(exc)``), and a ``code``
a program can switch on. They are still ValueErrors, so code that caught
those keeps catching them.

A unique key the database refuses (two requests that took the same address
at once) is told apart by the key it names (violated_key), never by the
wording of the driver's message, and turned into the refusal it stands for.
"""

import re

from flask_babel import lazy_gettext as _l


class AccountError(ValueError):
    """A change to an account the service refuses, with the reason for the
    person who asked.

    ``message`` is marked for the catalog and may name ``%(...)s``
    parameters, given as keywords. ``str(exc)`` is the message in the
    request's language (English outside a request).
    """

    code = "account_error"
    message = _l("The account could not be changed.")

    def __init__(self, message=None, **params):
        if message is not None:
            self.message = message
        self.params = params
        super().__init__(self.code)

    def __str__(self) -> str:
        text = str(self.message)
        return text % self.params if self.params else text


class EmailRequired(AccountError):
    code = "email_required"
    message = _l("Email is required.")


class PasswordRequired(AccountError):
    code = "password_required"
    message = _l("Password is required.")


class EmailTaken(AccountError):
    """Another account has the address, compared on its canonical form."""

    code = "email_taken"
    message = _l("That email already has an account.")


class WrongPassword(AccountError):
    code = "wrong_password"
    message = _l("The current password is not right.")


class RecentSignInRequired(AccountError):
    """An account without a password of its own pays with a sign-in made a
    moment ago (reauth.py)."""

    code = "recent_sign_in_required"
    message = _l("Sign in again to set a password or a new address.")


class EmailConfirmationRequired(AccountError):
    """An account carried over keeps its address until it confirms it
    (models.User.may_act_sensitively)."""

    code = "email_confirmation_required"
    message = _l("Confirm your email address before changing it.")


class LastAdministrator(AccountError):
    """Deleting the account would leave the product without anyone who can
    administer it."""

    code = "last_administrator"
    message = _l(
        "You are the only administrator. Make someone else an administrator "
        "before you delete your account."
    )


class AccountInUseError(AccountError):
    """The database refused to delete an account other rows still point at.

    Features remove what they own when an account goes (the user-deleting
    signal); this is what is left when one of them does not. ``table`` names
    the rows in the way when the database says which they are.
    """

    code = "account_in_use"

    def __init__(self, table: str | None = None):
        self.table = table
        if table:
            super().__init__(
                _l(
                    "The account was not deleted because records in "
                    "%(table)s still belong to it."
                ),
                table=table,
            )
        else:
            super().__init__(
                _l(
                    "The account was not deleted because other records still "
                    "belong to it."
                )
            )


# ── The key a unique violation names ─────────────────────────────────────────
#
# MariaDB and MySQL say "Duplicate entry '...' for key 'user.email'" (the key
# alone before MySQL 8), PostgreSQL hands the constraint's name over in
# diag.constraint_name, and SQLite says "UNIQUE constraint failed:
# user.email".
_DUPLICATE_KEY = (
    re.compile(r"Duplicate entry .* for key '(?:[^'.]+\.)?([^']+)'", re.S),
    re.compile(r"UNIQUE constraint failed: ([\w.]+(?:, [\w.]+)*)"),
)

#: The keys a second account with the same address breaks.
EMAIL_KEYS = ("email", "uq_user_email_canonical", "user.email", "user.email_canonical")


def violated_key(error: Exception) -> str | None:
    """The unique key or constraint an IntegrityError broke, when the
    database names it."""
    original = getattr(error, "orig", None) or error
    name = getattr(getattr(original, "diag", None), "constraint_name", None)
    if name:
        return name
    text = str(original)
    for pattern in _DUPLICATE_KEY:
        match = pattern.search(text)
        if match:
            return match.group(1)
    return None


def email_taken_by(error: Exception) -> bool:
    """Whether an IntegrityError is a second account taking an address."""
    key = violated_key(error)
    if not key:
        return False
    return any(part.strip() in EMAIL_KEYS for part in key.split(","))
