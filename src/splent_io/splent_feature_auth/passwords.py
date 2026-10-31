"""The password policy, one for the whole product.

Every place that sets a password asks this module: the accounts screen, a
person's own account page, the operator's commands, and whatever another
feature adds (a sign-up form, a reset link). Each of them used to carry its
own rule, so a terminal could set a password the pages refused, and a
product that wanted longer passwords had to patch every form that asks for
one.

Its settings, all in the product's ``[tool.splent.config]``:

``AUTH_PASSWORD_MIN_LENGTH``
    The shortest password accepted. Never below ``MIN_LENGTH_FLOOR`` nor
    above ``MAX_LENGTH``, whatever the product says.
``AUTH_PASSWORD_CONFIRM``
    Whether a form that sets a password asks for it twice. It adds the
    second box where a form would otherwise ask once. A form that has
    always asked twice (the account page) keeps asking.
``AUTH_PASSWORD_BREACH_CHECK``
    Whether a password that has appeared in a known breach is refused, by
    asking Have I Been Pwned's range API (``AUTH_PASSWORD_BREACH_URL``) with
    k-anonymity: only the first five characters of the password's SHA-1
    leave the server, and the answer is every breached suffix that starts
    with them, padded, so neither the password nor whether it matched can
    be read on the way. Off unless the product turns it on, since it is a
    request to a third party every time a password is set. A service that
    does not answer within ``AUTH_PASSWORD_BREACH_TIMEOUT`` seconds lets
    the password through and says so in the log: the check makes passwords
    better, and it must never be the reason nobody can set one.

No password longer than ``MAX_LENGTH`` is accepted, whatever the minimum.

The rule applies when a password is set, never at login, so an account
whose password predates a longer minimum keeps signing in with it.

A feature that sets a password uses it like this::

    from splent_io.splent_feature_auth.passwords import (
        PasswordPolicy,
        confirmation_required,
    )

    class SignupForm(FlaskForm):
        password = PasswordField(
            _l("Password"), validators=[DataRequired(), PasswordPolicy()]
        )
        confirm_password = PasswordField(
            _l("Repeat the password"),
            validators=[PasswordPolicy(repeats="password")],
        )

        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            if not confirmation_required():
                del self.confirm_password

and code that is not a form calls ``password_problem`` directly.
"""

import hashlib
import logging
import urllib.request

from flask import current_app, has_app_context
from flask_babel import gettext as _
from wtforms.validators import ValidationError

logger = logging.getLogger(__name__)

#: No product goes below this. Eight characters is the least NIST SP 800-63B
#: accepts for a password a person chooses.
MIN_LENGTH_FLOOR = 8

#: No password set is longer than this, and no product asks for a longer
#: minimum. Twice the 64 characters NIST SP 800-63B asks a verifier to
#: allow at least, so a passphrase or a password manager's output fits,
#: and a form that sets a password never hashes a pasted megabyte.
MAX_LENGTH = 128


def min_length() -> int:
    """The shortest password the product accepts.

    Read from the app at every call rather than once at import, so the value
    the product configured is the one obeyed. Outside an app (a script, a
    unit test) it is the floor. A value outside the floor and MAX_LENGTH is
    brought back between them.
    """
    if not has_app_context():
        return MIN_LENGTH_FLOOR
    value = current_app.config.get("AUTH_PASSWORD_MIN_LENGTH", MIN_LENGTH_FLOOR)
    try:
        value = int(value)
    except (TypeError, ValueError):
        return MIN_LENGTH_FLOOR
    return min(max(value, MIN_LENGTH_FLOOR), MAX_LENGTH)


#: Have I Been Pwned's range API, which the breach check asks by default.
BREACH_URL = "https://api.pwnedpasswords.com/range/"
#: Seconds the breach check waits for an answer by default.
BREACH_TIMEOUT = 3.0
#: Characters of the SHA-1 that leave the server, as the range API asks.
BREACH_PREFIX_LENGTH = 5


def confirmation_required() -> bool:
    """Whether a form that sets a password asks for it twice."""
    if not has_app_context():
        return False
    return current_app.config.get("AUTH_PASSWORD_CONFIRM") is True


def breach_check_enabled() -> bool:
    """Whether a password found in a known breach is refused."""
    if not has_app_context():
        return False
    return current_app.config.get("AUTH_PASSWORD_BREACH_CHECK") is True


def breached_suffixes(prefix: str) -> set[str] | None:
    """The SHA-1 suffixes the range API lists as breached for ``prefix``, in
    upper case, or None when it could not be asked.

    Padded answers list suffixes with a count of 0, which are not breaches
    and are left out.
    """
    base = current_app.config.get("AUTH_PASSWORD_BREACH_URL") or BREACH_URL
    try:
        timeout = float(current_app.config.get("AUTH_PASSWORD_BREACH_TIMEOUT"))
    except (TypeError, ValueError):
        timeout = BREACH_TIMEOUT
    request = urllib.request.Request(
        base + prefix,
        headers={"Add-Padding": "true", "User-Agent": "splent-feature-auth"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8", "replace")
    except Exception as exc:
        logger.warning(
            "auth: the password breach check could not be asked (%s), so the "
            "password was not checked against it",
            exc,
        )
        return None
    suffixes = set()
    for line in body.splitlines():
        suffix, _sep, count = line.strip().partition(":")
        if count.strip() not in ("", "0"):
            suffixes.add(suffix.strip().upper())
    return suffixes


def is_breached(password: str) -> bool:
    """Whether ``password`` appears in a known breach. False when the
    service could not tell (breached_suffixes)."""
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:BREACH_PREFIX_LENGTH], digest[BREACH_PREFIX_LENGTH:]
    known = breached_suffixes(prefix)
    return known is not None and suffix in known


def _length_problem(password) -> str | None:
    required = min_length()
    length = len(password or "")
    if length < required:
        return _("The password needs at least %(count)d characters.", count=required)
    if length > MAX_LENGTH:
        return _(
            "The password can have at most %(count)d characters.", count=MAX_LENGTH
        )
    return None


def password_problem(password, confirmation=None) -> str | None:
    """What is wrong with a new password, translated, or None when it is fine.

    ``confirmation`` is the second copy, when the caller asked for one. None
    means nobody asked (a form that asks once, a command whose prompt
    already repeated it), and then nothing is compared. An empty string is a
    second box left blank, which does not match.

    The length comes first, so a password too short or too long typed twice
    differently is told what to fix first, and the breach check, which asks
    a third party, comes last, once nothing else is wrong.
    """
    problem = _length_problem(password)
    if problem:
        return problem
    if confirmation is not None and confirmation != password:
        return _("The two passwords are not the same.")
    if breach_check_enabled() and is_breached(password):
        return _(
            "This password has appeared in a data breach, so it is among the "
            "first ones tried against any account. Choose another."
        )
    return None


class PasswordPolicy:
    """WTForms validator that applies the product's password policy.

    On the field that holds the new password it checks the length, and the
    breach check when the product turns it on. On the field that repeats it,
    given the name of the first one, it checks that the two are the same, so
    the error sits under the box that was mistyped::

        password = PasswordField(validators=[DataRequired(), PasswordPolicy()])
        confirm = PasswordField(validators=[PasswordPolicy(repeats="password")])

    Put ``DataRequired`` or ``Optional`` before it on the first field to say
    whether that box may be left blank. A repeat is not checked while the
    first box is empty (a form where a new password is optional) or holds a
    password of the wrong length (that box already says what to fix), and it
    never asks the breach check a second time.
    """

    def __init__(self, repeats: str | None = None):
        self.repeats = repeats

    def __call__(self, form, field):
        if self.repeats is None:
            problem = password_problem(field.data)
        else:
            original = form[self.repeats].data
            if not original or _length_problem(original) is not None:
                return
            if (field.data or "") != original:
                problem = _("The two passwords are not the same.")
            else:
                problem = None
        if problem:
            raise ValidationError(problem)


def requirements() -> str:
    """What a new password has to be, said before it is typed: its least
    length, and that one found in a known breach is refused when it is."""
    from flask_babel import gettext

    text = gettext("At least %(n)s characters.", n=min_length())
    if breach_check_enabled():
        text += " " + gettext("Passwords found in known data breaches are refused.")
    return text
