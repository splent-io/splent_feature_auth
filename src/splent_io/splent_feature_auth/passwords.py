"""The password policy, one for the whole product.

Every place that sets a password asks this module: the accounts screen, a
person's own account page, the operator's commands, and whatever another
feature adds (a sign-up form, a reset link). Each of them used to carry its
own rule, so a terminal could set a password the pages refused, and a
product that wanted longer passwords had to patch every form that asks for
one.

Two settings, both in the product's ``[tool.splent.config]``:

``AUTH_PASSWORD_MIN_LENGTH``
    The shortest password accepted. Never below ``MIN_LENGTH_FLOOR`` nor
    above ``MAX_LENGTH``, whatever the product says.
``AUTH_PASSWORD_CONFIRM``
    Whether a form that sets a password asks for it twice. It adds the
    second box where a form would otherwise ask once. A form that has
    always asked twice (the account page) keeps asking.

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

from flask import current_app, has_app_context
from flask_babel import gettext as _
from wtforms.validators import ValidationError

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


def confirmation_required() -> bool:
    """Whether a form that sets a password asks for it twice."""
    if not has_app_context():
        return False
    return current_app.config.get("AUTH_PASSWORD_CONFIRM") is True


def password_problem(password, confirmation=None) -> str | None:
    """What is wrong with a new password, translated, or None when it is fine.

    ``confirmation`` is the second copy, when the caller asked for one. None
    means nobody asked (a form that asks once, a command whose prompt
    already repeated it), and then nothing is compared. An empty string is a
    second box left blank, which does not match.

    The length comes first, so a password too short or too long typed twice
    differently is told what to fix first.
    """
    required = min_length()
    length = len(password or "")
    if length < required:
        return _("The password needs at least %(count)d characters.", count=required)
    if length > MAX_LENGTH:
        return _(
            "The password can have at most %(count)d characters.", count=MAX_LENGTH
        )
    if confirmation is not None and confirmation != password:
        return _("The two passwords are not the same.")
    return None


class PasswordPolicy:
    """WTForms validator that applies the product's password policy.

    On the field that holds the new password it checks the length. On the
    field that repeats it, given the name of the first one, it checks that
    the two are the same, so the error sits under the box that was mistyped::

        password = PasswordField(validators=[DataRequired(), PasswordPolicy()])
        confirm = PasswordField(validators=[PasswordPolicy(repeats="password")])

    Put ``DataRequired`` or ``Optional`` before it on the first field to say
    whether that box may be left blank. A repeat is not checked while the
    first box is empty (a form where a new password is optional) or holds a
    password that cannot be used (that box already says what to fix).
    """

    def __init__(self, repeats: str | None = None):
        self.repeats = repeats

    def __call__(self, form, field):
        if self.repeats is None:
            problem = password_problem(field.data)
        else:
            original = form[self.repeats].data
            if not original or password_problem(original) is not None:
                return
            problem = password_problem(original, field.data or "")
        if problem:
            raise ValidationError(problem)
