import re

from flask_wtf import FlaskForm
from wtforms import (
    BooleanField,
    HiddenField,
    PasswordField,
    SelectField,
    StringField,
    SubmitField,
)
from wtforms.validators import DataRequired, Length, Optional, Regexp
from flask_babel import lazy_gettext as _l

from splent_io.splent_feature_auth.models import ROLES
from splent_io.splent_feature_auth.passwords import (
    PasswordPolicy,
    confirmation_required,
)


def _strip(value):
    """Drop the spaces a copy-paste or an autocomplete leaves around a value.

    An address typed with a trailing space used to fail the login outright,
    and typed into the account form it created an account nobody could sign
    in to, since login looks the address up exactly as stored.
    """
    return value.strip() if isinstance(value, str) else value


# Plausible, not RFC 5322: something at something with a dot in it, and no
# spaces anywhere. The address is only ever used to log in, so what matters
# is that a typo does not create an account nobody can sign in to, and that
# check needs no library.
EMAIL_SHAPE = re.compile(r"^[^@\s]+@[^@\s.]+(\.[^@\s.]+)+$")


def _email_field(label):
    return StringField(
        label,
        filters=[_strip],
        validators=[
            DataRequired(),
            Length(max=256),
            Regexp(EMAIL_SHAPE, message=_l("Enter a valid email address.")),
        ],
    )


class LoginForm(FlaskForm):
    # Lazy, not eager: a form class is built once at import time, before any
    # request has said what language it wants, so gettext here would freeze
    # whatever locale happened to be active during startup into every label
    # the product ever renders.
    email = StringField(_l("Email"), filters=[_strip], validators=[DataRequired()])
    password = PasswordField(_l("Password"), validators=[DataRequired()])
    remember_me = BooleanField(_l("Remember me"))
    # Where the reader was heading when a gate sent them here. Carried in
    # the form rather than only in the query string so that a mistyped
    # password does not lose it.
    next = HiddenField()
    submit = SubmitField(_l("Log in"))


# ── Accounts, managed from the panel ─────────────────────────────────────────
#
# The generic CRUD deliberately cannot write the role column, which left an
# admin with no way to give a colleague access to the panel: every account it
# created was a plain user, and the only way to promote one was a terminal.
# These forms are that way, from the panel, with the choices spelled out.

ROLE_LABELS = {
    "admin": _l("Administrator"),
    "staff": _l("Staff"),
    "user": _l("User"),
}


def _role_choices():
    return [(role, ROLE_LABELS.get(role, role)) for role in ROLES]


def _ask_once_unless_configured(form) -> None:
    """Drop the second password box unless the product asks for it.

    The accounts screen asks once by default. A product that sets
    AUTH_PASSWORD_CONFIRM gets the second box here as on every other form
    that sets a password. Decided per form, at request time, so the value
    the product configured is the one obeyed.
    """
    if not confirmation_required():
        del form.confirm_password


class UserCreateForm(FlaskForm):
    email = _email_field(_l("Email"))
    password = PasswordField(
        _l("Password"), validators=[DataRequired(), PasswordPolicy()]
    )
    confirm_password = PasswordField(
        _l("Repeat the password"), validators=[PasswordPolicy(repeats="password")]
    )
    role = SelectField(_l("Role"), choices=_role_choices, default="user")
    active = BooleanField(_l("Active"), default=True)
    service_account = BooleanField(_l("Service account"))
    must_reset_password = BooleanField(_l("Must choose a new password"))
    submit = SubmitField(_l("Create account"))

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _ask_once_unless_configured(self)


class UserEditForm(FlaskForm):
    email = _email_field(_l("Email"))
    role = SelectField(_l("Role"), choices=_role_choices)
    active = BooleanField(_l("Active"))
    email_verified = BooleanField(_l("Email address confirmed"))
    service_account = BooleanField(_l("Service account"))
    must_reset_password = BooleanField(_l("Must choose a new password"))
    new_password = PasswordField(
        _l("New password"),
        validators=[Optional(), PasswordPolicy()],
        description=_l("Leave it blank to keep the current one."),
    )
    confirm_password = PasswordField(
        _l("Repeat the new password"),
        validators=[PasswordPolicy(repeats="new_password")],
    )
    submit = SubmitField(_l("Save changes"))

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _ask_once_unless_configured(self)
        # An account holding a role outside ROLES ("editor", say, written by
        # an earlier set-role or by hand) must not be changed by the first
        # edit that touches something else: with the value missing from the
        # choices the select fell back to its first entry, Administrator, and
        # saving promoted the account. The stored value stays on offer, and
        # selected, spelled as it is stored.
        current = getattr(kwargs.get("obj"), "role", None)
        if current and current not in ROLES:
            self.role.choices = [*self.role.choices, (current, current)]


class MyAccountForm(FlaskForm):
    """What a signed-in person may change about themselves.

    Not the role and not the active flag: those are somebody else's decision
    about you, which is exactly why the accounts screen is for administrators.
    Changing the password or the address asks for the current password, so a
    screen left open on a shared machine cannot be used to take the account
    over (the service checks it for the address, which only it can compare).

    It asks for the new password twice whatever AUTH_PASSWORD_CONFIRM says.
    That setting adds a second box where a form would ask once, and never
    takes one away from a form that already had it.
    """

    email = _email_field(_l("Email"))
    current_password = PasswordField(
        _l("Current password"),
        validators=[Optional()],
        description=_l("Needed to set a new password or a new address."),
    )
    new_password = PasswordField(
        _l("New password"),
        validators=[Optional(), PasswordPolicy()],
        description=_l("Leave it blank to keep the one you have."),
    )
    confirm_password = PasswordField(
        _l("Repeat the new password"),
        validators=[PasswordPolicy(repeats="new_password")],
    )
    submit = SubmitField(_l("Save changes"))

    def validate(self, extra_validators=None):
        ok = super().validate(extra_validators)
        # An account without a password of its own has no current one to
        # type: the page drops the box, and a recent sign-in stands for it.
        if (
            "current_password" in self
            and self.new_password.data
            and not self.current_password.data
        ):
            self.current_password.errors.append(
                _l("Type your current password to change it.")
            )
            ok = False
        return ok


class ReauthenticateForm(FlaskForm):
    """The password again, to prove who is at the keyboard (reauth.py)."""

    password = PasswordField(_l("Password"), validators=[DataRequired()])
    # Where the reader was heading when a gate sent them here, carried in
    # the form so a mistyped password does not lose it.
    next = HiddenField()
    submit = SubmitField(_l("Confirm"))


class DeleteAccountForm(FlaskForm):
    """Deleting your own account: the address typed again, so a button
    pressed by mistake deletes nothing."""

    email = StringField(
        _l("Type your email address to confirm"),
        filters=[_strip],
        validators=[DataRequired()],
    )
    submit = SubmitField(_l("Delete my account"))


class ConfirmForm(FlaskForm):
    """Nothing but the CSRF token, for a button that changes something."""
