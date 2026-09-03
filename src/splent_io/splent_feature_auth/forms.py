from flask_wtf import FlaskForm
from wtforms import StringField, SubmitField, PasswordField, BooleanField, SelectField
from wtforms.validators import DataRequired, Length, Optional
from flask_babel import lazy_gettext as _l

from splent_io.splent_feature_auth.models import ROLES


class LoginForm(FlaskForm):
    # Lazy, not eager: a form class is built once at import time, before any
    # request has said what language it wants, so gettext here would freeze
    # whatever locale happened to be active during startup into every label
    # the product ever renders.
    email = StringField(_l("Email"), validators=[DataRequired()])
    password = PasswordField(_l("Password"), validators=[DataRequired()])
    remember_me = BooleanField(_l("Remember me"))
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


class UserCreateForm(FlaskForm):
    email = StringField(_l("Email"), validators=[DataRequired(), Length(max=256)])
    password = PasswordField(
        _l("Password"),
        validators=[
            DataRequired(),
            Length(min=8, message=_l("At least 8 characters.")),
        ],
    )
    role = SelectField(_l("Role"), choices=_role_choices, default="user")
    active = BooleanField(_l("Active"), default=True)
    submit = SubmitField(_l("Create account"))


class UserEditForm(FlaskForm):
    email = StringField(_l("Email"), validators=[DataRequired(), Length(max=256)])
    role = SelectField(_l("Role"), choices=_role_choices)
    active = BooleanField(_l("Active"))
    new_password = PasswordField(
        _l("New password"),
        validators=[Optional(), Length(min=8, message=_l("At least 8 characters."))],
        description=_l("Leave it blank to keep the current one."),
    )
    submit = SubmitField(_l("Save changes"))
