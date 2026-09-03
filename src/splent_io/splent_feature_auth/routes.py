from urllib.parse import urlsplit

from flask import abort, current_app, flash, render_template, redirect, url_for, request
from flask_babel import gettext as _
from flask_login import current_user, logout_user
from werkzeug.routing import BuildError

from splent_io.splent_feature_auth import auth_bp
from splent_io.splent_feature_auth.decorators import (
    guest_required,
    login_required,
    role_required,
)
from splent_io.splent_feature_auth.forms import (
    ConfirmForm,
    LoginForm,
    MyAccountForm,
    UserCreateForm,
    UserEditForm,
)
from splent_io.splent_feature_auth.models import User
from splent_io.splent_feature_auth.services import AuthenticationService


authentication_service = AuthenticationService()


def landing_url():
    """Where to send a user after logging in or out.

    A product may not install the `public` feature (a storefront that owns
    "/" collides with it), so resolving its endpoint unconditionally raises
    BuildError and turns login into a 500. Products can name their own
    landing endpoint via AUTH_LANDING_ENDPOINT; otherwise `public.index` is
    tried first for backwards compatibility, then the site root.
    """
    endpoint = current_app.config.get("AUTH_LANDING_ENDPOINT", "public.index")
    try:
        return url_for(endpoint)
    except BuildError:
        return "/"


def safe_next_url(candidate) -> str | None:
    """The ``next`` a login may honour, or None when it must not.

    flask-login sends a reader who met a gate to /login?next=<the page>, and
    the login used to drop it on the floor: a reader who followed a link to
    a course landed on the home page and had to find the course again.

    Only a path on this site qualifies. A full URL, a protocol-relative
    "//elsewhere.example", the backslash spelling browsers read the same
    way, or a scheme would make the login an open redirect, so those are
    ignored rather than refused with an error, since the reader did not
    write them.
    """
    if not isinstance(candidate, str):
        return None
    candidate = candidate.strip()
    if not candidate.startswith("/") or candidate[1:2] in ("/", "\\"):
        return None
    if any(ord(char) < 32 for char in candidate):
        return None
    parts = urlsplit(candidate)
    if parts.scheme or parts.netloc:
        return None
    return candidate


@auth_bp.route("/login", methods=["GET", "POST"])
@guest_required
def login():
    form = LoginForm()
    # The form carries it from then on, so a mistyped password, which posts
    # back without the query string, does not lose where the reader was
    # going.
    form.next.data = safe_next_url(form.next.data) or safe_next_url(
        request.args.get("next")
    )
    if request.method == "POST" and form.validate_on_submit():
        if authentication_service.login(
            form.email.data, form.password.data, remember=form.remember_me.data
        ):
            return redirect(form.next.data or landing_url())

        return render_template(
            "auth/login_form.html", form=form, error=_("Invalid credentials")
        )

    return render_template("auth/login_form.html", form=form)


@auth_bp.route("/logout")
def logout():
    logout_user()
    return redirect(landing_url())


# ── Accounts, from the panel ─────────────────────────────────────────────────
#
# The admin feature's generic CRUD keeps its hands off the role column on
# purpose, so an administrator who created a colleague's account there got a
# plain user who then met a 403 at the panel door. Accounts are this feature's
# own model, and this is where they are managed: with the role in plain sight,
# a switch to deactivate, and a way to set a new password.

ACCOUNT_ROLES = ("admin",)


def _panel_url() -> str:
    """The admin dashboard when the product has one, for the breadcrumb."""
    if "admin.dashboard" in current_app.view_functions:
        return url_for("admin.dashboard")
    return ""


def _refuse_self_lockout(user: User, form: UserEditForm) -> str | None:
    """Why the change would lock the current administrator out, if it would."""
    if user.id != current_user.id:
        return None
    if not form.active.data:
        return _("You cannot deactivate your own account.")
    if form.role.data != "admin":
        return _("You cannot take the administrator role away from yourself.")
    return None


@auth_bp.route("/admin/users", methods=["GET"])
@role_required(*ACCOUNT_ROLES)
def admin_users():
    return render_template(
        "auth/admin/users.html",
        users=authentication_service.list_accounts(),
        panel_url=_panel_url(),
        confirm_form=ConfirmForm(),
    )


@auth_bp.route("/admin/users/new", methods=["GET", "POST"])
@role_required(*ACCOUNT_ROLES)
def admin_users_new():
    form = UserCreateForm()
    if form.validate_on_submit():
        try:
            user = authentication_service.create_account(
                email=form.email.data,
                password=form.password.data,
                role=form.role.data,
                active=form.active.data,
            )
        except ValueError as exc:
            flash(_(str(exc)), "danger")
        else:
            flash(_("Account %(email)s created.", email=user.email), "success")
            return redirect(url_for("auth.admin_users"))
    return render_template(
        "auth/admin/user_form.html", form=form, user=None, panel_url=_panel_url()
    )


@auth_bp.route("/admin/users/<int:user_id>/edit", methods=["GET", "POST"])
@role_required(*ACCOUNT_ROLES)
def admin_users_edit(user_id):
    user = User.query.get(user_id)
    if user is None:
        abort(404)
    form = UserEditForm(obj=user)
    if form.validate_on_submit():
        refusal = _refuse_self_lockout(user, form)
        if refusal:
            flash(refusal, "danger")
        else:
            try:
                authentication_service.update_account(
                    user,
                    email=form.email.data,
                    role=form.role.data,
                    active=form.active.data,
                    password=form.new_password.data or None,
                )
            except ValueError as exc:
                flash(_(str(exc)), "danger")
            else:
                flash(_("Account %(email)s updated.", email=user.email), "success")
                return redirect(url_for("auth.admin_users"))
    return render_template(
        "auth/admin/user_form.html", form=form, user=user, panel_url=_panel_url()
    )


@auth_bp.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@role_required(*ACCOUNT_ROLES)
def admin_users_delete(user_id):
    """Remove an account, which is rarely what an administrator wants.

    Deactivating shuts the door and keeps the account's history readable, so
    that is what the list offers first. This is here for the account created
    by mistake, and it refuses the one case that cannot be undone from the
    panel: deleting yourself.
    """
    user = User.query.get(user_id)
    if user is None:
        abort(404)
    if user.id == current_user.id:
        flash(_("You cannot delete your own account."), "danger")
        return redirect(url_for("auth.admin_users"))
    email = user.email
    authentication_service.delete_account(user)
    flash(_("Account %(email)s was deleted.", email=email), "success")
    return redirect(url_for("auth.admin_users"))


# ── Your own account ─────────────────────────────────────────────────────────
#
# The accounts screen above is for administrators, so until this existed the
# only way for anyone else to change their password was to ask an
# administrator to do it for them. Every signed-in person can reach this one.


@auth_bp.route("/account", methods=["GET", "POST"])
@login_required
def my_account():
    user = current_user._get_current_object()
    form = MyAccountForm(obj=user) if request.method == "GET" else MyAccountForm()
    if form.validate_on_submit():
        try:
            authentication_service.change_own_account(
                user,
                email=form.email.data,
                current_password=form.current_password.data or None,
                new_password=form.new_password.data or None,
            )
        except ValueError as exc:
            flash(_(str(exc)), "danger")
        else:
            flash(
                _("Your password was changed.")
                if form.new_password.data
                else _("Your account was updated."),
                "success",
            )
            return redirect(url_for("auth.my_account"))
    return render_template(
        "auth/my_account.html", form=form, user=user, panel_url=_panel_url()
    )
