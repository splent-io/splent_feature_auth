import json
from datetime import datetime, timezone
from urllib.parse import urlsplit

from flask import (
    abort,
    current_app,
    flash,
    render_template,
    redirect,
    request,
    session,
    url_for,
)
from flask_babel import gettext as _
from flask_login import current_user, login_user, logout_user
from werkzeug.routing import BuildError

from splent_io.splent_feature_auth import auth_bp
from splent_io.splent_feature_auth.account_data import export_account as account_export
from splent_io.splent_feature_auth.decorators import (
    confirm_email_first,
    guest_required,
    login_required,
    reauthenticate_first,
    recent_login_required,
    role_required,
)
from splent_io.splent_feature_auth.forms import (
    ConfirmForm,
    DeleteAccountForm,
    LoginForm,
    MyAccountForm,
    ReauthenticateForm,
    UserCreateForm,
    UserEditForm,
)
from splent_io.splent_feature_auth.errors import AccountError
from splent_io.splent_feature_auth.models import User, canonical_email
from splent_io.splent_feature_auth.reauth import (
    mark_authenticated,
    recently_authenticated,
)
from splent_io.splent_feature_auth.services import (
    AccountInUseError,
    AuthenticationService,
    email_confirmation_installed,
)
from splent_io.splent_feature_auth.throttle import (
    account_identity,
    bucket_key,
    login_account_throttle,
    login_address_throttle,
    login_source_throttle,
)
from splent_framework.services.service_locator import get_service_class


authentication_service = AuthenticationService()


def landing_url():
    """Where to send a user after logging in or out.

    A product may not install the `public` feature (a storefront that owns
    "/" collides with it), so resolving its endpoint unconditionally raises
    BuildError and turns login into a 500. Products can name their own
    landing endpoint via AUTH_LANDING_ENDPOINT; otherwise `public.index` is
    tried first for backwards compatibility, then the site root. Read with
    ``or``: a framework that resolves the schema puts the key in app.config
    whatever the product says, and an empty value is the default too.
    """
    endpoint = current_app.config.get("AUTH_LANDING_ENDPOINT") or "public.index"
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


def return_url() -> str | None:
    """Where a gate sends the reader back to once they have done what it
    asked (confirmed their address, proved who they are).

    The page itself for a GET. Anything else cannot be repeated by a
    redirect, so the page of this site the request was sent from, when the
    browser says which. None when neither is a path safe_next_url accepts.
    """
    if request.method == "GET":
        path = request.full_path
        return safe_next_url(path[:-1] if path.endswith("?") else path)
    referrer = urlsplit(request.referrer or "")
    if referrer.netloc != request.host:
        return None
    return safe_next_url(
        referrer.path + (f"?{referrer.query}" if referrer.query else "")
    )


def _refusal_text(exc: ValueError) -> str:
    """What to tell the reader about a change the service refused.

    An AccountError reads itself in the request's language (errors.py). A
    plain ValueError, from a feature that refines the service, is looked up
    in the catalog as it always was.
    """
    if isinstance(exc, AccountError):
        return str(exc)
    return _(str(exc))


def _client_address() -> str:
    """The address the login throttle counts against.

    ``request.remote_addr`` is the peer, which is the reverse proxy itself
    unless the product sets SPLENT_TRUSTED_PROXIES, which makes the framework
    install Werkzeug's ProxyFix once for the whole app. This reads whatever
    that produced and never X-Forwarded-For, which any caller can write.
    """
    return request.remote_addr or "unknown"


def _too_many_attempts(form, retry_after: int):
    """The login form again, refused, saying when to come back."""
    return (
        render_template(
            "auth/login_form.html",
            form=form,
            error=_("Too many failed attempts. Wait a few minutes and try again."),
            error_reason="throttled",
        ),
        429,
        {"Retry-After": str(retry_after)},
    )


@auth_bp.route("/login", methods=["GET", "POST"])
@guest_required
def login():
    """The login form, throttled (see throttle.py).

    The buckets are consulted at two different moments, and the order is the
    whole design. The SOURCE bucket (this address against every account) and
    the ADDRESS bucket (this address against this account) are checked before
    the password is verified, because verifying one is the work worth
    refusing and a guesser spends those budgets on themselves. The ACCOUNT
    bucket (this account from anywhere) is checked only after wrong
    credentials, so whoever types the right password gets in however much
    noise a stranger has made. A success clears the address and account
    buckets. The source bucket stays, so a sprayer cannot reset it with an
    account of their own.

    The account is the one the typed address belongs to, by its canonical
    form, so every spelling that folds to it (case, full width) counts
    against the same budget.
    """
    form = LoginForm()
    # The form carries it from then on, so a mistyped password, which posts
    # back without the query string, does not lose where the reader was
    # going.
    form.next.data = safe_next_url(form.next.data) or safe_next_url(
        request.args.get("next")
    )
    if request.method == "POST" and form.validate_on_submit():
        # Fixed length digests, never the caller's own text.
        client = _client_address()
        account = account_identity(form.email.data)
        source_key = bucket_key("source", client)
        address_key = bucket_key("address", client, account)
        account_key = bucket_key("account", account)

        retry_after = login_source_throttle.retry_after(
            source_key
        ) or login_address_throttle.retry_after(address_key)
        if retry_after:
            return _too_many_attempts(form, retry_after)

        if authentication_service.login(
            form.email.data,
            form.password.data,
            remember=bool(form.remember_me.data) and remember_allowed(),
        ):
            login_address_throttle.clear(address_key)
            login_account_throttle.clear(account_key)
            return redirect(form.next.data or landing_url())

        # The right password on an account that is not open yet used to get
        # "Invalid credentials" too, so a person who had just signed up was
        # told their password was wrong. Waiting for a confirmation and being
        # switched off are told apart, and both read "inactive" to the
        # templates and slots that branch on the reason.
        closed = authentication_service.closed_reason(
            form.email.data, form.password.data
        )
        if closed == "reset_required":
            # The password opens nothing until it is replaced, whoever
            # knows it: the link goes to the account's address, so only
            # the owner of that mailbox chooses the new one.
            if authentication_service.send_password_reset(
                authentication_service.find_by_email(form.email.data)
            ):
                error = _(
                    "Your account needs a new password before you sign in "
                    "again. We sent you a link to choose one."
                )
            else:
                error = _(
                    "Your account needs a new password before you sign in "
                    "again. Ask an administrator to set one."
                )
            reason = "reset_required"
        elif closed == "unverified" and email_confirmation_installed():
            # The right password proves who is asking, so a new link goes
            # out (the confirmation feature decides how often): the old one
            # may have expired, or never arrived.
            authentication_service.send_confirmation_again(
                authentication_service.find_by_email(form.email.data)
            )
            error = _(
                "This account is not active yet. Follow the link in the "
                "confirmation email we sent you."
            )
            reason = "inactive"
        elif closed is not None:
            error = _(
                "This account is not active. Ask an administrator to activate it."
            )
            reason = "inactive"
        else:
            # Only wrong credentials are a guess. The right password on a
            # closed account above spends neither budget.
            login_source_throttle.record_failure(source_key)
            login_address_throttle.record_failure(address_key)
            login_account_throttle.record_failure(account_key)
            account_retry = login_account_throttle.retry_after(account_key)
            if account_retry:
                return _too_many_attempts(form, account_retry)
            error = _("Invalid credentials")
            reason = "credentials"
        return render_template(
            "auth/login_form.html", form=form, error=error, error_reason=reason
        )

    return render_template("auth/login_form.html", form=form)


def remember_allowed() -> bool:
    """Whether "Remember me" is offered: AUTH_REMEMBER_DAYS is not 0."""
    return bool(current_app.config.get("AUTH_REMEMBER_DAYS", 30))


# What survives a logout: the reader's language, which is theirs and not the
# account's. Everything else in the session goes (a provider sign-in left
# half done, a form waiting for its details, the CSRF token).
_KEPT_AT_LOGOUT = ("locale",)


def end_session() -> None:
    """Sign out and empty the session, keeping only the reader's language."""
    logout_user()
    kept = {key: session[key] for key in _KEPT_AT_LOGOUT if key in session}
    session.clear()
    session.update(kept)


@auth_bp.route("/logout", methods=["GET", "POST"])
def logout():
    """Sign out, by POST from a form with its CSRF token.

    A GET still signs out while AUTH_LOGOUT_GET is on (the default for one
    minor), for the links that are not forms yet. Off, the GET shows a page
    whose button signs out by POST, so a link or an image on another site
    cannot sign anyone out.
    """
    if request.method == "GET" and not current_app.config.get("AUTH_LOGOUT_GET", True):
        if not current_user.is_authenticated:
            return redirect(landing_url())
        return render_template("auth/logout.html", form=ConfirmForm())
    if request.method == "POST" and not ConfirmForm().validate_on_submit():
        abort(400)
    end_session()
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
    """The admin dashboard, for the breadcrumb and the footer, when the
    product has one and the signed-in account may open it.

    A plain user was sent to a 403 by the breadcrumb of their own account
    page. Who may open the panel is the admin feature's call, so it is asked
    through its service (AdminService.can_open_panel) rather than guessed.
    """
    if "admin.dashboard" not in current_app.view_functions:
        return ""
    try:
        admin_service = get_service_class(current_app, "AdminService")
    except KeyError:
        admin_service = None
    can_open = getattr(admin_service, "can_open_panel", None)
    if can_open is not None and not can_open(current_user):
        return ""
    return url_for("admin.dashboard")


def _refuse_self_lockout(user: User, form: UserEditForm) -> str | None:
    """Why the change would lock the current administrator out, if it would."""
    if user.id != current_user.id:
        return None
    if not form.active.data:
        return _("You cannot deactivate your own account.")
    if form.role.data != "admin":
        return _("You cannot take the administrator role away from yourself.")
    if form.must_reset_password.data and not user.must_reset_password:
        return _(
            "You cannot ask your own account for a new password here. Change "
            "it on your account page."
        )
    return None


@auth_bp.route("/admin/users", methods=["GET"])
@role_required(*ACCOUNT_ROLES)
def admin_users():
    return render_template(
        "auth/admin/users.html",
        users=authentication_service.list_accounts(),
        panel_url=_panel_url(),
        confirm_form=ConfirmForm(),
        confirms_addresses=email_confirmation_installed(),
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
                service_account=form.service_account.data,
                must_reset_password=form.must_reset_password.data,
            )
        except ValueError as exc:
            flash(_refusal_text(exc), "danger")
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
    if request.method == "GET":
        # Switched on and verified are two answers, and the form asks each
        # apart: ticking "Active" on an account waiting for its confirmation
        # used to be the only way to open it, and unticking it now switches
        # the account off rather than sending it back to wait.
        form.active.data = not user.is_disabled
        form.email_verified.data = user.is_email_verified
        form.service_account.data = user.is_service_account
        form.must_reset_password.data = user.must_reset_password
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
                    email_verified=form.email_verified.data,
                    service_account=form.service_account.data,
                    must_reset_password=form.must_reset_password.data,
                )
            except ValueError as exc:
                flash(_refusal_text(exc), "danger")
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
    try:
        authentication_service.delete_account(user)
    except AccountInUseError as exc:
        # Features remove what they keep for the account as it goes. Rows the
        # database still will not let go of are a decision for a person, and
        # deactivating keeps them readable while shutting the door.
        if exc.table:
            message = _(
                "%(email)s was not deleted because records in %(table)s still "
                "belong to it. Deactivate the account instead, or remove "
                "those records first.",
                email=email,
                table=exc.table,
            )
        else:
            message = _(
                "%(email)s was not deleted because other records still belong "
                "to it. Deactivate the account instead, or remove those "
                "records first.",
                email=email,
            )
        flash(message, "danger")
    else:
        flash(_("Account %(email)s was deleted.", email=email), "success")
    return redirect(url_for("auth.admin_users"))


# ── Your own account ─────────────────────────────────────────────────────────
#
# The accounts screen above is for administrators, so until this existed the
# only way for anyone else to change their password was to ask an
# administrator to do it for them. Every signed-in person can reach this one.


def _stay_signed_in(user) -> None:
    """Sign this browser in again after the account's sessions were ended
    from it (a new password, "sign out everywhere"), so only the others go.
    A remember-me cookie it had is not renewed: it carried the old version.
    """
    login_user(user, fresh=True)


@auth_bp.route("/account", methods=["GET", "POST"])
@login_required
def my_account():
    user = current_user._get_current_object()
    form = MyAccountForm(obj=user) if request.method == "GET" else MyAccountForm()
    # An account a provider opened has no password its owner knows, so it
    # sets one instead of changing it, and proves who it is by a recent
    # sign-in rather than by a password it never had.
    if not user.has_usable_password:
        del form.current_password
    if form.validate_on_submit():
        moving = canonical_email(form.email.data) != user.email_canonical
        if moving and user.email and not user.may_act_sensitively():
            return confirm_email_first(next_url=url_for("auth.my_account"))
        recent = recently_authenticated()
        if (
            not user.has_usable_password
            and (moving or form.new_password.data)
            and not recent
        ):
            return reauthenticate_first(next_url=url_for("auth.my_account"))
        version = user.session_version
        try:
            authentication_service.change_own_account(
                user,
                email=form.email.data,
                current_password=(
                    form.current_password.data if "current_password" in form else None
                )
                or None,
                new_password=form.new_password.data or None,
                recently_authenticated=recent,
            )
        except ValueError as exc:
            flash(_refusal_text(exc), "danger")
        else:
            if user.session_version != version:
                _stay_signed_in(user)
            if form.new_password.data:
                flash(
                    _(
                        "Your password was changed. Every other session of "
                        "your account was closed."
                    ),
                    "success",
                )
            if user.pending_email and user.pending_email == form.email.data.strip():
                flash(
                    _(
                        "We sent a link to %(email)s. Your account keeps its "
                        "address until you follow it.",
                        email=user.pending_email,
                    ),
                    "info",
                )
            elif not form.new_password.data:
                flash(_("Your account was updated."), "success")
            return redirect(url_for("auth.my_account"))
    return render_template(
        "auth/my_account.html",
        form=form,
        user=user,
        panel_url=_panel_url(),
        confirm_form=ConfirmForm(),
        confirms_addresses=email_confirmation_installed(),
        self_deletion=self_deletion_allowed(),
    )


def self_deletion_allowed() -> bool:
    """Whether a person may delete their own account: AUTH_SELF_DELETION."""
    return current_app.config.get("AUTH_SELF_DELETION", True) is not False


def deletion_confirmation(user) -> str:
    """What the owner types to delete their account: its address, or the
    word DELETE for an account a provider opened without one."""
    return user.email or "DELETE"


@auth_bp.route("/account/delete", methods=["GET", "POST"])
@recent_login_required
def delete_account():
    """Delete your own account, for good (ID-13).

    It asks for a sign-in made a moment ago (a session left open on a
    shared machine deletes nothing), and the address typed again. The
    features that keep something of the account remove it, or keep it
    without the account, as it goes (the user-deleting signal). The only
    administrator left cannot delete itself, and rows the database still
    will not let go of are said, with nothing deleted. A product turns it
    off with AUTH_SELF_DELETION, and the page is then not there.
    """
    if not self_deletion_allowed():
        abort(404)
    user = current_user._get_current_object()
    form = DeleteAccountForm()
    expected = deletion_confirmation(user)
    error = None
    if form.validate_on_submit():
        typed = (form.email.data or "").strip()
        if user.email:
            matches = canonical_email(typed) == user.email_canonical
        else:
            matches = typed == expected
        if not matches:
            form.email.errors.append(
                _("Type %(text)s exactly to confirm.", text=expected)
            )
        else:
            try:
                authentication_service.delete_own_account(user)
            except AccountInUseError:
                # Which table holds the rows is for an administrator; what
                # the owner can act on is that something must stay.
                error = _(
                    "Part of what you published has to stay where others "
                    "cite it, so your account was not deleted."
                )
            except AccountError as exc:
                error = str(exc)
            else:
                end_session()
                flash(_("Your account was deleted."), "success")
                return redirect(landing_url())
    status = 400 if (error or form.errors) else 200
    return (
        render_template(
            "auth/delete_account.html",
            form=form,
            user=user,
            expected=expected,
            error=error,
            panel_url=_panel_url(),
        ),
        status,
    )


@auth_bp.route("/account/export", methods=["GET"])
@recent_login_required
def export_account():
    """Your data, as one JSON file to download (ID-13).

    What auth keeps of the account and what every feature that registered
    an exporter keeps for it (account_data.py). It asks for a recent
    sign-in, as it hands over everything the site knows of the person, and
    no copy is kept on the way (Cache-Control: no-store).
    """
    user = current_user._get_current_object()
    body = json.dumps(account_export(user), indent=2, ensure_ascii=False)
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    response = current_app.response_class(body, mimetype="application/json")
    response.headers["Content-Disposition"] = (
        f'attachment; filename="account-{user.id}-{day}.json"'
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@auth_bp.route("/account/sign-out-everywhere", methods=["POST"])
@login_required
def sign_out_everywhere():
    """End every other session and remember-me cookie of the account, on
    every device, and keep this one."""
    if not ConfirmForm().validate_on_submit():
        abort(400)
    user = current_user._get_current_object()
    authentication_service.revoke_sessions(user)
    _stay_signed_in(user)
    flash(_("Every other session of your account was closed."), "success")
    return redirect(url_for("auth.my_account"))


# ── Confirming the address before what hands the account over ───────────────
#
# Where decorators.confirm_email_first sends an account that may not act
# sensitively yet (User.may_act_sensitively): one carried over from an older
# site, whose address nobody confirmed.


@auth_bp.route("/account/confirm-email", methods=["GET", "POST"])
@login_required
def confirm_email():
    """Why the account has to confirm its address first, and a button that
    mails a new link. The confirmation feature decides how often one goes
    (CONFIRM_EMAIL_RESEND_SECONDS), so pressing it again and again sends one.
    An account that may act already goes on to where it was heading."""
    user = current_user._get_current_object()
    next_url = safe_next_url(request.values.get("next"))
    if user.may_act_sensitively():
        return redirect(next_url or url_for("auth.my_account"))
    form = ConfirmForm()
    if request.method == "POST":
        if not form.validate_on_submit():
            abort(400)
        if authentication_service.send_confirmation_again(user):
            flash(
                _("A new link is on its way to %(email)s.", email=user.email),
                "success",
            )
        else:
            flash(
                _(
                    "No new link was sent: one went out a few minutes ago, or "
                    "mail cannot be sent right now. Check your inbox, and the "
                    "spam folder, or try again later."
                ),
                "info",
            )
        return redirect(url_for("auth.confirm_email", next=next_url))
    return render_template(
        "auth/confirm_email.html",
        form=form,
        user=user,
        next_url=next_url,
        confirms_addresses=email_confirmation_installed(),
    )


# ── Proving who you are again ────────────────────────────────────────────────
#
# Where decorators.reauthenticate_first sends a session that has to prove who
# it is before what opens the account another way (see reauth.py).


@auth_bp.route("/account/reauthenticate", methods=["GET", "POST"])
@login_required
def reauthenticate():
    """Prove who you are again: the password, for an account that has one,
    or another way a feature offers in the auth.reauthenticate.methods slot
    (a provider the account signs in with). Throttled like the login, on
    the same budget, so it is no way around the login's.
    """
    user = current_user._get_current_object()
    form = ReauthenticateForm()
    form.next.data = safe_next_url(form.next.data) or safe_next_url(
        request.args.get("next")
    )
    error = None
    status = 200
    if request.method == "POST" and user.has_usable_password:
        if not form.validate_on_submit():
            abort(400)
        client = _client_address()
        account = f"user:{user.id}"
        address_key = bucket_key("address", client, account)
        account_key = bucket_key("account", account)
        retry_after = login_source_throttle.retry_after(
            bucket_key("source", client)
        ) or login_address_throttle.retry_after(address_key)
        if retry_after:
            error = _("Too many failed attempts. Wait a few minutes and try again.")
            status = 429
        elif user.check_password(form.password.data):
            login_address_throttle.clear(address_key)
            login_account_throttle.clear(account_key)
            mark_authenticated()
            return redirect(form.next.data or url_for("auth.my_account"))
        else:
            login_address_throttle.record_failure(address_key)
            login_account_throttle.record_failure(account_key)
            error = _("That is not your password.")
            status = 400
    return (
        render_template("auth/reauthenticate.html", form=form, user=user, error=error),
        status,
    )
