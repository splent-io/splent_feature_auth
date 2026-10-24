from functools import wraps

from flask import abort, flash, jsonify, redirect, request, url_for
from flask_babel import gettext as _
from flask_login import current_user, login_required  # noqa: F401
from splent_framework.decorators.decorators import (  # noqa: F401
    pass_or_abort,
    role_required,
)


def guest_required(f):
    """Require that the user is NOT authenticated (e.g., login/signup pages).

    A signed-in reader who reaches one of these is sent to the landing page,
    not shown a 404. Someone opening a bookmarked /login, or pressing Back
    right after signing in, has done nothing wrong and the site has a
    perfectly good page for them; a "not found" on a URL that plainly exists
    reads as the site being broken.
    """

    @wraps(f)
    def wrapper(*args, **kwargs):
        if current_user.is_authenticated:
            # Imported here because routes imports this module.
            from splent_io.splent_feature_auth.routes import landing_url

            return redirect(landing_url())
        return f(*args, **kwargs)

    return wrapper


def active_required(f):
    """Require that the user is authenticated AND active (user.active == True)."""

    @login_required
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not current_user.active:
            abort(403)
        return f(*args, **kwargs)

    return wrapper


# ── An address confirmed before what hands the account over ─────────────────
#
# An account carried over from an older site signs in with an address
# nobody confirmed (models.ORIGIN_LEGACY), so what would hand the account,
# or what it publishes, to whoever typed that address waits until it is
# confirmed: changing the address, linking or unlinking a provider account,
# creating a token that writes, publishing. User.may_act_sensitively() is
# the question; this is the gate and the answer, the same for every feature
# that guards something with it::
#
#     @dataset_bp.route("/dataset/<int:dataset_id>/publish", methods=["POST"])
#     @verified_email_required
#     def publish(dataset_id):
#         ...
#
# or, inside a view that only sometimes does the sensitive thing::
#
#     if not current_user.may_act_sensitively():
#         return confirm_email_first()
#
# The tokens such an account already holds keep working: the API checks
# them, not the account's address.

#: The code a JSON caller reads when its account has to confirm its address
#: first. Never translated.
CODE_EMAIL_UNCONFIRMED = "email_unconfirmed"
#: The code a JSON caller reads when it has to sign in again first.
CODE_REAUTHENTICATION_REQUIRED = "reauthentication_required"


def verified_email_required(f):
    """Require a signed-in account that may act sensitively
    (User.may_act_sensitively). Any other is sent to confirm its address,
    with a button for a new link, and comes back here afterwards."""

    @login_required
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not current_user.may_act_sensitively():
            return confirm_email_first()
        return f(*args, **kwargs)

    return wrapper


def confirm_email_first(json: bool | None = None, next_url: str | None = None):
    """The answer to an account that has to confirm its address first.

    A JSON caller (``json=True``, or a request that asks for JSON) gets a
    403 with CODE_EMAIL_UNCONFIRMED and where to confirm. A browser is sent
    to /account/confirm-email, which says why and mails a new link on
    request, and then back to ``next_url`` (by default, the page it came
    from).
    """
    message = _(
        "Confirm your email address first. Follow the link we mailed to "
        "%(email)s, or ask for a new one.",
        email=current_user.email,
    )
    back = next_url or _back_here()
    confirm_url = url_for("auth.confirm_email", next=back)
    if _wants_json(json):
        response = jsonify(
            {
                "error": message,
                "code": CODE_EMAIL_UNCONFIRMED,
                "confirm_url": confirm_url,
            }
        )
        response.status_code = 403
        return response
    flash(message, "warning")
    return redirect(confirm_url, code=303)


# ── A recent sign-in before what opens the account another way ──────────────
#
# See reauth.py. Linking a provider account and setting a first password ask
# that whoever holds the session proved who they are a moment ago.


def recent_login_required(f):
    """Require a signed-in account that signed in, or confirmed who it is,
    less than AUTH_REAUTH_SECONDS ago (reauth.recently_authenticated). Any
    other is asked to confirm it on /account/reauthenticate first, and
    comes back here afterwards."""

    @login_required
    @wraps(f)
    def wrapper(*args, **kwargs):
        from splent_io.splent_feature_auth.reauth import recently_authenticated

        if not recently_authenticated():
            return reauthenticate_first()
        return f(*args, **kwargs)

    return wrapper


def reauthenticate_first(json: bool | None = None, next_url: str | None = None):
    """The answer to a session that has to prove who it is again first: a
    401 with CODE_REAUTHENTICATION_REQUIRED for a JSON caller, the
    re-authentication page for a browser, and then back to ``next_url`` (by
    default, the page it came from)."""
    message = _("For your security, confirm it is you to go on.")
    back = next_url or _back_here()
    reauth_url = url_for("auth.reauthenticate", next=back)
    if _wants_json(json):
        response = jsonify(
            {
                "error": message,
                "code": CODE_REAUTHENTICATION_REQUIRED,
                "reauthenticate_url": reauth_url,
            }
        )
        response.status_code = 401
        return response
    flash(message, "info")
    return redirect(reauth_url, code=303)


def _wants_json(json: bool | None) -> bool:
    if json is not None:
        return json
    if request.is_json or request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return True
    return request.accept_mimetypes.best == "application/json"


def _back_here() -> str | None:
    """Where to come back to: this page for a GET, and for anything else the
    page of this site the request came from, since the request itself
    cannot be repeated by a redirect."""
    from splent_io.splent_feature_auth.routes import return_url

    return return_url()


def owner_required(model, url_param="id", owner_field="user_id"):
    """Require that the current user owns the resource.

    Args:
        model: SQLAlchemy model class (e.g., Note).
        url_param: Name of the URL parameter with the resource ID (e.g., "note_id").
        owner_field: Name of the model field that stores the owner's user ID.

    Usage::

        @notes_bp.route("/notes/<int:note_id>/edit")
        @owner_required(Note, "note_id")
        def edit(note_id):
            ...
    """

    def decorator(f):
        @login_required
        @wraps(f)
        def wrapper(*args, **kwargs):
            resource_id = kwargs.get(url_param)
            if resource_id is None:
                abort(400)
            resource = model.query.get_or_404(resource_id)
            if getattr(resource, owner_field) != current_user.id:
                abort(403)
            return f(*args, **kwargs)

        return wrapper

    return decorator
