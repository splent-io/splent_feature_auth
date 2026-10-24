"""Announce account deletions to the features that hold data for them.

The announcement is made from the database session, just before it flushes,
rather than from AuthenticationService.delete_account: the admin panel's
generic CRUD and the terminal delete a User with the session directly and
know nothing about auth, and a feature whose rows point at the account must
hear about those deletions too, or the database refuses them.
"""

import logging

from flask import current_app, has_app_context
from sqlalchemy import event, update
from sqlalchemy.exc import SQLAlchemyError

from splent_framework.db import db
from splent_io.splent_feature_auth.models import User, utcnow
from splent_io.splent_feature_auth.signals import user_deleting

logger = logging.getLogger(__name__)


def announce_deleted_users(session, flush_context, instances):
    """Send user-deleting for every account this flush is about to delete."""
    leaving = [obj for obj in session.deleted if isinstance(obj, User)]
    if not leaving:
        return
    sender = current_app._get_current_object() if has_app_context() else None
    # A receiver looks up its own rows, and a lookup must not try to flush
    # the session that is in the middle of flushing.
    with session.no_autoflush:
        for user in leaving:
            user_deleting.send(sender, user=user, session=session)


def install() -> None:
    """Listen on the shared session, once however many apps are created."""
    if not event.contains(db.session, "before_flush", announce_deleted_users):
        event.listen(db.session, "before_flush", announce_deleted_users)


# ── A new session at every login ─────────────────────────────────────────────
#
# The id a visitor's session had before logging in (a GET /login stores its
# CSRF token) used to stay the same afterwards, so an id an attacker obtained
# anonymously and planted in a victim's browser became the victim's signed-in
# session. Flask-Login announces every login, whoever calls login_user (the
# login form, signup's automatic login, any other feature), and a server-side
# session interface can hand the session a new id while keeping its contents.
# A product that keeps sessions in a signed cookie has nothing to rotate: the
# cookie itself changes at login.


def rotate_session(sender, **_extra):
    """Give the session a new id once someone has logged in."""
    regenerate = getattr(getattr(sender, "session_interface", None), "regenerate", None)
    if regenerate is None:
        return
    from flask import session

    regenerate(session)


def rotate_sessions_at_login(app) -> None:
    """Connect rotate_session to Flask-Login's user_logged_in for ``app``."""
    from flask_login import user_logged_in

    user_logged_in.connect(rotate_session, app)


# ── When an account last signed in ───────────────────────────────────────────
#
# From the same announcement, so every way in counts: the login form, signup's
# automatic login, a provider sign-in.


def record_login(sender, user=None, **_extra):
    """Stamp ``last_login_at`` on the account that has just signed in.

    Best effort: a database that cannot take the write (an image deployed
    before db:upgrade added the column) must not turn the login into a 500.
    """
    if not isinstance(user, User) or user.id is None:
        return
    try:
        db.session.execute(
            update(User).where(User.id == user.id).values(last_login_at=utcnow())
        )
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        logger.warning("auth: could not record the login of account %s", user.id)


def record_logins(app) -> None:
    """Connect record_login to Flask-Login's user_logged_in for ``app``."""
    from flask_login import user_logged_in

    user_logged_in.connect(record_login, app)


# ── An account carried over confirms its address ─────────────────────────────
#
# An account a migration brought from an older site signs in with an address
# nobody confirmed (models.ORIGIN_LEGACY), whatever AUTH_REQUIRE_VERIFIED_EMAIL
# says, so the people who used that site keep their way in. Its first sign-in
# here mails the confirmation link, through the confirmation feature's
# send_confirmation (services.EMAIL_CONFIRMATION_SERVICE), and until it is
# followed every page session says so once and the gate of what hands the
# account over (decorators.verified_email_required) sends it to
# /account/confirm-email, which mails a new link on request.

#: Where the session remembers that it was told to confirm the address.
REMINDED = "auth_confirm_reminded"


def confirm_carried_over_address(sender, user=None, **_extra):
    """Mail the confirmation link the first time an account carried over
    unconfirmed signs in: when no link was ever issued to it. Best effort,
    like recording the login: a mail that cannot go never stops a sign-in,
    and the account asks for a new link from the page it is sent to."""
    if not isinstance(user, User) or user.id is None or not user.is_legacy_unconfirmed:
        return
    from splent_io.splent_feature_auth.services import AuthenticationService
    from splent_io.splent_feature_auth.tokens import EMAIL_CONFIRM, OneTimeTokenService

    try:
        if OneTimeTokenService().last_issued_at(user.id, EMAIL_CONFIRM) is not None:
            return
    except SQLAlchemyError:
        db.session.rollback()
        logger.warning("auth: could not look up the links of account %s", user.id)
        return
    AuthenticationService().send_confirmation_again(user)


def confirm_carried_over_addresses(app) -> None:
    """Connect confirm_carried_over_address to Flask-Login's user_logged_in
    for ``app``."""
    from flask_login import user_logged_in

    user_logged_in.connect(confirm_carried_over_address, app)


def remind_to_confirm():
    """Once a session, the first page an account carried over unconfirmed
    opens asks it to confirm its address. Only a page (a GET a browser
    renders), never an asset or a JSON answer, and never the page that
    already says it."""
    from flask import flash, request, session
    from flask_babel import gettext as _
    from flask_login import current_user

    from splent_framework.managers.static_cache_manager import is_asset_endpoint

    if (
        request.method != "GET"
        or request.endpoint in (None, "auth.confirm_email")
        or is_asset_endpoint(request.endpoint)
        or session.get(REMINDED)
        or not session.get("_user_id")
        or request.accept_mimetypes.best == "application/json"
    ):
        return
    user = current_user
    if not getattr(user, "is_authenticated", False) or not getattr(
        user, "is_legacy_unconfirmed", False
    ):
        return
    session[REMINDED] = True
    if not user.email:
        # A provider that gave none opened it: there is nothing to confirm
        # until the owner gives one.
        flash(
            _(
                "Your account has no email address yet. Add one on your "
                "account page, then confirm it."
            ),
            "warning",
        )
        return
    flash(
        _(
            "Please confirm your email address, %(email)s. Until you do, "
            "changing it, connecting other accounts, creating tokens that can "
            "write and publishing wait for it. Your account page sends you a "
            "new link.",
            email=user.email,
        ),
        "warning",
    )


def remind_carried_over_accounts(app) -> None:
    """Run remind_to_confirm before every request of ``app``."""
    app.before_request(remind_to_confirm)
