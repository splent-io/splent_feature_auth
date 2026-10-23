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
