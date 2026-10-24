"""A recent sign-in, asked for again before what opens the account another way.

Linking a provider account, or setting a password on an account that never
had one, gives the account a new way in. A session left open on a shared
machine, or a remember-me cookie copied from one, used to be enough for
that, and the new way in then outlived every session that was ended
afterwards. So these ask that whoever is at the keyboard proved who they
are a moment ago: they signed in less than ``AUTH_REAUTH_SECONDS`` ago, or
confirmed it on /account/reauthenticate since (their password, or a
provider the account signs in with).

When is kept in the session (SESSION_KEY), stamped by every login, whoever
calls login_user (the login form, a provider sign-in, signup's automatic
login). A session restored from a remember-me cookie was not signed in to,
so it starts without one. What it gates asks recently_authenticated(), or
wears decorators.recent_login_required.
"""

import time

from flask import current_app, has_request_context, session

#: Where the session keeps when its account last proved who it is.
SESSION_KEY = "auth_authenticated_at"
#: Seconds a sign-in counts as recent unless AUTH_REAUTH_SECONDS says
#: otherwise.
DEFAULT_REAUTH_SECONDS = 15 * 60


def reauth_seconds() -> int:
    """How long a sign-in counts as recent, read at every call."""
    try:
        value = int(current_app.config.get("AUTH_REAUTH_SECONDS"))
    except (TypeError, ValueError):
        return DEFAULT_REAUTH_SECONDS
    return value if value > 0 else DEFAULT_REAUTH_SECONDS


def mark_authenticated() -> None:
    """Whoever holds this session has just proved who they are."""
    session[SESSION_KEY] = int(time.time())


def recently_authenticated(max_age: int | None = None) -> bool:
    """Whether this session proved who it is less than ``max_age`` seconds
    ago (AUTH_REAUTH_SECONDS unless said). False outside a request."""
    if not has_request_context():
        return False
    stamped = session.get(SESSION_KEY)
    if not isinstance(stamped, (int, float)):
        return False
    limit = reauth_seconds() if max_age is None else max_age
    return 0 <= time.time() - stamped <= limit


def stamp_login(sender, **_extra) -> None:
    """Stamp the session a login has just signed in."""
    if has_request_context():
        mark_authenticated()


def stamp_logins(app) -> None:
    """Connect stamp_login to Flask-Login's user_logged_in for ``app``."""
    from flask_login import user_logged_in

    user_logged_in.connect(stamp_login, app)
