"""
auth feature configuration.

Injects environment variables into Flask app.config.
Add your feature's env vars here so the framework can track them.

[tool.splent.config_schema] in pyproject.toml declares each one's type and
range. A framework that reads it (1.22.0 and later) resolves them itself
right after inject_config, so a value of the wrong type or out of range
stops the start there instead of keeping the default below or being brought
into range. An older one leaves them to this module.

To regenerate from source code: splent feature:inject-config splent_feature_auth
"""

import logging
import os
from datetime import timedelta

from splent_io.splent_feature_auth.passwords import (
    BREACH_TIMEOUT,
    BREACH_URL,
    MAX_LENGTH,
    MIN_LENGTH_FLOOR,
)
from splent_io.splent_feature_auth.reauth import DEFAULT_REAUTH_SECONDS

logger = logging.getLogger(__name__)

#: Days a "Remember me" cookie lasts unless AUTH_REMEMBER_DAYS says otherwise.
DEFAULT_REMEMBER_DAYS = 30


def inject_config(app):
    # An unset or empty value shows the entry, because a product that
    # installs auth almost always wants a visible way in, and a blank line
    # in a .env must not quietly remove the only one.
    nav_login = os.getenv("AUTH_NAV_LOGIN", "")
    footer_login = os.getenv("AUTH_FOOTER_LOGIN", "")

    # The shell the sign-in page renders in. A reader following the link
    # from a public page in Spanish used to land in the admin dashboard,
    # in English, with none of the site they came from around it. That is
    # right for a back office and wrong for a front door, so a product with
    # a public shell names it here.
    #
    # Empty means the admin shell, which is what a product that is only a
    # back office has and what every existing product got before this
    # existed.
    login_layout = os.getenv("AUTH_LOGIN_LAYOUT", "").strip()

    password_confirm = os.getenv("AUTH_PASSWORD_CONFIRM", "")
    breach_check = os.getenv("AUTH_PASSWORD_BREACH_CHECK", "")
    remember_days = _whole(os.getenv("AUTH_REMEMBER_DAYS"), DEFAULT_REMEMBER_DAYS)
    logout_get = os.getenv("AUTH_LOGOUT_GET", "")
    self_deletion = os.getenv("AUTH_SELF_DELETION", "")
    require_verified = os.getenv("AUTH_REQUIRE_VERIFIED_EMAIL", "")

    app.config.update(
        {
            # "Log in" (or "Log out") in the public header. A site with no
            # members area, where staff reach the panel by typing the URL,
            # sets this to false.
            "AUTH_NAV_LOGIN": nav_login.strip().lower() not in ("0", "false", "no"),
            # A quiet login link in the footer, for sites without one in the
            # nav. Off unless the product asks for it.
            "AUTH_FOOTER_LOGIN": footer_login.strip().lower() in ("1", "true", "yes"),
            "AUTH_LOGIN_LAYOUT": login_layout or None,
            # The login throttle (see throttle.py for why these numbers).
            # Failed logins allowed from one address against one account,
            # checked before the password is verified.
            "AUTH_LOGIN_MAX_ATTEMPTS": _whole(os.getenv("AUTH_LOGIN_MAX_ATTEMPTS"), 10),
            # Failed logins allowed against one account from every address
            # together. Never refuses the right password.
            "AUTH_LOGIN_MAX_ACCOUNT_ATTEMPTS": _whole(
                os.getenv("AUTH_LOGIN_MAX_ACCOUNT_ATTEMPTS"), 50
            ),
            # Failed logins allowed from one address against every account
            # together, for one address spraying many accounts. Far above
            # what the people behind a campus NAT mistype.
            "AUTH_LOGIN_MAX_ADDRESS_ATTEMPTS": _whole(
                os.getenv("AUTH_LOGIN_MAX_ADDRESS_ATTEMPTS"), 200
            ),
            # The window all three are counted over, in seconds.
            "AUTH_LOGIN_WINDOW_SECONDS": _whole(
                os.getenv("AUTH_LOGIN_WINDOW_SECONDS"), 900
            ),
            # The password policy (see passwords.py). The shortest password
            # any form or command accepts when one is set, between the floor
            # and the longest password accepted.
            "AUTH_PASSWORD_MIN_LENGTH": _password_min_length(
                os.getenv("AUTH_PASSWORD_MIN_LENGTH")
            ),
            # Whether a form that sets a password asks for it twice. Off
            # unless the product asks for it.
            "AUTH_PASSWORD_CONFIRM": password_confirm.strip().lower()
            in ("1", "true", "yes"),
            # Whether a password found in a known breach is refused, asking
            # Have I Been Pwned's range API with k-anonymity (passwords.py).
            # Off unless the product asks for it: it is a request to a third
            # party every time a password is set.
            "AUTH_PASSWORD_BREACH_CHECK": _tristate(breach_check) is True,
            "AUTH_PASSWORD_BREACH_URL": (
                os.getenv("AUTH_PASSWORD_BREACH_URL", "").strip() or BREACH_URL
            ),
            "AUTH_PASSWORD_BREACH_TIMEOUT": _seconds(
                os.getenv("AUTH_PASSWORD_BREACH_TIMEOUT"), BREACH_TIMEOUT
            ),
            # Seconds a sign-in counts as recent for what asks for one
            # (linking a provider account, setting a first password; see
            # reauth.py). After that, the account proves who it is again.
            "AUTH_REAUTH_SECONDS": _whole(
                os.getenv("AUTH_REAUTH_SECONDS"), DEFAULT_REAUTH_SECONDS
            )
            or DEFAULT_REAUTH_SECONDS,
            # Whether an account whose address nobody confirmed is kept out
            # (models.email_verification_required). None, the default, keeps
            # it out exactly when a feature that confirms addresses is
            # installed.
            "AUTH_REQUIRE_VERIFIED_EMAIL": _tristate(require_verified),
            # Days a "Remember me" cookie keeps a browser signed in. 0 takes
            # the box off the login form and never sets the cookie.
            # init_feature sets the cookie's life from it (remember_for).
            "AUTH_REMEMBER_DAYS": remember_days,
            # Whether a plain GET of /logout still signs out, as it always
            # did, for the links that are not forms yet (a shell's menu
            # entry, another feature's). Off, the GET shows a page with a
            # button that signs out by POST, so a link or an image on
            # another site cannot sign anyone out. On for one minor; auth
            # 2.0 turns it off.
            "AUTH_LOGOUT_GET": _tristate(logout_get) is not False,
            # Whether a person may delete their own account from My account.
            # On unless the product turns it off (accounts an institution
            # hands out and takes back), and then an administrator deletes it.
            "AUTH_SELF_DELETION": _tristate(self_deletion) is not False,
        }
    )


def remember_for(app) -> None:
    """Flask-Login's REMEMBER_COOKIE_DURATION, from AUTH_REMEMBER_DAYS.

    Flask-Login's own default was a year, and nothing ended it. A product
    that sets 0 takes the box off the login form, and the duration is then
    a day, never that year.

    Called from init_feature, not inject_config. A framework that reads
    [tool.splent.config_schema] resolves AUTH_REMEMBER_DAYS right after
    inject_config, and the product's value beats a docker/.env merged before
    the product changed it. Read from the environment, the cookie could
    outlive the days the product set.
    """
    days = app.config.get("AUTH_REMEMBER_DAYS", DEFAULT_REMEMBER_DAYS)
    app.config["REMEMBER_COOKIE_DURATION"] = timedelta(days=days or 1)


def _tristate(value) -> bool | None:
    """True or False when the environment says so, None when it says
    nothing (or nothing auth can read, which keeps the default)."""
    text = str(value or "").strip().lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off"):
        return False
    return None


def _password_min_length(value) -> int:
    """The configured minimum, brought between the floor and MAX_LENGTH.

    A product asking for less than the floor, or for more than the longest
    password accepted (no password could then be set), is told so in the
    log rather than refused at startup, and gets the floor or MAX_LENGTH.
    """
    length = _whole(value, MIN_LENGTH_FLOOR)
    if length < MIN_LENGTH_FLOOR:
        logger.warning(
            "AUTH_PASSWORD_MIN_LENGTH=%s is below %s, the least auth accepts; "
            "using %s.",
            length,
            MIN_LENGTH_FLOOR,
            MIN_LENGTH_FLOOR,
        )
        return MIN_LENGTH_FLOOR
    if length > MAX_LENGTH:
        logger.warning(
            "AUTH_PASSWORD_MIN_LENGTH=%s is above %s, the longest password "
            "auth accepts; using %s.",
            length,
            MAX_LENGTH,
            MAX_LENGTH,
        )
        return MAX_LENGTH
    return length


def _seconds(value, default: float) -> float:
    """A positive number of seconds from the environment, or the default."""
    try:
        number = float(str(value).strip())
    except (TypeError, ValueError):
        return default
    return number if number > 0 else default


def _whole(value, default: int) -> int:
    """A whole number from the environment, or the default when it is unset,
    blank or not a number. A typo in a .env must not stop the app starting
    or take the throttle away, so it falls back to the safe default."""
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return number if number >= 0 else default
