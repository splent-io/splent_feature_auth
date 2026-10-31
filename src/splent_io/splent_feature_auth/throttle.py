"""Throttle for failed logins, shared by every worker of a product.

Anything that accepts a password is a place to guess one, so every such
place counts failures and refuses a caller who has made too many. The HTML
login form (``routes.login``) uses the throttles defined at the bottom of
this module, and apikeys builds its own for POST /api/v1/auth/tokens on the
same machinery.

The machinery is the framework's (``splent_framework.ratelimit``): one count
for the whole product, in a table every worker shares, signed digests and
never what the caller sent, no cron, and a fallback to the process while the
table is not there. This feature owns the table (``auth_throttle_failure``,
migration auth0003) and names it to the framework (``configure_from_app``),
so every feature of the product counts in it.

COUNTING UNDER CONCURRENT WORKERS. What is not atomic is check then act. A
worker reads the count, verifies the password, then records the failure.
Workers that check the same bucket at the same moment can all pass and all
record, so a bucket can end a burst holding a few more failures than its
budget. That overshoot is bounded by how many requests for the same bucket
are in flight at once (each of them has also paid for a password check),
every one of them is still recorded, and the next attempt is refused.
Closing it would take a row lock held across the password check, which
serialises logins and invites deadlocks for no real gain.

ONE ACCOUNT, HOWEVER IT IS SPELLED. Login finds an account by its canonical
address (models.canonical_email: NFKC and casefold, compared byte for byte),
so "USER1@example.com" and its full-width spelling log in to
user1@example.com, while "üser1@example.com" is another address. A bucket
keyed on the typed text gave every spelling that reaches the account a fresh
budget. Buckets are keyed on ``account_identity``, the account the typed
address resolves to by that same comparison, and only an address no account
holds is counted as typed (normalised, since nothing can be reached through
it anyway).

NEVER AN ACCOUNT LOCKOUT. No bucket lets a stranger keep the owner of an
account out. The ADDRESS bucket (one source address against one account) is
consulted before the password is verified, because verifying one is the work
worth refusing and it is a budget the guesser spends on themselves. The
ACCOUNT bucket (one account from anywhere) is consulted only after the
credentials have been read and only when they were wrong, so whoever types
the right password gets in however much noise a stranger has made.

SPRAYING. One address trying one password against many accounts never fills
either of those, since each account sees a single failure. The login form has
a third budget for that, the SOURCE bucket (one address against every account
together), consulted before the password like the address bucket. It is set
far above what the people behind a campus or office NAT mistype in a window,
because when it is spent it refuses everyone behind that address, and it is
not cleared by a success, so a sprayer cannot reset it with an account of
their own. The token endpoint of apikeys keeps the two buckets only.
"""

from __future__ import annotations

import unicodedata

from flask import has_app_context
from splent_framework import ratelimit
from splent_framework.ratelimit import (
    DEFAULT_MAX_KEYS,
    SharedThrottle,
    SlidingWindowThrottle,
    bucket_key,
    is_missing_table,
)

from splent_io.splent_feature_auth.models import ThrottleFailure, User, canonical_email

__all__ = [
    "DEFAULT_MAX_KEYS",
    "DatabaseThrottleStore",
    "SharedThrottle",
    "SlidingWindowThrottle",
    "account_identity",
    "bucket_key",
    "configure_from_app",
    "is_missing_table",
    "login_account_throttle",
    "login_address_throttle",
    "login_source_throttle",
]


class DatabaseThrottleStore(ratelimit.DatabaseThrottleStore):
    """The framework's store over this feature's table, under the name and
    the arguments features that count with auth's throttle import."""

    def __init__(self, engine, secret):
        super().__init__(engine, secret, ThrottleFailure.__table__)


# ── Which account a bucket counts against ────────────────────────────────────


def _account_id(email: str):
    """The id of the account the database finds for this address, or None.

    The same comparison login makes (the canonical form, byte for byte), in
    any account state, so every spelling that can reach an account resolves
    to it. None outside an application.
    """
    if not has_app_context() or not email:
        return None
    from splent_framework.db import db

    canonical = canonical_email(email)
    if canonical is None:
        return None
    row = db.session.query(User.id).filter(User.email_canonical == canonical).first()
    return row[0] if row is not None else None


def account_identity(email) -> str:
    """What the buckets of a login attempt count against.

    Pass the address exactly as it is handed to the login lookup. When an
    account answers to it, its id, so every spelling that reaches the
    account (full width, case) shares one budget. Otherwise the typed
    address, NFKC normalised and casefolded. No account can be reached
    through it, so it only needs to keep the obvious respellings of one
    guess together.
    """
    typed = str(email or "")
    account = _account_id(typed)
    if account is not None:
        return f"user:{account}"
    return "typed:" + unicodedata.normalize("NFKC", typed).strip().casefold()


# ── The HTML login form ──────────────────────────────────────────────────────
#
# Defaults, chosen for a campus or an office where hundreds of people share
# one public address behind a NAT.
#
# The address bucket counts one address against ONE ACCOUNT, so the people
# behind a NAT never share a budget unless they share an account, and a lab full
# of students mistyping their own passwords at nine in the morning spends
# nothing of each other's. Ten failures in fifteen minutes is more than a
# person cycling through their usual passwords, caps lock and a keyboard in
# the wrong layout ever needs, and it holds a single guesser to forty
# attempts an hour against an account, where the rehearsal managed thirty in
# five seconds.
#
# The account bucket counts one account from every address together, for the
# guesser who rotates addresses. It is five times the address budget so the
# single guesser is caught by their own budget first, and it never refuses
# the right password, so a stranger cannot use it to keep the owner out.
#
# The source bucket counts one address against every account together, for
# the sprayer who tries one or two passwords on many accounts and so never
# fills either budget above. When it is spent it refuses everyone behind that
# address, so it sits far above a NAT's honest traffic. Two hundred failed
# logins in fifteen minutes is a lab of a hundred people each mistyping twice
# in the same quarter of an hour, and it holds one address to eight hundred
# accounts an hour where nothing held it before.

#: Failed logins allowed from one address against one account per window.
LOGIN_MAX_ATTEMPTS = 10
#: Failed logins allowed against one account from all addresses per window.
LOGIN_MAX_ACCOUNT_ATTEMPTS = 50
#: Failed logins allowed from one address against all accounts per window.
LOGIN_MAX_ADDRESS_ATTEMPTS = 200
#: The window every budget is counted over, in seconds.
LOGIN_WINDOW_SECONDS = 900

#: Checked BEFORE the password is verified.
login_address_throttle = SharedThrottle(
    "auth.login.address", LOGIN_MAX_ATTEMPTS, LOGIN_WINDOW_SECONDS
)
#: Checked only AFTER wrong credentials, so it is never a lockout.
login_account_throttle = SharedThrottle(
    "auth.login.account", LOGIN_MAX_ACCOUNT_ATTEMPTS, LOGIN_WINDOW_SECONDS
)
#: Checked BEFORE the password is verified, and never cleared by a success.
login_source_throttle = SharedThrottle(
    "auth.login.source", LOGIN_MAX_ADDRESS_ATTEMPTS, LOGIN_WINDOW_SECONDS
)


def configure_from_app(app) -> None:
    """Count in this feature's table, and apply the product's budget
    (config.inject_config has already run)."""
    ratelimit.use_table(app, ThrottleFailure.__table__)
    window = app.config.get("AUTH_LOGIN_WINDOW_SECONDS", LOGIN_WINDOW_SECONDS)
    login_address_throttle.max_attempts = app.config.get(
        "AUTH_LOGIN_MAX_ATTEMPTS", LOGIN_MAX_ATTEMPTS
    )
    login_address_throttle.window_seconds = window
    login_account_throttle.max_attempts = app.config.get(
        "AUTH_LOGIN_MAX_ACCOUNT_ATTEMPTS", LOGIN_MAX_ACCOUNT_ATTEMPTS
    )
    login_account_throttle.window_seconds = window
    login_source_throttle.max_attempts = app.config.get(
        "AUTH_LOGIN_MAX_ADDRESS_ATTEMPTS", LOGIN_MAX_ADDRESS_ATTEMPTS
    )
    login_source_throttle.window_seconds = window
