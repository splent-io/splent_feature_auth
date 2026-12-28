"""Links mailed to an account that work once: reset a password, confirm an
address, move to a new one.

A token is 32 random bytes, sent in the link and never stored: the table
(models.AuthToken) keeps its SHA-256, the account, what it is for, the
address it was mailed to, when it expires and when it was used. So a copy of
the database, a log of it or a backup opens nothing.

ONE USE, EVEN AT ONCE. redeem() marks the token used with a single
``UPDATE ... WHERE used_at IS NULL AND expires_at > now``. Two requests with
the same link (a double click, a mail scanner and its owner) both send it,
and the database lets one of them change the row: the other's UPDATE waits
for the first transaction and then finds nothing to change. Whatever the
link does (set the password, confirm the address) the caller does in that
same transaction, before committing, so the token is spent exactly when the
change is made, never one without the other. Redeeming also spends every
other unused token of the account for the same purpose, so an older reset
link in the mailbox dies with the one that was followed.

NO CRON. Every issue() removes a bounded batch of expired tokens, the way
the login throttle cleans its table, and ``splent feature:auth
purge-tokens`` removes them all. An expired or used token says why when it
is looked up (lookup), until it is purged, so the page a stale link lands on
can say "already used" or "expired".
"""

from __future__ import annotations

import hashlib
import secrets
from datetime import timedelta

from sqlalchemy import delete, select, update

from splent_framework.db import db
from splent_framework.middleware import middleware
from splent_io.splent_feature_auth.models import AuthToken, utcnow

#: What a token is for. A token is only ever redeemed for its own purpose.
PASSWORD_RESET = "password-reset"
EMAIL_CONFIRM = "email-confirm"
EMAIL_CHANGE = "email-change"

#: Random bytes in a token. 32, so guessing one is out of the question.
TOKEN_BYTES = 32
#: Expired tokens removed by one issue(), so a request never pays for a
#: backlog.
PURGE_BATCH = 200


def digest(raw: str) -> str:
    """The SHA-256 of a token, as stored."""
    return hashlib.sha256(str(raw or "").encode("utf-8")).hexdigest()


class OneTimeTokenService:
    """Issue, look up and redeem one-time tokens. See the module docstring."""

    def __init__(self, session=None):
        self._session = session

    @property
    def session(self):
        return self._session or db.session

    def issue(
        self,
        user,
        purpose: str,
        max_age: int,
        target: str | None = None,
        commit: bool = True,
    ) -> str:
        """A new token for ``user``, good for ``max_age`` seconds. Returns
        the token itself, for the link; only its digest is stored."""
        if not purpose:
            raise ValueError("A token needs a purpose.")
        raw = secrets.token_urlsafe(TOKEN_BYTES)
        now = utcnow()
        self.purge(now, limit=PURGE_BATCH)
        self.session.add(
            AuthToken(
                user_id=user.id,
                purpose=purpose,
                token_hash=digest(raw),
                target=target,
                created_at=now,
                expires_at=now + timedelta(seconds=max(int(max_age), 1)),
            )
        )
        if commit:
            self.session.commit()
        else:
            self.session.flush()
        return raw

    def lookup(self, raw: str, purpose: str) -> AuthToken | None:
        """The stored token for ``raw`` and ``purpose``, used or expired or
        not, so a page can tell which; None when there is no such token."""
        if not raw:
            return None
        return self.session.execute(
            select(AuthToken)
            .where(AuthToken.token_hash == digest(raw), AuthToken.purpose == purpose)
            .execution_options(populate_existing=True)
        ).scalar_one_or_none()

    def find(self, raw: str, purpose: str) -> AuthToken | None:
        """The token, when it can still be redeemed."""
        token = self.lookup(raw, purpose)
        if token is None or token.is_used or token.is_expired():
            return None
        return token

    def redeem(self, raw: str, purpose: str) -> AuthToken | None:
        """Spend the token, or None when it cannot be (unknown, used,
        expired, another purpose, or spent by a concurrent request).

        Does not commit: the caller makes the change the link stands for in
        the same transaction and commits, or rolls back and the token is
        still good.
        """
        if not raw:
            return None
        now = utcnow()
        hashed = digest(raw)
        spent = self.session.execute(
            update(AuthToken)
            .where(
                AuthToken.token_hash == hashed,
                AuthToken.purpose == purpose,
                AuthToken.used_at.is_(None),
                AuthToken.expires_at > now,
            )
            .values(used_at=now)
            .execution_options(synchronize_session=False)
        )
        if spent.rowcount != 1:
            return None
        token = self.session.execute(
            select(AuthToken)
            .where(AuthToken.token_hash == hashed)
            .execution_options(populate_existing=True)
        ).scalar_one()
        self.revoke(token.user_id, purpose, now=now)
        return token

    def revoke(self, user_id: int, purpose: str, now=None) -> int:
        """Spend every unused token of the account for ``purpose`` (a new
        password makes the reset links in the mailbox useless). Does not
        commit. Returns how many."""
        result = self.session.execute(
            update(AuthToken)
            .where(
                AuthToken.user_id == user_id,
                AuthToken.purpose == purpose,
                AuthToken.used_at.is_(None),
            )
            .values(used_at=now or utcnow())
            .execution_options(synchronize_session=False)
        )
        return result.rowcount or 0

    def last_issued_at(self, user_id: int, purpose: str):
        """When the account was last sent a token for ``purpose``, or None,
        so a resend can wait a little between two."""
        return self.session.execute(
            select(AuthToken.created_at)
            .where(AuthToken.user_id == user_id, AuthToken.purpose == purpose)
            .order_by(AuthToken.created_at.desc())
            .limit(1)
        ).scalar_one_or_none()

    def purge(self, now=None, limit: int | None = None) -> int:
        """Remove expired tokens, at most ``limit`` of them. Picks them by a
        plain read and deletes them by primary key, so two workers purging
        at once lock only the rows they delete. Does not commit."""
        query = select(AuthToken.id).where(AuthToken.expires_at <= (now or utcnow()))
        if limit:
            query = query.limit(limit)
        ids = [row[0] for row in self.session.execute(query)]
        if not ids:
            return 0
        self.session.execute(
            delete(AuthToken)
            .where(AuthToken.id.in_(ids))
            .execution_options(synchronize_session=False)
        )
        return len(ids)


# ── A page that holds a token ────────────────────────────────────────────────
#
# The page a mailed link opens carries its token in the address, and the page
# that shows a new API token carries one in its body. Either reaches anyone
# the page talks to: the Referer of every image, stylesheet and link on it,
# a cache that keeps a copy, a script of another site that reads the address
# or the page. A feature puts @token_page on such a screen, or calls
# keep_token_private itself when only some answers carry a token.

#: The scripts a page that holds a token may run: its own site's, inline or
#: not, and none of another site's.
TOKEN_PAGE_SCRIPTS = "script-src 'self' 'unsafe-inline'"


def keep_token_private(response):
    """Make ``response`` send its token nowhere else, and return it.

    ``Referrer-Policy: no-referrer``, so nothing it loads or links to learns
    its address; ``Cache-Control: no-store``, so no browser or proxy keeps a
    copy; and a Content-Security-Policy that runs no script of another
    site. A browser obeys every policy it is sent, so the product's own
    (SPLENT_CONTENT_SECURITY_POLICY) goes out beside it, unless the product
    only reports it, in which case the framework still sends it as a report.
    """
    from flask import current_app

    from splent_framework.managers.security_headers_manager import flag, setting

    headers = response.headers
    headers["Referrer-Policy"] = "no-referrer"
    headers["Cache-Control"] = "no-store"
    headers["Pragma"] = "no-cache"
    product = str(setting(current_app, "SPLENT_CONTENT_SECURITY_POLICY") or "")
    if (
        product.strip()
        and product.strip().lower() not in ("off", "none", "false", "0")
        and not flag(current_app, "SPLENT_CSP_REPORT_ONLY", False)
        and "Content-Security-Policy" not in headers
    ):
        headers.add("Content-Security-Policy", product.strip())
    headers.add("Content-Security-Policy", TOKEN_PAGE_SCRIPTS)
    return response


@middleware
def token_page(call_next):
    """The screen of an address that carries a token: whatever it answers, an
    error page included, goes through :func:`keep_token_private`. Above the
    screen's other checks, so their answers do too."""
    return keep_token_private(call_next())
