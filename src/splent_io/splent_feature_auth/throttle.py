"""Throttle for failed logins, shared by every worker of a product.

Anything that accepts a password is a place to guess one, so every such
place counts failures and refuses a caller who has made too many. The HTML
login form (``routes.login``) uses the throttles defined at the bottom of
this module, and apikeys builds its own for POST /api/v1/auth/tokens on the
same machinery.

ONE COUNT FOR THE WHOLE PRODUCT. The counters used to live in each process.
Behind gunicorn with seventeen workers every worker kept its own, so a
guesser's attempts were spread across seventeen budgets and almost none of
them was ever refused. The failures now live in the product's database
(table ``auth_throttle_failure``, migration auth0003), which every worker of
every container already shares. Every SPLENT product has one, so this needs
no Redis and no configuration.

COUNTING UNDER CONCURRENT WORKERS. A failure is one INSERT of its own row,
never a read, add one, write back of a counter, so two workers recording at
the same instant cannot lose each other's failure and the count is exact.
What is not atomic is check then act. A worker reads the count, verifies the
password, then records the failure. Workers that check the same bucket at
the same moment can all pass and all record, so a bucket can end a burst
holding a few more failures than its budget. That overshoot is bounded by
how many requests for the same bucket are in flight at once (each of them
has also paid for a password check), every one of them is still recorded,
and the next attempt is refused. Closing it would take a row lock held
across the password check, which serialises logins and invites deadlocks
for no real gain, so this module does not.

NOTHING THE CALLER SENT IS STORED. A bucket is an HMAC-SHA256 of what it
counts against, keyed by the product's SECRET_KEY. A plain digest of an IPv4
address is reversed by trying every address there is; a keyed one tells
somebody holding a dump of the table nothing about who failed to log in.

NO CRON. Each row carries the moment it leaves its window, and every write
removes a bounded batch of rows whose moment has passed, through the index on
that column. The rows are picked by a plain read and deleted by primary key,
so two workers cleaning at once lock only the rows they delete and never the
gaps around them, which is what would let InnoDB deadlock them against each
other's INSERTs. Clearing a bucket after a success works the same way.
Cleaning is best effort, and if it fails the next write tries again.

NEVER A 500. A product that runs this code before its migration (an image
deployed before db:upgrade ran, or a product nobody has migrated yet) has no
table. Every database error makes the throttle count in the process instead,
exactly as it used to, with a warning in the log, and it moves back to the
database as soon as the table answers. The warning names db:upgrade only
when the table is really missing, and it is given again if the database
fails once more after having answered.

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

The address is ``request.remote_addr``. Behind a reverse proxy that is the
proxy itself unless the product sets SPLENT_TRUSTED_PROXIES, which makes the
framework install Werkzeug's ProxyFix. Nothing here reads X-Forwarded-For.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import math
import threading
import time
import unicodedata
from collections import OrderedDict

import sqlalchemy as sa
from flask import current_app, has_app_context
from sqlalchemy.exc import SQLAlchemyError

from splent_io.splent_feature_auth.models import ThrottleFailure, User, canonical_email

logger = logging.getLogger(__name__)

#: Hard ceiling on how many buckets the per process fallback keeps. Reached
#: only under an attack while the database is unavailable. Each entry is a
#: 32 character key and a short list of floats, so the whole store is bounded
#: to a few megabytes whatever arrives.
DEFAULT_MAX_KEYS = 10_000

#: Most expired rows one write removes. A flood leaves many rows behind, and
#: the request that happens to arrive after it should not pay for all of them.
#: A steady trickle of writes clears any backlog within a window.
PURGE_BATCH = 200

#: Length of a bucket key. A truncated sha256, so the key is the same size for
#: every caller and none of it is text the caller chose.
_KEY_LENGTH = 32

#: Whether this process has said it is counting on its own and the database
#: has not answered since. Set by a fallback, cleared by the next call the
#: database answers, so a later fallback is reported again.
_fallback_warned = False
_fallback_lock = threading.Lock()

#: Server error codes and messages that mean the table is not there: MariaDB
#: and MySQL say 1146, SQLite says "no such table".
_MISSING_TABLE_CODES = (1146,)
_MISSING_TABLE_TEXT = ("no such table", "doesn't exist", "does not exist")


def bucket_key(*parts: str) -> str:
    """A fixed length bucket key built from caller supplied values.

    The parts are never stored, only their digest, so the memory one caller can
    make this module allocate does not depend on what they send. Values are
    joined with a separator that cannot appear in the digest of another
    combination, so (a, bc) and (ab, c) are different buckets.
    """
    joined = "\x00".join(str(part or "") for part in parts)
    return hashlib.sha256(joined.encode("utf-8", "replace")).hexdigest()[:_KEY_LENGTH]


def _detail(error: Exception) -> str:
    return (str(getattr(error, "orig", None) or error).splitlines() or [""])[0][:200]


def is_missing_table(error: Exception) -> bool:
    """Whether a database error says the throttle's table is not there."""
    original = getattr(error, "orig", None) or error
    args = getattr(original, "args", ()) or ()
    if args and args[0] in _MISSING_TABLE_CODES:
        return True
    text = str(original).lower()
    return any(phrase in text for phrase in _MISSING_TABLE_TEXT)


def _warn_fallback(error: Exception) -> None:
    """Say that the shared count is unavailable, once until it answers again."""
    global _fallback_warned
    with _fallback_lock:
        if _fallback_warned:
            return
        _fallback_warned = True
    if is_missing_table(error):
        logger.warning(
            "The login throttle cannot find the %s table (%s), so each worker "
            "counts failed logins on its own until it exists. Run splent "
            "db:upgrade.",
            ThrottleFailure.__tablename__,
            _detail(error),
        )
    else:
        logger.warning(
            "The login throttle could not reach the %s table (%s), so this "
            "worker counts failed logins on its own until the database "
            "answers again.",
            ThrottleFailure.__tablename__,
            _detail(error),
        )


def _database_answered() -> None:
    """The database answered, so the next fallback is worth reporting."""
    global _fallback_warned
    if not _fallback_warned:
        return
    with _fallback_lock:
        _fallback_warned = False
    logger.info(
        "The login throttle counts in the %s table again.",
        ThrottleFailure.__tablename__,
    )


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


# ── The per process counter, used while the database cannot be ───────────────


class SlidingWindowThrottle:
    """Sliding window counter of recent failures, kept in this process.

    The fallback for when the shared table is not there. The store is an
    ``OrderedDict`` used as an LRU: every touch moves a key to the end, so
    evicting from the front drops the coldest bucket, which is the one whose
    failures are closest to falling out of the window anyway. Expired buckets
    are swept on every write and the store has a hard ceiling, because it is
    the only thing an unauthenticated caller can make this process allocate.
    """

    def __init__(
        self,
        max_attempts: int = 5,
        window_seconds: int = 300,
        max_keys: int = DEFAULT_MAX_KEYS,
    ):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self._failures: OrderedDict[str, list[float]] = OrderedDict()
        self._lock = threading.Lock()

    # ── Internals, all called with the lock held ──────────────────────

    def _recent(self, key: str, now: float) -> list[float]:
        cutoff = now - self.window_seconds
        recent = [at for at in self._failures.get(key, []) if at > cutoff]
        if recent:
            self._failures[key] = recent
            self._failures.move_to_end(key)
        else:
            self._failures.pop(key, None)
        return recent

    def _sweep(self, now: float) -> None:
        """Drop every bucket whose failures have all fallen out of the window.

        Runs on each recorded failure rather than on a timer. The only thing
        that grows the store is a failure, so the only moment it can need
        shrinking is when one is recorded.
        """
        cutoff = now - self.window_seconds
        dead = [
            key
            for key, stamps in self._failures.items()
            if not stamps or stamps[-1] <= cutoff
        ]
        for key in dead:
            del self._failures[key]

    def _evict_to_ceiling(self) -> None:
        """Keep the store under its ceiling, coldest bucket first."""
        while len(self._failures) > self.max_keys:
            self._failures.popitem(last=False)

    # ── The operations ────────────────────────────────────────────────

    def retry_after(self, key: str, now: float | None = None) -> int:
        """Seconds the caller must wait, or 0 when the call is allowed."""
        now = time.monotonic() if now is None else now
        with self._lock:
            recent = self._recent(key, now)
            if len(recent) < self.max_attempts:
                return 0
            # A slot frees when enough failures have left the window to bring
            # the count back under the budget. That failure is not later than
            # now, so the wait, the window less the time since, rounded up, is
            # never longer than the window. Truncated and then pushed a second
            # further, a whole number of seconds came out a second too long:
            # the window and one more for a caller refused at the instant of
            # its last failure.
            freeing = recent[len(recent) - self.max_attempts]
            return max(1, math.ceil(self.window_seconds - (now - freeing)))

    def record_failure(self, key: str, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        with self._lock:
            self._sweep(now)
            recent = self._recent(key, now)
            recent.append(now)
            self._failures[key] = recent
            self._failures.move_to_end(key)
            self._evict_to_ceiling()

    def clear(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)

    def reset(self) -> None:
        """Forget every counter. Used by tests."""
        with self._lock:
            self._failures.clear()

    def size(self) -> int:
        """How many buckets are held. Read by the tests that bound this."""
        with self._lock:
            return len(self._failures)


# ── The shared count, in the product's database ──────────────────────────────


class DatabaseThrottleStore:
    """Failures as rows of ``auth_throttle_failure``, one row per failure.

    Every method opens its own short transaction on ``engine`` and commits it
    before returning, so the throttle never touches the request's ORM session
    and never leaves it holding a half finished transaction.
    """

    def __init__(self, engine, secret):
        self.engine = engine
        if isinstance(secret, bytes):
            self._secret = secret
        else:
            self._secret = str(secret or "").encode("utf-8")
        self.table = ThrottleFailure.__table__

    def digest(self, namespace: str, key: str) -> str:
        """The bucket a key is counted in, as stored. Keyed by the secret."""
        message = f"{namespace}\x00{key}".encode("utf-8", "replace")
        return hmac.new(self._secret, message, hashlib.sha256).hexdigest()

    def live_expiries(self, bucket: str, now: float, limit: int) -> list[int]:
        """When the newest ``limit`` live failures of a bucket expire, newest
        first. One indexed range read, never more than ``limit`` rows."""
        table = self.table
        query = (
            sa.select(table.c.expires_at)
            .where(table.c.bucket == bucket, table.c.expires_at > math.floor(now))
            .order_by(table.c.expires_at.desc())
            .limit(limit)
        )
        with self.engine.connect() as connection:
            return [row[0] for row in connection.execute(query)]

    def add(self, bucket: str, expires_at: int, now: float) -> None:
        with self.engine.begin() as connection:
            connection.execute(
                self.table.insert().values(bucket=bucket, expires_at=expires_at)
            )
        self.purge_expired(now)

    def clear(self, bucket: str) -> None:
        """Remove every row of a bucket, read first and deleted by primary
        key a batch at a time, for the same reason as purge_expired."""
        table = self.table
        while True:
            with self.engine.begin() as connection:
                ids = (
                    connection.execute(
                        sa.select(table.c.id)
                        .where(table.c.bucket == bucket)
                        .limit(PURGE_BATCH)
                    )
                    .scalars()
                    .all()
                )
                if ids:
                    connection.execute(table.delete().where(table.c.id.in_(ids)))
            if len(ids) < PURGE_BATCH:
                return

    def purge_expired(self, now: float) -> int:
        """Remove up to PURGE_BATCH rows that have left their window.

        Read first, then deleted by primary key. A range DELETE would take
        gap locks on the index, and two workers each holding one while
        inserting into the other's gap is how InnoDB deadlocks.
        """
        table = self.table
        try:
            with self.engine.begin() as connection:
                ids = (
                    connection.execute(
                        sa.select(table.c.id)
                        .where(table.c.expires_at <= math.floor(now))
                        .limit(PURGE_BATCH)
                    )
                    .scalars()
                    .all()
                )
                if ids:
                    connection.execute(table.delete().where(table.c.id.in_(ids)))
        except SQLAlchemyError as error:
            # The failure itself is recorded already. The rows left behind are
            # expired, so they count for nothing, and the next write retries.
            logger.debug("Expired login throttle rows were not removed: %s", error)
            return 0
        return len(ids)


class SharedThrottle:
    """A budget of failures per key and window, shared through the database.

    ``namespace`` keeps throttles with the same key apart. The login form and
    the token endpoint both count against an address and an account, and each
    has a budget of its own. ``store`` is for the unit tests; in a running
    product the store is the current application's database.

    A budget of 0 turns the throttle off.
    """

    def __init__(
        self,
        namespace: str,
        max_attempts: int = 5,
        window_seconds: int = 300,
        max_keys: int = DEFAULT_MAX_KEYS,
        store: DatabaseThrottleStore | None = None,
    ):
        self.namespace = namespace
        self._store = store
        self._memory = SlidingWindowThrottle(max_attempts, window_seconds, max_keys)

    # The budget lives on the per process counter, so a change made by
    # configure_from_app applies to both ways of counting at once.

    @property
    def max_attempts(self) -> int:
        return self._memory.max_attempts

    @max_attempts.setter
    def max_attempts(self, value: int) -> None:
        self._memory.max_attempts = int(value)

    @property
    def window_seconds(self) -> int:
        return self._memory.window_seconds

    @window_seconds.setter
    def window_seconds(self, value: int) -> None:
        self._memory.window_seconds = int(value)

    @property
    def max_keys(self) -> int:
        return self._memory.max_keys

    @max_keys.setter
    def max_keys(self, value: int) -> None:
        self._memory.max_keys = int(value)

    def _database(self) -> DatabaseThrottleStore | None:
        if self._store is not None:
            return self._store
        if not has_app_context():
            return None
        from splent_framework.db import db

        try:
            engine = db.engine
        except Exception as error:  # an app with no database configured
            _warn_fallback(error)
            return None
        return DatabaseThrottleStore(engine, current_app.config.get("SECRET_KEY"))

    # ── The three operations routes use ───────────────────────────────

    def retry_after(self, key: str, now: float | None = None) -> int:
        """Seconds the caller must wait, or 0 when the call is allowed."""
        if self.max_attempts <= 0:
            return 0
        now = time.time() if now is None else now
        store = self._database()
        if store is not None:
            try:
                expiries = store.live_expiries(
                    store.digest(self.namespace, key), now, self.max_attempts
                )
            except SQLAlchemyError as error:
                _warn_fallback(error)
            else:
                _database_answered()
                if len(expiries) < self.max_attempts:
                    return 0
                # The newest ``max_attempts`` failures, newest first. When
                # the last of them expires the bucket is back under budget,
                # however many older ones a burst left behind it. No failure
                # expires later than a window after this worker's now, as
                # record_failure rounds down, unless another worker's clock
                # ran ahead of this one's, so the wait is held to the window.
                wait = math.ceil(expiries[-1] - now)
                return max(1, min(wait, self.window_seconds))
        return self._memory.retry_after(key, now)

    def record_failure(self, key: str, now: float | None = None) -> None:
        if self.max_attempts <= 0:
            return
        now = time.time() if now is None else now
        store = self._database()
        if store is not None:
            # The expiry is in whole seconds, rounded down, so a failure
            # counts for at most the window. Rounded up, it counted for up to
            # a second more, and retry_after, which rounds the wait up too,
            # told a caller refused right after failing to wait the window
            # and a second.
            try:
                store.add(
                    store.digest(self.namespace, key),
                    math.floor(now + self.window_seconds),
                    now,
                )
            except SQLAlchemyError as error:
                _warn_fallback(error)
            else:
                _database_answered()
                return
        self._memory.record_failure(key, now)

    def clear(self, key: str) -> None:
        store = self._database()
        if store is not None:
            try:
                store.clear(store.digest(self.namespace, key))
            except SQLAlchemyError as error:
                if is_missing_table(error):
                    _warn_fallback(error)
                else:
                    # A lock conflict or a dropped connection. The rows it
                    # left leave with their window, and the success that
                    # asked for this is not undone by it.
                    logger.warning(
                        "A login throttle bucket was not cleared (%s). Its "
                        "failures expire with their window.",
                        _detail(error),
                    )
            else:
                _database_answered()
        # Failures counted here while the table was missing go too.
        self._memory.clear(key)

    def reset(self) -> None:
        """Forget what this process counted on its own. Used by tests; the
        rows in the database go with the test database."""
        self._memory.reset()

    def size(self) -> int:
        """How many buckets this process holds on its own."""
        return self._memory.size()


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
    """Apply the product's budget (config.inject_config has already run)."""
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
