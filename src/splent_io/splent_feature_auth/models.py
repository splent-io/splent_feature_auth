import unicodedata
from datetime import datetime, timezone

from flask import current_app, has_app_context
from flask_login import UserMixin
import pytz
from sqlalchemy import and_, event
from sqlalchemy.dialects import mysql
from sqlalchemy.ext.hybrid import hybrid_property
from sqlalchemy.orm import validates
from splent_framework.db import db
from splent_framework.services.service_locator import get_all_services
from werkzeug.security import generate_password_hash, check_password_hash


# The shared authorization vocabulary, in order of privilege. role_required()
# gates compare against these names, so a product adds a role by using it in
# a gate and here, never in a migration.
ROLES = ("admin", "staff", "user")

# The service a feature that confirms addresses registers (see services.py,
# where the contract is described). Here because whether an unconfirmed
# account may sign in is a question the model answers.
EMAIL_CONFIRMATION_SERVICE = "ConfirmemailService"


def utcnow() -> datetime:
    """Now, in UTC, without the zone, the way every DateTime column here
    stores it."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def canonical_email(value) -> str | None:
    """The form of an address every lookup compares, exactly.

    NFKC folds the compatibility spellings (full-width letters, ligatures)
    into the plain ones and casefold folds case, the way Unicode defines a
    caseless match, NFKC again after it. Accents are kept: "üser@" is not
    "user@", so an address that only looks like another never reaches its
    account. The database used to decide this with its collation, which
    ignores accents and width, so a reset link asked for one spelling went
    to that spelling while opening the account of another.

    None for no address (an account opened through a provider that gave
    none).
    """
    if value is None:
        return None
    text = unicodedata.normalize("NFKC", str(value)).strip()
    if not text:
        return None
    return unicodedata.normalize("NFKC", text.casefold())


def email_verification_required(app=None) -> bool:
    """Whether an account whose address nobody confirmed may not sign in.

    AUTH_REQUIRE_VERIFIED_EMAIL decides when the product sets it. Unset, the
    answer is whether a feature that confirms addresses is installed, which
    is what auth always did: with one, a new account waits for its link;
    without one, nothing could ever confirm it, so it opens at once.
    """
    if app is None:
        if not has_app_context():
            return False
        app = current_app
    setting = app.config.get("AUTH_REQUIRE_VERIFIED_EMAIL")
    if isinstance(setting, bool):
        return setting
    return EMAIL_CONFIRMATION_SERVICE in get_all_services(app)


# utf8mb4_bin on MariaDB and MySQL, so the unique index and every lookup
# compare the canonical form byte for byte, whatever collation the table
# was created with. SQLite, which the unit tests use, compares bytes anyway.
CanonicalEmailType = db.String(256).with_variant(
    mysql.VARCHAR(256, charset="utf8mb4", collation="utf8mb4_bin"), "mysql", "mariadb"
)


class User(db.Model, UserMixin):
    """An account.

    Whether it may sign in is two separate facts, never one flag:

    ``disabled_at``
        When an administrator switched the account off, or None. Only an
        administrator (or the terminal) sets and clears it, and confirming
        an address never does.
    ``email_verified_at``
        When the owner proved the address is theirs (a confirmation link, a
        reset link that reached it, a provider that vouches for it), or
        None when nobody knows. An account a person or a program creates
        directly is taken as vouched for; the public sign-up and the
        provider sign-ins create theirs unverified (services.create_user).

    ``active`` is what sign-in reads: not switched off, and verified unless
    the product signs in unverified accounts (email_verification_required).
    It stays writable for the code written when it was a column: True opens
    the account (switched on, and verified if it was not), False switches it
    off. New code calls enable(), disable() and mark_email_verified().

    ``session_version`` is part of the id every session and remember-me
    cookie carries (get_id), so raising it ends them all. A new password, a
    new address and switching the account off raise it.
    """

    # A unique index, named as auth0004_account_state creates it. Created
    # after the table, so a second account with the same address is refused
    # by the email key first and the refusal names the column people typed.
    __table_args__ = (
        db.Index("uq_user_email_canonical", "email_canonical", unique=True),
    )

    id = db.Column(db.Integer, primary_key=True)

    email = db.Column(db.String(256), unique=True, nullable=True)
    # Kept in step with email by _canonicalise_email, whoever writes it: a
    # form, the admin panel's generic CRUD, the terminal. A row written past
    # the model (an INSERT by hand, an import) has to compute it too, or no
    # lookup finds the account.
    email_canonical = db.Column(CanonicalEmailType, nullable=True)
    # An address the owner asked to move to, waiting for its confirmation
    # link. The account keeps signing in with email until it is followed.
    pending_email = db.Column(db.String(256), nullable=True)
    password = db.Column(db.String(256), nullable=False)
    created_at = db.Column(
        db.DateTime, nullable=False, default=lambda: datetime.now(pytz.utc)
    )
    email_verified_at = db.Column(db.DateTime, nullable=True)
    disabled_at = db.Column(db.DateTime, nullable=True)
    last_login_at = db.Column(db.DateTime, nullable=True)
    password_changed_at = db.Column(db.DateTime, nullable=True)
    session_version = db.Column(
        db.Integer, nullable=False, default=1, server_default="1"
    )
    # Shared authorization vocabulary consumed by role_required(). Least
    # privilege by default. The migration that adds it gives pre-existing rows
    # the role in AUTH_MIGRATION_LEGACY_ROLE (see auth0002_role).
    role = db.Column(
        db.String(32), default="user", server_default="user", nullable=False
    )

    def __init__(self, **kwargs):
        # A program or a person creating the account directly vouches for
        # the address, as when active defaulted to True. The flows where a
        # stranger types it (create_user) say otherwise explicitly.
        if "email_verified_at" not in kwargs and "active" not in kwargs:
            kwargs["email_verified_at"] = utcnow()
        password = kwargs.pop("password", None)
        super().__init__(**kwargs)
        if password is not None:
            self.set_password(password)

    def __repr__(self):
        return f"<User {self.email}>"

    @validates("email")
    def _canonicalise_email(self, _key, value):
        self.email_canonical = canonical_email(value)
        return value

    # ── May it sign in ───────────────────────────────────────────────────

    @hybrid_property
    def active(self) -> bool:
        if self.disabled_at is not None:
            return False
        return self.email_verified_at is not None or not email_verification_required()

    @active.setter
    def active(self, value) -> None:
        if value:
            self.enable()
            if self.email_verified_at is None:
                self.email_verified_at = utcnow()
        else:
            self.disable()

    @active.expression
    def active(cls):
        if email_verification_required():
            return and_(cls.disabled_at.is_(None), cls.email_verified_at.isnot(None))
        return cls.disabled_at.is_(None)

    @property
    def is_email_verified(self) -> bool:
        return self.email_verified_at is not None

    @property
    def is_disabled(self) -> bool:
        return self.disabled_at is not None

    @property
    def awaiting_email_verification(self) -> bool:
        """Switched on, and kept out only because nobody confirmed the
        address."""
        return (
            self.disabled_at is None
            and self.email_verified_at is None
            and email_verification_required()
        )

    def enable(self) -> None:
        self.disabled_at = None

    def disable(self) -> None:
        """Switch the account off. Its sessions end, and switching it on
        again does not bring them back (_switching_off_ends_sessions)."""
        if self.disabled_at is None:
            self.disabled_at = utcnow()

    def mark_email_verified(self) -> None:
        if self.email_verified_at is None:
            self.email_verified_at = utcnow()

    def revoke_sessions(self) -> None:
        """End every session and remember-me cookie of the account."""
        self.session_version = (self.session_version or 1) + 1

    def has_role(self, *roles) -> bool:
        return self.role in roles

    def get_id(self) -> str:
        """What Flask-Login keeps in the session and the remember-me cookie:
        the id and the session version, so raising the version ends them
        (see load_user in __init__.py)."""
        return f"{self.id}:{self.session_version or 1}"

    def set_password(self, password):
        """Store a new password.

        Changing one (the account already had a password) ends every other
        session and remember-me cookie of the account, whoever changes it: a
        reset link, My account, the accounts screen, the terminal.
        """
        changing = bool(self.password)
        self.password = generate_password_hash(password)
        self.password_changed_at = utcnow()
        if changing:
            self.revoke_sessions()

    def check_password(self, password):
        # A row written past this model (an INSERT by hand, an import, an
        # old panel that stored the clear text) holds something that is not
        # a hash. werkzeug raises on that, which turned the login page into a
        # 500 for exactly the accounts an admin had just created. A password
        # that cannot be checked is simply wrong.
        try:
            return check_password_hash(self.password or "", password)
        except (ValueError, TypeError):
            return False

    def temp_folder(self) -> str:
        import os
        from splent_framework.configuration.configuration import uploads_folder_name

        return os.path.join(uploads_folder_name(), "temp", str(self.id))


@event.listens_for(User.disabled_at, "set", active_history=True)
def _switching_off_ends_sessions(target, value, oldvalue, _initiator):
    """However disabled_at is written (disable(), the admin panel's generic
    CRUD, the terminal), switching an account off ends its sessions, so
    switching it on again does not bring them back. An account created
    switched off (no old value) has no session to end."""
    if value is not None and oldvalue is None:
        target.revoke_sessions()


@event.listens_for(User, "before_insert")
@event.listens_for(User, "before_update")
def _canonical_follows_the_address(_mapper, _connection, target):
    """The canonical address is always computed from the address at write
    time, so a form that also posts email_canonical (the generic CRUD lists
    every column) cannot leave it pointing at another address."""
    target.email_canonical = canonical_email(target.email)


class ThrottleFailure(db.Model):
    """One failed login, counted by the shared throttle (see throttle.py).

    A row per failure rather than a counter per caller: every worker only
    ever INSERTs, so two workers recording at the same moment cannot lose
    each other's count the way a read, add one, write back would.

    ``bucket`` is a keyed digest of what the failure is counted against (an
    address and an account, or an account alone), never the address or the
    e-mail themselves. ``expires_at`` is when the failure leaves its window,
    in whole seconds since the epoch, rounded down so a failure never counts
    for longer than the window. One index answers both questions the table
    is ever asked: how many live failures a bucket holds, and which rows
    nobody needs any more.
    """

    __tablename__ = "auth_throttle_failure"
    __table_args__ = (
        db.Index("ix_auth_throttle_failure_bucket_expires", "bucket", "expires_at"),
        db.Index("ix_auth_throttle_failure_expires", "expires_at"),
    )

    # BIGINT, because a flood of failures is exactly what this table is for
    # and an INT id would run out under one. SQLite only numbers an INTEGER
    # primary key by itself, hence the variant for the unit tests.
    id = db.Column(db.BigInteger().with_variant(db.Integer, "sqlite"), primary_key=True)
    bucket = db.Column(db.String(64), nullable=False)
    expires_at = db.Column(db.BigInteger, nullable=False)


class AuthToken(db.Model):
    """A link mailed to an account, good for one use (see tokens.py).

    Only the SHA-256 of the token is kept, so a copy of the table opens
    nothing. ``purpose`` says what the link does (a password reset, an
    address confirmation, an address change), and a token is only ever
    redeemed for its own purpose. ``target`` is the address the link was
    mailed to, so a link stops working when the account's address changes
    under it. ``used_at`` is set once, by the redemption that wins.
    """

    __tablename__ = "auth_token"
    __table_args__ = (
        db.Index("uq_auth_token_hash", "token_hash", unique=True),
        db.Index("ix_auth_token_user_purpose", "user_id", "purpose"),
        db.Index("ix_auth_token_expires", "expires_at"),
    )

    id = db.Column(db.BigInteger().with_variant(db.Integer, "sqlite"), primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id", ondelete="CASCADE", name="fk_auth_token_user_id_user"),
        nullable=False,
    )
    purpose = db.Column(db.String(32), nullable=False)
    token_hash = db.Column(db.String(64), nullable=False)
    target = db.Column(db.String(256), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    expires_at = db.Column(db.DateTime, nullable=False)
    used_at = db.Column(db.DateTime, nullable=True)

    @property
    def is_used(self) -> bool:
        return self.used_at is not None

    def is_expired(self, now: datetime | None = None) -> bool:
        return self.expires_at <= (now or utcnow())
