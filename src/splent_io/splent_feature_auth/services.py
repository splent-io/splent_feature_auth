import os
import re
from datetime import timedelta, timezone

from flask import current_app
from flask_login import login_user, current_user
from sqlalchemy.exc import IntegrityError

from splent_io.splent_feature_auth.errors import (
    AccountInUseError,
    EmailConfirmationRequired,
    EmailRequired,
    EmailTaken,
    LastAdministrator,
    PasswordRequired,
    RecentSignInRequired,
    WrongPassword,
    email_taken_by,
)
from splent_io.splent_feature_auth.models import (
    EMAIL_CONFIRMATION_SERVICE,
    LEGACY_PROOFS,
    ORIGIN_LEGACY,
    ORIGIN_LOCAL,
    VERIFIED_BY_ADMIN,
    VERIFIED_BY_LINK,
    VERIFIED_BY_RESET,
    User,
    canonical_email,
    email_verification_required,
    utcnow,
)
from splent_io.splent_feature_auth.repositories import UserRepository
from splent_io.splent_feature_auth.tokens import (
    EMAIL_CHANGE,
    EMAIL_CONFIRM,
    PASSWORD_RESET,
    OneTimeTokenService,
)
from splent_io.splent_feature_auth.signals import user_registered
from splent_framework.configuration.configuration import uploads_folder_name
from splent_framework.services.BaseService import BaseService
from splent_framework.services.service_locator import (
    get_all_services,
    get_service_class,
)


# ── E-mail confirmation, as a plug-in step ───────────────────────────────────
#
# Public signup opens the account at once, unless the product installs a
# feature that confirms the address first. This is a contract auth defines
# (see signals.py). A feature that confirms addresses registers a service
# under this name in its init_feature,
#
#     register_service(app, "ConfirmemailService", ConfirmemailService)
#
# and listens to user-registered to send its e-mail. The account is then
# created with its address unverified, and it cannot sign in until the feature
# marks it verified when the link is followed (models.User.mark_email_verified).
# Without one, nothing could ever verify it, so unless the product sets
# AUTH_REQUIRE_VERIFIED_EMAIL an unverified account signs in
# (models.email_verification_required). EMAIL_CONFIRMATION_SERVICE is defined
# in models and imported above, so it is still importable from here.
#
# The feature confirms through confirm_email_with_token, which marks the
# address and never switches an account on, and may offer
# send_confirmation(user, wait=True), which the login calls to mail a new link
# when the right password meets an account still waiting for one. It moves an
# account to a new address through send_email_change(user, old_email), which
# My account calls once the new address waits in pending_email, and
# confirm_email_change_with_token, which applies it.


def email_confirmation_installed(app=None) -> bool:
    """Whether a new account waits for its address to be confirmed."""
    app = app or current_app
    return EMAIL_CONFIRMATION_SERVICE in get_all_services(app)


# ── A new password, by a reset link ──────────────────────────────────────────
#
# An account that must choose a new password (User.must_reset_password) does
# not sign in. The right password asks the feature that resets passwords for
# a link instead, mailed to the account's address, and the new password set
# through it opens the account again. That feature registers its service
# under this name,
#
#     register_service(app, "ResetService", ResetService)
#
# with send_reset_password_mail(email), which mails the link to the account
# the address belongs to. Without one, an administrator sets the password.
PASSWORD_RESET_SERVICE = "ResetService"

# A sign-in with the right password asks for a link at most this often, so
# signing in again and again mails one, not one each time.
RESET_LINK_RESEND_SECONDS = 300


# ── Deleting an account something still points at ───────────────────────────
#
# What the driver says when a row elsewhere still references the account.
# MySQL and MariaDB name the child table inside "constraint fails (...)",
# PostgreSQL says "referenced from table". SQLite names nothing.
_REFERENCING_TABLE = (
    re.compile(r"foreign key constraint fails \(`?(?:[^`.]+`?\.`?)?([^`,\s]+)`?"),
    re.compile(r'referenced from table "([^"]+)"'),
    re.compile(r'foreign key constraint "[^"]+" on table "([^"]+)"'),
)


def referencing_table(error: Exception) -> str | None:
    """The table whose rows still point at a row the database refused to
    delete, when the driver's message names it."""
    text = str(getattr(error, "orig", None) or error)
    for pattern in _REFERENCING_TABLE:
        match = pattern.search(text)
        if match:
            return match.group(1)
    return None


# AccountInUseError lives in errors.py with the other refusals, and is
# still importable from here.
__all__ = ["AccountInUseError", "AuthenticationService", "referencing_table"]


def _commit_or_refuse_the_address(session) -> None:
    """Commit, turning a second account with the same address, which a
    concurrent request created between the check and the write, into
    EmailTaken. Any other refusal of the database rolls back and goes on."""
    try:
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        if email_taken_by(exc):
            raise EmailTaken() from exc
        raise


class AuthenticationService(BaseService):
    def __init__(self, user_repository=None):
        super().__init__(user_repository or UserRepository())

    def login(self, email, password, remember=False):
        user = self.repository.get_by_email(email)
        if user is not None and user.check_password(password):
            login_user(user, remember=remember)
            return True
        return False

    def is_pending_activation(self, email: str, password: str) -> bool:
        """Whether the login failed only because the account is not open yet.

        Only with the right password, so the answer tells nothing about an
        address to someone who does not already hold the account.
        """
        user = self.repository.get_by_email(email, active=False)
        return user is not None and user.check_password(password)

    def closed_reason(self, email: str, password: str) -> str | None:
        """Why an account that may not sign in is closed, with the right
        password only: "disabled" when it was switched off, "reset_required"
        when it must choose a new password first (User.must_reset_password),
        "unverified" when it waits for its address to be confirmed. None
        otherwise, so the answer tells nothing to someone who does not hold
        the account.
        """
        user = self.repository.get_by_email(email, active=False)
        if user is None or not user.check_password(password):
            return None
        if user.is_disabled:
            return "disabled"
        if user.must_reset_password:
            return "reset_required"
        return "unverified"

    def is_email_available(self, email: str) -> bool:
        return not self.repository.email_exists(email)

    def find_by_email(self, email: str) -> User | None:
        """The account the address belongs to, in any state, compared on its
        canonical form (models.canonical_email)."""
        return self.repository.find_by_email(email)

    def create_user(self, **kwargs):
        """Create a User only. Emits user_registered signal for dependent features.

        A stranger typed the address, so it starts unverified, unless the
        caller passes ``email_verified=True`` (a provider vouched for it, or
        it was confirmed through a link). Whether an unverified account may
        sign in is the product's call (models.email_verification_required):
        not until it is confirmed when a confirmation feature is installed
        (EMAIL_CONFIRMATION_SERVICE), at once otherwise.

        ``active`` is still accepted, as it was when it was a column: True
        opens the account verified, and False keeps it closed, waiting for
        its confirmation where addresses are confirmed and switched off
        where nothing could confirm it. ``email_verified`` also travels on
        with the signal, for its listeners.

        Three more say what nobody else knows, and are not passed on:
        ``account_origin`` (where the account came from: models.ORIGIN_LOCAL
        unless said, or the ``provider`` the caller names, which does travel
        on), ``email_verified_via`` (what proved a verified address) and
        ``usable_password`` (False for an account whose password nobody
        knows, one a provider opened).
        """
        try:
            email = kwargs.pop("email", None)
            password = kwargs.pop("password", None)
            active = kwargs.pop("active", None)
            origin = (
                kwargs.pop("account_origin", None)
                or kwargs.get("provider")
                or ORIGIN_LOCAL
            )
            via = kwargs.pop("email_verified_via", None)
            usable = kwargs.pop("usable_password", True) is not False
            verified = kwargs.get("email_verified") is True or active is True

            if not email:
                raise EmailRequired()
            if not password:
                raise PasswordRequired()
            # Checked before the insert, so a taken address is a refusal to
            # show and not an IntegrityError. Two sign-ups of one address at
            # the same moment still meet the unique key, and that one goes
            # up as the IntegrityError it always was, which signup reads.
            if not self.is_email_available(email):
                raise EmailTaken()

            user_data = {
                "email": email,
                "password": password,
                "email_verified_at": utcnow() if verified else None,
                "email_verified_via": via if verified else None,
                "account_origin": origin,
                "has_usable_password": usable,
                # Least privilege unless the caller says otherwise; public
                # signup and SSO flows must never mint privileged accounts.
                "role": kwargs.pop("role", None) or "user",
            }
            if active is False and (verified or not email_verification_required()):
                user_data["disabled_at"] = utcnow()
            user = self.create(**user_data)

            # Emit signal: profile, confirmemail, etc. can react
            user_registered.send(current_app._get_current_object(), user=user, **kwargs)

            return user
        except Exception as exc:
            self.repository.session.rollback()
            raise exc

    # ── Accounts managed by an administrator ─────────────────────────────
    #
    # Unlike create_user() above, which serves public signup and therefore
    # mints plain users (unverified, waiting for a confirmation where there is
    # one), these are what an administrator does from the panel: the
    # administrator vouches for the address, so the account is usable at once
    # and carries the role chosen.

    def create_account(
        self,
        *,
        email: str,
        password: str,
        role: str,
        active: bool = True,
        service_account: bool = False,
        must_reset_password: bool = False,
    ) -> User:
        """An account an administrator opens, usable at once with ``role``.
        ``service_account`` marks it as one a program signs in with
        (models.User.is_service_account), and ``must_reset_password`` makes
        its owner choose a new password, by a reset link, before signing in
        (models.User.must_reset_password)."""
        email = (email or "").strip()
        if not email:
            raise EmailRequired()
        if not password:
            raise PasswordRequired()
        if not self.is_email_available(email):
            raise EmailTaken()
        now = utcnow()
        try:
            return self.create(
                email=email,
                password=password,
                role=role,
                email_verified_at=now,
                email_verified_via=VERIFIED_BY_ADMIN,
                disabled_at=None if active else now,
                is_service_account=bool(service_account),
                must_reset_password=bool(must_reset_password),
            )
        except IntegrityError as exc:
            self.repository.session.rollback()
            if email_taken_by(exc):
                raise EmailTaken() from exc
            raise
        except Exception:
            self.repository.session.rollback()
            raise

    def update_account(
        self,
        user: User,
        *,
        email: str,
        role: str,
        active: bool,
        password: str | None = None,
        email_verified: bool | None = None,
        service_account: bool | None = None,
        must_reset_password: bool | None = None,
    ) -> User:
        """What an administrator changes about an account.

        ``active`` switches it on or off (disabled_at), and never says
        anything about its address. ``email_verified`` marks the address
        confirmed (the administrator vouches for it) or not,
        ``service_account`` marks the account as one a program signs in
        with or not, and ``must_reset_password`` makes its owner choose a
        new password before signing in again or not; None leaves any of
        them as it is. A new address, a new password and asking for a new
        password end the account's sessions. ``must_reset_password`` is
        applied after the password, so a password set here with the flag
        still asked for is one to replace at the next sign-in.
        """
        email = (email or "").strip()
        if not email:
            raise EmailRequired()
        changing_email = email != user.email
        if changing_email and not self.is_email_available(email):
            raise EmailTaken()
        try:
            user.email = email
            user.role = role
            if active:
                user.enable()
            else:
                user.disable()
            if email_verified is True:
                user.mark_email_verified(via=VERIFIED_BY_ADMIN)
            elif email_verified is False:
                user.forget_email_verification()
            if service_account is not None:
                user.is_service_account = bool(service_account)
            if changing_email:
                user.pending_email = None
                user.revoke_sessions()
            if password:
                user.set_password(password)
                self.tokens.revoke(user.id, PASSWORD_RESET)
            if must_reset_password is not None:
                user.must_reset_password = bool(must_reset_password)
            _commit_or_refuse_the_address(self.repository.session)
            return user
        except EmailTaken:
            raise
        except Exception:
            self.repository.session.rollback()
            raise

    def change_own_account(
        self,
        user: User,
        *,
        email: str,
        current_password: str | None = None,
        new_password: str | None = None,
        recently_authenticated: bool = False,
    ) -> User:
        """What a person may change about their own account.

        Never the role and never the switch: an account cannot promote
        itself. A new password and a new address both cost the current
        password, so a session left open on a shared machine cannot be
        turned into a permanent hold on the account. An account without a
        password of its own (has_usable_password) has none to type, and
        pays with a sign-in made a moment ago instead
        (``recently_authenticated``, see reauth.py).

        An account that may not act sensitively yet (one carried over whose
        address nobody confirmed) keeps its address until it confirms it.
        One with no address at all may give itself one.

        A new address is not applied here when the product confirms
        addresses: it waits in ``pending_email``, the confirmation feature
        mails a link to it and a notice to the address the account has
        (send_email_change), and confirm_email_change_with_token applies it.
        The account keeps signing in with its address meanwhile. Where
        nothing confirms addresses the new one applies at once, unverified,
        and ends the account's sessions. An address that only differs in
        case or width is the same address, and is just stored as typed.
        """
        email = (email or "").strip()
        if not email:
            raise EmailRequired()
        moving = canonical_email(email) != user.email_canonical
        if moving and not self.is_email_available(email):
            raise EmailTaken()
        if new_password or moving:
            if user.has_usable_password:
                if not user.check_password(current_password or ""):
                    raise WrongPassword()
            elif not recently_authenticated:
                raise RecentSignInRequired()
        if moving and user.email and not user.may_act_sensitively():
            raise EmailConfirmationRequired()
        old_email = user.email
        confirm = moving and email_confirmation_installed()
        try:
            if confirm:
                user.pending_email = email
            elif moving:
                user.email = email
                user.pending_email = None
                user.forget_email_verification()
                user.revoke_sessions()
            else:
                user.email = email
            if new_password:
                user.set_password(new_password)
                self.tokens.revoke(user.id, PASSWORD_RESET)
            _commit_or_refuse_the_address(self.repository.session)
        except EmailTaken:
            raise
        except Exception:
            self.repository.session.rollback()
            raise
        if confirm:
            self._mail_email_change(user, old_email)
        return user

    def _mail_email_change(self, user: User, old_email: str | None) -> bool:
        """Ask the confirmation feature to mail the link that applies the
        pending address, and the notice to the old one. Logged, never
        raised: the change waits either way, and asking again resends."""
        try:
            service = get_service_class(current_app, EMAIL_CONFIRMATION_SERVICE)
            send = getattr(service, "send_email_change", None)
            if send is None:
                current_app.logger.warning(
                    "auth: %s cannot mail an address change",
                    EMAIL_CONFIRMATION_SERVICE,
                )
                return False
            return bool(send(service(), user, old_email))
        except Exception:
            current_app.logger.exception("auth: could not mail the address change")
            return False

    def confirm_email_change_with_token(self, raw: str):
        """Move the account to the address an address change link went to.

        In one transaction: the token is spent, the address applied and
        marked confirmed, every session of the account ended, and the reset
        and confirmation links mailed to the old address spent. Returns
        ``(user, old_email)``, or None with nothing applied when the link is
        unknown, used or expired, a newer change replaced it, the account is
        switched off, or another account took the address meanwhile (the
        change is then dropped).
        """
        session = self.repository.session
        try:
            token = self.tokens.redeem(raw, EMAIL_CHANGE)
            user = session.get(User, token.user_id) if token is not None else None
            new = user.pending_email if user is not None else None
            if (
                user is None
                or user.is_disabled
                or not new
                or canonical_email(new) != canonical_email(token.target)
            ):
                session.rollback()
                return None
            taken = (
                session.query(User.id)
                .filter(
                    User.id != user.id,
                    User.email_canonical == canonical_email(new),
                )
                .first()
            )
            if taken is not None:
                user.pending_email = None
                session.commit()
                return None
            old = user.email
            user.email = new
            user.pending_email = None
            user.email_verified_at = utcnow()
            user.email_verified_via = VERIFIED_BY_LINK
            user.revoke_sessions()
            self.tokens.revoke(user.id, PASSWORD_RESET)
            self.tokens.revoke(user.id, EMAIL_CONFIRM)
            session.commit()
            return user, old
        except IntegrityError:
            session.rollback()
            return None
        except Exception:
            session.rollback()
            raise

    def revoke_sessions(self, user: User) -> None:
        """End every session and remember-me cookie of the account."""
        try:
            user.revoke_sessions()
            self.repository.session.commit()
        except Exception:
            self.repository.session.rollback()
            raise

    # ── Links mailed to the account (tokens.py) ──────────────────────────

    @property
    def tokens(self) -> OneTimeTokenService:
        return OneTimeTokenService(self.repository.session)

    def account_of_token(self, token) -> User | None:
        """The account a token was issued to, while it still has the address
        the link was mailed to. A link mailed to an address the account no
        longer has opens nothing."""
        if token is None:
            return None
        user = self.repository.session.get(User, token.user_id)
        if user is None:
            return None
        if token.target is not None and (
            canonical_email(token.target) != user.email_canonical
        ):
            return None
        return user

    def reset_password_with_token(self, raw: str, password: str) -> User | None:
        """Set the password a reset link asks for, spending the link.

        In one transaction: the token is spent (tokens.redeem, which also
        spends the account's other reset links), the password is set, which
        ends the account's sessions, and the address is marked verified,
        since the link reached it. None, with nothing changed, when the link
        is unknown, used, expired, mailed to an address the account no
        longer has, or the account is switched off. The caller checks the
        password against the policy first.
        """
        session = self.repository.session
        try:
            user = self.account_of_token(self.tokens.redeem(raw, PASSWORD_RESET))
            if user is None or user.is_disabled:
                session.rollback()
                return None
            user.set_password(password)
            user.mark_email_verified(via=VERIFIED_BY_RESET)
            session.commit()
            return user
        except Exception:
            session.rollback()
            raise

    def confirm_email_with_token(self, raw: str) -> User | None:
        """Mark the address a confirmation link went to as the owner's,
        spending the link.

        In one transaction: the token is spent, the address marked confirmed
        and every session of the account ended, since whoever was signed in
        before had not proved the address (an account opened with someone
        else's address is the case this closes). The account is never
        switched on: one an administrator switched off stays off. Nobody is
        signed in. None, with nothing changed, when the link is unknown,
        used, expired, or went to an address the account no longer has.
        """
        session = self.repository.session
        try:
            user = self.account_of_token(self.tokens.redeem(raw, EMAIL_CONFIRM))
            if user is None:
                session.rollback()
                return None
            if not user.is_email_verified:
                user.mark_email_verified(via=VERIFIED_BY_LINK)
                user.revoke_sessions()
            session.commit()
            return user
        except Exception:
            session.rollback()
            raise

    def send_password_reset(self, user: User | None) -> bool:
        """Ask the feature that resets passwords (PASSWORD_RESET_SERVICE)
        to mail ``user`` a link to choose a new one, at the account's
        address. A link that went out less than RESET_LINK_RESEND_SECONDS
        ago counts as sent, so signing in again and again mails one.

        False when no feature resets passwords here, the account has no
        address, or the mail did not go. A failure is logged, never raised,
        since this runs on the login page.
        """
        if user is None or not user.email:
            return False
        try:
            service = get_service_class(current_app, PASSWORD_RESET_SERVICE)
        except KeyError:
            return False
        send = getattr(service, "send_reset_password_mail", None)
        if send is None:
            return False
        try:
            last = self.tokens.last_issued_at(user.id, PASSWORD_RESET)
            if last is not None and utcnow() - last < timedelta(
                seconds=RESET_LINK_RESEND_SECONDS
            ):
                return True
            return bool(send(service(), user.email))
        except Exception:
            current_app.logger.exception("auth: could not ask for a reset link")
            return False

    def send_confirmation_again(self, user: User) -> bool:
        """Ask the confirmation feature for a new link for ``user``, when it
        offers one (send_confirmation) and the account waits for it. It
        decides how often; a failure is logged, never raised, since this runs
        on the login page."""
        try:
            service = get_service_class(current_app, EMAIL_CONFIRMATION_SERVICE)
        except KeyError:
            return False
        send = getattr(service, "send_confirmation", None)
        if send is None:
            return False
        try:
            return bool(send(service(), user, wait=True))
        except Exception:
            current_app.logger.exception("auth: could not ask for a new confirmation")
            return False

    # ── Accounts carried over from an older site ─────────────────────────
    #
    # A migration writes them with account_origin = ORIGIN_LEGACY and no
    # email_verified_at: nobody knows whether the address is the owner's.
    # They sign in, the first sign-in mails the confirmation link (see
    # lifecycle.confirm_carried_over_address), and what hands the account
    # over waits for it (User.may_act_sensitively). What the migration can
    # prove from the older site's data confirms the address at once.

    def record_legacy_proof(
        self, user: User, proof: str, proved_at, *, commit: bool = True
    ) -> User:
        """Confirm the address of an account carried over, by ``proof``.

        ``proof`` is VERIFIED_BY_LEGACY_RESET (a reset link of the older
        site, mailed to exactly this address, was followed) or
        VERIFIED_BY_LEGACY_GITHUB (the account's GitHub identity has exactly
        this address, and GitHub only hands out verified ones). ``proved_at``
        is when that happened, and becomes email_verified_at, in UTC. An
        address confirmed already keeps its first proof.

        Raises ValueError for any other proof, a missing date, or an account
        that was not carried over (ORIGIN_LEGACY). Commits unless told not
        to, so a migration can record many in one transaction.
        """
        if proof not in LEGACY_PROOFS:
            raise ValueError(
                f"{proof!r} is not a proof of an address carried over. Use "
                f"one of {', '.join(LEGACY_PROOFS)}."
            )
        if proved_at is None:
            raise ValueError("A proof needs the moment it was made.")
        if user.account_origin != ORIGIN_LEGACY:
            raise ValueError(
                f"Account {user.id} was not carried over ({ORIGIN_LEGACY}), so "
                "nothing found in an older site proves its address."
            )
        if proved_at.tzinfo is not None:
            proved_at = proved_at.astimezone(timezone.utc).replace(tzinfo=None)
        try:
            user.mark_email_verified(via=proof, at=proved_at)
            if commit:
                self.repository.session.commit()
            else:
                self.repository.session.flush()
        except Exception:
            self.repository.session.rollback()
            raise
        return user

    def may_act_sensitively(self, user: User | None) -> bool:
        """Whether ``user`` may change its address, link or unlink a provider,
        create a token that writes or publish (User.may_act_sensitively).
        False for nobody."""
        return user is not None and user.may_act_sensitively()

    def delete_account(self, user: User) -> None:
        """Remove an account for good.

        Deactivating is what most cases want, since it shuts the door and
        keeps the trail of who wrote what. This is for the account that
        should never have existed.

        Features holding rows for the account remove them on the way (the
        user-deleting signal). When rows the database will not let go of are
        left, it raises AccountInUseError and nothing is deleted.
        """
        try:
            self.repository.session.delete(user)
            self.repository.session.commit()
        except IntegrityError as exc:
            self.repository.session.rollback()
            raise AccountInUseError(referencing_table(exc)) from exc
        except Exception:
            self.repository.session.rollback()
            raise

    def delete_own_account(self, user: User) -> None:
        """Remove the account its owner asked to delete, from My account.

        As delete_account, and refused (LastAdministrator) when it is the
        only administrator left switched on: nobody could then administer
        the product, nor delete this account. The features holding rows for
        it remove them, or keep them without the account, as it goes (the
        user-deleting signal).
        """
        if user.role == "admin" and not self._other_administrators(user):
            raise LastAdministrator()
        self.delete_account(user)

    def _other_administrators(self, user: User) -> int:
        model = self.repository.model
        return model.query.filter(
            model.id != user.id,
            model.role == "admin",
            model.disabled_at.is_(None),
        ).count()

    def list_accounts(self) -> list[User]:
        return self.repository.model.query.order_by(self.repository.model.id).all()

    def accounts_page(self):
        """The page of accounts the request asks for, oldest first."""
        from splent_framework.pages import page_of

        return page_of(self.repository.model.query.order_by(self.repository.model.id))

    def get_authenticated_user(self) -> User | None:
        if current_user.is_authenticated:
            return current_user
        return None

    def temp_folder_by_user(self, user: User) -> str:
        return os.path.join(uploads_folder_name(), "temp", str(user.id))

    def get_by_email(self, email: str, active: bool = True) -> User:
        return self.repository.get_by_email(email, active)
