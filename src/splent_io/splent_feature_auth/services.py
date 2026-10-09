import os
import re

from flask import current_app
from flask_login import login_user, current_user
from sqlalchemy.exc import IntegrityError

from splent_io.splent_feature_auth.models import User
from splent_io.splent_feature_auth.repositories import UserRepository
from splent_io.splent_feature_auth.signals import user_registered
from splent_framework.configuration.configuration import uploads_folder_name
from splent_framework.services.BaseService import BaseService
from splent_framework.services.service_locator import get_all_services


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
# created inactive and the feature activates it when the link is followed.
# Without one, an inactive account would wait for an e-mail nobody sends, and
# its owner would be told the password is wrong.
EMAIL_CONFIRMATION_SERVICE = "ConfirmemailService"


def email_confirmation_installed(app=None) -> bool:
    """Whether a new account waits for its address to be confirmed."""
    app = app or current_app
    return EMAIL_CONFIRMATION_SERVICE in get_all_services(app)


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


class AccountInUseError(ValueError):
    """The database refused to delete an account other rows still point at.

    Features remove what they own when an account goes (the user-deleting
    signal); this is what is left when one of them does not. ``table`` names
    the rows in the way when the database says which they are.
    """

    def __init__(self, table: str | None = None):
        self.table = table
        super().__init__(table or "")


class AuthenticationService(BaseService):
    def __init__(self, user_repository=None):
        super().__init__(user_repository or UserRepository())

    def login(self, email, password, remember=True):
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

    def is_email_available(self, email: str) -> bool:
        return not self.repository.email_exists(email)

    def create_user(self, **kwargs):
        """Create a User only. Emits user_registered signal for dependent features.

        The account is active unless the product confirms addresses (see
        EMAIL_CONFIRMATION_SERVICE), in which case it waits for the
        confirmation feature to open it. A caller may still pass ``active``.
        """
        try:
            email = kwargs.pop("email", None)
            password = kwargs.pop("password", None)
            active = kwargs.pop("active", None)
            if active is None:
                active = not email_confirmation_installed()

            if not email:
                raise ValueError("Email is required.")
            if not password:
                raise ValueError("Password is required.")

            user_data = {
                "email": email,
                "password": password,
                "active": bool(active),
                # Least privilege unless the caller says otherwise; public
                # signup and SSO flows must never mint privileged accounts.
                "role": kwargs.pop("role", None) or "user",
            }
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
    # mints plain users (inactive while an e-mail confirmation is pending),
    # these are what an administrator does from the panel: the account is
    # usable at once and carries the role chosen.

    def create_account(
        self, *, email: str, password: str, role: str, active: bool = True
    ) -> User:
        email = (email or "").strip()
        if not email:
            raise ValueError("Email is required.")
        if not password:
            raise ValueError("Password is required.")
        if not self.is_email_available(email):
            raise ValueError("That email already has an account.")
        try:
            return self.create(email=email, password=password, role=role, active=active)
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
    ) -> User:
        email = (email or "").strip()
        if not email:
            raise ValueError("Email is required.")
        if email != user.email and not self.is_email_available(email):
            raise ValueError("That email already has an account.")
        try:
            user.email = email
            user.role = role
            user.active = active
            if password:
                user.set_password(password)
            self.repository.session.commit()
            return user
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
    ) -> User:
        """What a person may change about their own account.

        Never the role and never the active flag: an account cannot promote
        itself. A new password costs the current one, so a session left open
        on a shared machine cannot be turned into a permanent one.
        """
        email = (email or "").strip()
        if not email:
            raise ValueError("Email is required.")
        if email != user.email and not self.is_email_available(email):
            raise ValueError("That email already has an account.")
        if new_password:
            if not user.check_password(current_password or ""):
                raise ValueError("The current password is not right.")
        try:
            user.email = email
            if new_password:
                user.set_password(new_password)
            self.repository.session.commit()
            return user
        except Exception:
            self.repository.session.rollback()
            raise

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

    def list_accounts(self) -> list[User]:
        return self.repository.model.query.order_by(self.repository.model.id).all()

    def get_authenticated_user(self) -> User | None:
        if current_user.is_authenticated:
            return current_user
        return None

    def temp_folder_by_user(self, user: User) -> str:
        return os.path.join(uploads_folder_name(), "temp", str(user.id))

    def get_by_email(self, email: str, active: bool = True) -> User:
        return self.repository.get_by_email(email, active)
