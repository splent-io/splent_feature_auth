from splent_framework.blueprints.base_blueprint import create_blueprint
from splent_framework.nav.menu_registry import (
    register_menu_item,
    register_user_menu_item,
)
from splent_framework.services.service_locator import register_service
from flask_babel import gettext
from flask_babel import lazy_gettext as _l
from flask_login import LoginManager

from splent_io.splent_feature_auth.services import AuthenticationService

auth_bp = create_blueprint(__name__)


def N_(message: str) -> str:
    """Mark a message for the catalog (pybabel reads N_). It is translated
    where it is shown, so the constant stays the English text."""
    return message


def init_feature(app):
    from splent_framework.settings.settings_schema import register_settings

    from .lifecycle import install as announce_account_changes

    register_service(app, "AuthenticationService", AuthenticationService)
    # What a new password has to be, for the forms that set one (signup's
    # too) to say before it is typed (UXA-46).
    from .passwords import requirements as password_requirements

    app.add_template_global(password_requirements, name="password_requirements")
    # The one-time links other features mail (reset, confirmemail).
    from .tokens import OneTimeTokenService

    register_service(app, "OneTimeTokenService", OneTimeTokenService)
    # config.inject_config has already run, so the login throttle picks up
    # the product's budget instead of the module defaults.
    from .throttle import configure_from_app as configure_login_throttle

    configure_login_throttle(app)
    # ...and the "Remember me" cookie lasts the days the product set.
    from .config import remember_for

    remember_for(app)
    # Every deletion of an account, new password and switch off or on,
    # whoever makes it, tells the features holding rows for it first (the
    # user-deleting, user-password-changed, user-disabled and user-enabled
    # signals).
    announce_account_changes()
    # Every login, whoever makes it, starts a new server-side session, so an
    # id planted before it never becomes a signed-in session.
    from .lifecycle import (
        confirm_carried_over_addresses,
        record_logins,
        remind_carried_over_accounts,
        rotate_sessions_at_login,
    )
    from .reauth import stamp_logins

    rotate_sessions_at_login(app)
    record_logins(app)
    # ...and counts as a recent sign-in for what asks for one (reauth.py).
    stamp_logins(app)
    # An account carried over from an older site is mailed its confirmation
    # link when it first signs in, and reminded once a session until it
    # follows it.
    confirm_carried_over_addresses(app)
    remind_carried_over_accounts(app)

    # Admin-configurable behaviour (framework renders the panel from this
    # schema). Both hooks render per request, so the panel value takes effect
    # immediately. AUTH_LOGIN_LAYOUT stays env-only: it names a template of
    # the product's shell, a structural choice whose valid values depend on
    # the installed features, and a typo in a panel would break the login
    # page itself.
    register_settings(
        "auth",
        "Access",
        [
            {
                "key": "nav_login",
                "type": "bool",
                "default": "1",
                "label": "Log in link in the header",
                "help": "The way in at the far right of the public nav. Off suits a site where staff reach the panel by typing the URL.",
            },
            {
                "key": "footer_login",
                "type": "bool",
                "default": "0",
                "label": "Log in link in the footer",
                "help": "A quiet way in from the footer, for sites that keep it out of the nav.",
            },
        ],
        icon="log-in",
    )

    login_manager = LoginManager()
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    # Set once, at startup, and flashed in whatever language the request that
    # met the gate asked for, so Flask-Login translates it per request through
    # localize_callback. It used to be a lazy string, which flash() stored in
    # the session as is: a Redis-backed session cannot serialise a LazyString,
    # so every protected page answered 500 to anyone not logged in. The
    # category names a Bootstrap alert, since the default "message" styles as
    # nothing in either shell.
    login_manager.login_message = N_("Please log in to access this page.")
    login_manager.localize_callback = gettext
    login_manager.login_message_category = "warning"

    @login_manager.user_loader
    def load_user(user_id):
        return user_for_session(user_id)

    app.login_manager = login_manager

    _register_menus()
    _keep_the_rights_open()


def user_for_session(session_id):
    """The account a session or remember-me cookie stands for, or None.

    The id carries the account's session version (User.get_id), so a new
    password, a new address, switching the account off or "sign out
    everywhere" end every session and cookie made before. An account that
    may not sign in (switched off, or waiting for its confirmation) is
    refused here too, so its live sessions end at once.

    A bare id is a session from before session versions (auth 1.21 and
    earlier) or a test that signs in by writing ``_user_id``. It is honoured
    only while nothing has ended the account's sessions since (version 1),
    and auth 2.0 drops it.
    """
    from splent_framework.db import db

    from .models import User

    raw = str(session_id or "")
    account, versioned, version = raw.partition(":")
    try:
        user = db.session.get(User, int(account))
    except (TypeError, ValueError):
        return None
    if user is None or not user.active:
        return None
    current = str(user.session_version or 1)
    if (version if versioned else "1") != current:
        return None
    return user


def _register_menus():
    """auth's entries in the application shell's sidebar and user menu.

    A shell that draws the menu registry shows them. The sidebar and navbar
    hooks in hooks.py stay for one minor, for the shells that still draw
    those slots, and a shell draws one or the other, never both, or every
    entry shows twice. The next minor drops the hooks.

    The keys are what a product hides and orders by in
    [tool.splent.layout.menu], which applies to both menus, so the user
    menu's carry the user_ prefix.
    """
    register_menu_item(
        "login",
        _l("Log in"),
        endpoint="auth.login",
        icon="log-in",
        section="anonymous",
        order=10,
    )
    register_menu_item(
        "auth_my_account",
        _l("My account"),
        endpoint="auth.my_account",
        icon="user",
        section="account",
        order=50,
        badge=_unconfirmed_badge,
        match=_MY_ACCOUNT_PAGES,
    )
    register_menu_item(
        "logout",
        _l("Log out"),
        endpoint="auth.logout",
        icon="log-out",
        section="account",
        order=900,
    )
    # No roles: the entry takes the ones role_required asks for on the
    # accounts screen, so only administrators see it. The prefix keeps it
    # current on the new, edit and delete screens too.
    register_menu_item(
        "auth_users",
        _l("Users"),
        endpoint="auth.admin_users",
        icon="users",
        section="admin",
        order=20,
        match="auth.admin_users",
    )

    register_user_menu_item(
        "user_login",
        _l("Log in"),
        endpoint="auth.login",
        icon="log-in",
        section="anonymous",
        order=10,
    )
    # My account in the user menu too, where the shell keeps what is about
    # the person signed in (ID-13).
    register_user_menu_item(
        "user_my_account",
        _l("My account"),
        endpoint="auth.my_account",
        icon="settings",
        section="account",
        order=50,
        badge=_unconfirmed_badge,
        match=_MY_ACCOUNT_PAGES,
    )
    register_user_menu_item(
        "user_logout",
        _l("Log out"),
        endpoint="auth.logout",
        icon="log-out",
        section="account",
        order=900,
    )


#: The pages My account is current on.
_MY_ACCOUNT_PAGES = (
    "auth.my_account",
    "auth.confirm_email",
    "auth.reauthenticate",
    "auth.delete_account",
    "auth.export_account",
)

#: The pages an account must still open while it has a legal text to
#: accept: deleting it and taking its data are its rights either way.
_ALWAYS_OPEN = ("auth.delete_account", "auth.export_account")

_LEGAL_REGISTRY = "splent_io.splent_feature_legal.registry"


def _keep_the_rights_open() -> None:
    """Tell legal, when the product has it, that deleting the account and
    exporting its data stay open while a legal text waits to be accepted.

    Looked up by name: legal is optional, and an import statement would
    make it a requirement of the contract.
    """
    import importlib

    try:
        registry = importlib.import_module(_LEGAL_REGISTRY)
    except ModuleNotFoundError as e:
        if e.name and _LEGAL_REGISTRY.startswith(e.name):
            return
        raise
    register = getattr(registry, "register_gate_exemption", None)
    if register is None:
        return
    for endpoint in _ALWAYS_OPEN:
        register(endpoint)


def _unconfirmed_badge():
    """One thing to do on My account, for an account carried over whose
    address nobody confirmed yet (it says so there, with a new link)."""
    from flask_login import current_user

    return 1 if getattr(current_user, "is_legacy_unconfirmed", False) else None


def inject_context_vars(app):
    return {}
