from splent_framework.blueprints.base_blueprint import create_blueprint
from splent_framework.services.service_locator import register_service
from flask_babel import gettext
from flask_login import LoginManager

from splent_io.splent_feature_auth.services import AuthenticationService

auth_bp = create_blueprint(__name__)


def init_feature(app):
    from .models import User
    from splent_framework.settings.settings_schema import register_settings

    from .lifecycle import install as announce_account_deletions

    register_service(app, "AuthenticationService", AuthenticationService)
    # config.inject_config has already run, so the login throttle picks up
    # the product's budget instead of the module defaults.
    from .throttle import configure_from_app as configure_login_throttle

    configure_login_throttle(app)
    # Every deletion of an account, whoever makes it, tells the features
    # holding rows for it first (the user-deleting signal).
    announce_account_deletions()
    # Every login, whoever makes it, starts a new server-side session, so an
    # id planted before it never becomes a signed-in session.
    from .lifecycle import rotate_sessions_at_login

    rotate_sessions_at_login(app)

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
    login_manager.login_message = "Please log in to access this page."
    login_manager.localize_callback = gettext
    login_manager.login_message_category = "warning"

    @login_manager.user_loader
    def load_user(user_id):
        # Login already refuses disabled accounts (UserRepository.get_by_email
        # filters on active). Refusing them here too means deactivating an
        # account ends its live sessions and remember-me cookies instead of
        # letting them run until expiry.
        user = User.query.get(int(user_id))
        return user if user is not None and user.active else None

    app.login_manager = login_manager


def inject_context_vars(app):
    return {}
