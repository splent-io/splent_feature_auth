from splent_framework.hooks.template_hooks import register_template_hook
from splent_framework.settings.settings_schema import get_config
from flask import render_template, url_for
from flask_babel import gettext as _
from flask_login import current_user
from markupsafe import escape


# ── Sidebar hooks ─────────────────────────────────────────────────────────────


def login_signup_items():
    return render_template("hooks/anonymous_sidebar_items.html")


def logout_item():
    return render_template("hooks/authenticated_sidebar_items.html")


def users_item():
    """The accounts screen, for administrators.

    Rendered by this feature rather than by admin because accounts are this
    feature's model, and a product without the admin panel still needs a way
    to manage who can log in.
    """
    if getattr(current_user, "role", None) != "admin":
        return ""
    return render_template("hooks/users_sidebar_item.html")


def my_account_item():
    """Your own account, for anyone signed in.

    The accounts screen is for administrators, so without this a reader or an
    editor had no way to change their own password at all.
    """
    return render_template("hooks/my_account_sidebar_item.html")


register_template_hook("layout.anonymous_sidebar", login_signup_items)


def admin_bar_account():
    """Your own account, from the bar that follows you around the public site.

    An editor reading the site should not have to find the back office to
    change their own password.
    """
    if not (current_user and getattr(current_user, "is_authenticated", False)):
        return ""
    return f'<a href="{url_for("auth.my_account")}">{escape(_("My account"))}</a>'


register_template_hook("admin.bar.context", admin_bar_account)
register_template_hook("layout.authenticated_sidebar", users_item)
register_template_hook("layout.authenticated_sidebar", my_account_item)
register_template_hook("layout.authenticated_sidebar", logout_item)


# ── Navbar hooks ──────────────────────────────────────────────────────────────


def navbar_anonymous():
    return render_template("hooks/navbar_anonymous.html")


def navbar_authenticated():
    return render_template("hooks/navbar_authenticated.html")


register_template_hook("layout.navbar.anonymous", navbar_anonymous)
register_template_hook("layout.navbar.authenticated", navbar_authenticated)


# ── Public navigation ────────────────────────────────────────────────────────


def public_nav_account():
    """The way in, in the public header.

    The navbar hooks above belong to the admin shell, so a product whose
    front end is the theme's public shell had no visible way to sign in at
    all: you had to know the URL. This is a hook rather than a nav registry
    entry because the entry differs per request, which a static declaration
    cannot express.

    A product with no members area can turn it off in the settings panel or
    with AUTH_NAV_LOGIN=false (the panel value wins at request time).
    """
    if not get_config("auth").get("nav_login", True):
        return ""
    return render_template("hooks/public_nav.html")


# layout.nav.end, not layout.nav: the far right of the bar, past the
# language switcher. Signing in is the reader's own control rather than a
# part of the site's navigation, and that is where a reader looks for it.
register_template_hook("layout.nav.end", public_nav_account)


def footer_login_link():
    """A discreet way in from the footer, for sites that keep it out of the nav.

    Off by default so no existing product's footer changes on upgrade; a
    product turns it on in the settings panel or with AUTH_FOOTER_LOGIN=true
    (the panel value wins at request time). A signed-in reader gets the way
    back to the panel and the way out in the same place: on a site that
    keeps the account out of the header, the footer is the only place that
    control can live, and an editor browsing the public site must always be
    able to find it.
    """
    if not get_config("auth").get("footer_login", False):
        return ""
    return render_template("hooks/footer_login.html", panel_url=_panel_url())


def _panel_url():
    """The admin dashboard when the product has one and the account may open
    it, else nothing (see routes._panel_url)."""
    from splent_io.splent_feature_auth.routes import _panel_url as panel_url

    return panel_url()


register_template_hook("layout.footer", footer_login_link)


# ── Script hooks ─────────────────────────────────────────────────────────────


def auth_scripts():
    return (
        '<script src="'
        + url_for("auth.assets", subfolder="dist", filename="auth.bundle.js")
        + '"></script>'
    )


register_template_hook("layout.scripts", auth_scripts)
