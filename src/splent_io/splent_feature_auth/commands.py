"""CLI commands contributed by the auth feature.

Exposed under the ``feature:auth`` group, e.g.::

    splent feature:auth set-password user@example.com
    splent feature:auth list-users
    splent feature:auth create-user new@example.com

They run inside the active product's Flask app context, so they reach the
product database directly through SQLAlchemy.
"""

import click
from flask_babel import force_locale

from splent_framework.db import db
from splent_io.splent_feature_auth.models import ROLES, User
from splent_io.splent_feature_auth.passwords import password_problem
from splent_io.splent_feature_auth.repositories import UserRepository


def _account(email: str) -> User:
    """The account the address belongs to, compared as login compares it
    (models.canonical_email), or a clear refusal."""
    user = UserRepository().find_by_email(email)
    if user is None:
        raise click.ClickException(f"No user with email '{email}'.")
    return user


def _known_role(role, param_hint: str) -> str:
    """The role as stored, or a clear refusal.

    Any string used to be accepted, so a typo ("admn") left an account with
    a role no gate knows, which reads as a plain user everywhere and gives no
    hint why the panel is shut. The vocabulary is models.ROLES.
    """
    role = (role or "").strip().lower()
    if role not in ROLES:
        raise click.BadParameter(
            f"'{role}' is not a role. Use one of {', '.join(ROLES)}.",
            param_hint=param_hint,
        )
    return role


def _check_password(password: str) -> None:
    """The product's password policy (passwords.py), the one its pages apply,
    so the operator's commands cannot set a password those pages would refuse.

    Worded in English like every other message of these commands, whatever
    language the product speaks. A command that prompts for the password
    asks for it twice itself, so there is no confirmation to compare here.
    """
    with force_locale("en"):
        problem = password_problem(password)
    if problem:
        raise click.ClickException(problem)


@click.command("set-password")
@click.argument("email")
@click.option(
    "--password",
    prompt=True,
    hide_input=True,
    confirmation_prompt=True,
    help="New password (prompted securely if omitted).",
)
def set_password(email, password):
    """Change ANY user's password, by email."""
    _check_password(password)
    user = _account(email)
    # Ends every session and remember-me cookie of the account, and the
    # reset links in its mailbox.
    user.set_password(password)
    from splent_io.splent_feature_auth.tokens import (
        PASSWORD_RESET,
        OneTimeTokenService,
    )

    OneTimeTokenService().revoke(user.id, PASSWORD_RESET)
    db.session.commit()
    click.secho(f"  Password updated for {email}.", fg="green")


@click.command("list-users")
def list_users():
    """List all users in the active product."""
    users = User.query.order_by(User.id).all()
    if not users:
        click.secho("  No users.", fg="yellow")
        return
    click.echo()
    for u in users:
        if u.is_disabled:
            state = click.style("inactive", fg="red")
        elif u.must_reset_password:
            state = click.style("new password", fg="yellow")
        elif u.awaiting_email_verification:
            state = click.style("unconfirmed", fg="yellow")
        else:
            state = click.style("active", fg="green")
        kind = click.style(" service", fg="cyan") if u.is_service_account else ""
        click.echo(
            f"  #{u.id:<4} {u.email or '(no email)':<32} {u.role:<10} [{state}]{kind}"
        )
    click.echo()


@click.command("create-user")
@click.argument("email")
@click.option(
    "--password",
    default=None,
    envvar="AUTH_NEW_USER_PASSWORD",
    show_envvar=True,
    help="Password for the new user. Asked for, without echo, when omitted. "
    "For scripts, set AUTH_NEW_USER_PASSWORD instead of passing it here, so it "
    "stays out of the shell history and the process list.",
)
@click.option(
    "--role",
    default="user",
    show_default=True,
    help=f"Role consumed by role_required() gates, one of {', '.join(ROLES)}.",
)
def create_user(email, password, role):
    """Create a user who can sign in right away.

    The way to get the first account into a production database, which
    starts empty: the deployment does not run the development seeders. With
    the product deployed, from the CLI container:

        splent feature:auth create-user admin@example.com --role admin

    Refuses an email that already has an account, before asking for any
    password.
    """
    from splent_io.splent_feature_auth.services import AuthenticationService

    email = (email or "").strip()
    role = _known_role(role or "user", "'--role'")
    service = AuthenticationService()
    if not service.is_email_available(email):
        raise click.ClickException(f"A user with email '{email}' already exists.")
    if password is None:
        password = click.prompt("Password", hide_input=True, confirmation_prompt=True)
    if not password:
        raise click.ClickException("The password cannot be empty.")
    _check_password(password)
    try:
        service.create_account(email=email, password=password, role=role, active=True)
    except ValueError as e:
        raise click.ClickException(str(e))
    click.secho(f"  Created user {email} with role {role}.", fg="green")


@click.command("set-role")
@click.argument("email")
@click.argument("role")
def set_role(email, role):
    """Change ANY user's role, by email. ROLE is one of admin, staff, user.

    The counterpart of the role backfill: after upgrading, demote the
    accounts that should not keep administrative access and promote the
    real staff.
    """
    role = _known_role(role, "'ROLE'")
    user = _account(email)
    previous, user.role = user.role, role
    db.session.commit()
    click.secho(f"  {email}: role {previous} -> {role}.", fg="green")


@click.command("set-service-account")
@click.argument("email")
@click.option(
    "--off",
    is_flag=True,
    help="Make it a person's account again.",
)
def set_service_account(email, off):
    """Mark ANY account as one a program signs in with, by email.

    A marketplace's client or a CI job, not a person. auth treats it like
    any other account; other features may spare it what would cut the
    program off, such as revoking its API tokens when its password changes
    or it is switched off (models.User.is_service_account). --off makes it
    a person's account again.
    """
    user = _account(email)
    user.is_service_account = not off
    db.session.commit()
    kind = "a person's account" if off else "a service account"
    click.secho(f"  {email} is now {kind}.", fg="green")


@click.command("require-password-reset")
@click.argument("email")
@click.option(
    "--off",
    is_flag=True,
    help="Let the account sign in with the password it has again.",
)
def require_password_reset(email, off):
    """Make ANY account choose a new password before it signs in, by email.

    The account cannot sign in, and its sessions end, until its owner sets
    a new password with a reset link, which signing in with the current
    one mails when the product resets passwords
    (models.User.must_reset_password). Setting a password with
    set-password clears it too. --off lets the account sign in with the
    password it has again.
    """
    user = _account(email)
    user.must_reset_password = not off
    db.session.commit()
    if off:
        click.secho(f"  {email} signs in with its password again.", fg="green")
    else:
        click.secho(
            f"  {email} has to choose a new password before it signs in.",
            fg="green",
        )


@click.command("purge-tokens")
def purge_tokens():
    """Remove the expired one-time links (reset, confirmation)."""
    from splent_io.splent_feature_auth.tokens import OneTimeTokenService

    removed = OneTimeTokenService().purge()
    db.session.commit()
    click.secho(f"  Removed {removed} expired token(s).", fg="green")


cli_commands = [
    set_password,
    list_users,
    create_user,
    set_role,
    set_service_account,
    require_password_reset,
    purge_tokens,
]
