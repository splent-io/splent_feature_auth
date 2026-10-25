"""What an account's export holds: auth's part and every feature's (ID-13).

My account hands its owner their data as one JSON file
(/account/export), the copy the right of access and portability asks for.
auth writes what it keeps of the account, and every feature that keeps
something of the person adds its part by registering an exporter, from
its ``init_feature``::

    from splent_io.splent_feature_auth.account_data import register_account_exporter

    def my_reports(user):
        return [report.to_dict() for report in Report.query.filter_by(user_id=user.id)]

    def init_feature(app):
        register_account_exporter("reports", my_reports)

An exporter takes the account and returns what JSON can hold (dicts,
lists, strings, numbers, booleans, None; a datetime is written in ISO
8601). Its key is the key of its part in the file. It exports what the
person gave or what is about them, never a secret: no password hash, no
token, no other person's data.

A feature that requires auth imports this module. One where auth is
optional looks it up by name, as legal's registry is, and an auth older
than this module has no export to add to.

Like the other registries, it is filled once at startup and read while
serving. Registering a key again replaces its exporter, so an app built
twice in one process (the tests) does not export a part twice. An exporter
that fails is logged, and the file says which parts are missing
(``incomplete``) instead of failing whole.
"""

import logging
from datetime import date, datetime, timezone

logger = logging.getLogger(__name__)

#: The key of auth's own part.
ACCOUNT_KEY = "account"

_exporters: dict = {}


def register_account_exporter(key: str, exporter) -> None:
    """Add ``exporter(user)`` to every account's export, under ``key``.

    Raises:
        ValueError: on an empty key, or auth's own (ACCOUNT_KEY), or the
            keys the file itself uses.
        TypeError: when ``exporter`` is not callable.
    """
    if not isinstance(key, str) or not key.strip():
        raise ValueError("An account exporter needs a non-empty key.")
    if key in (ACCOUNT_KEY, "exported_at", "incomplete"):
        raise ValueError(f"{key!r} is a key the export itself writes.")
    if not callable(exporter):
        raise TypeError(
            f"register_account_exporter needs a function of (user), not {exporter!r}."
        )
    _exporters[key] = exporter


def remove_account_exporter(key: str) -> None:
    """Stop exporting ``key``. Nothing happens when it was never registered."""
    _exporters.pop(key, None)


def account_exporters() -> dict:
    """The registered exporters, by key, in registration order."""
    return dict(_exporters)


def account_part(user) -> dict:
    """What auth keeps of the account: never its password, its tokens or
    its session version."""
    return {
        "id": user.id,
        "email": user.email,
        "pending_email": user.pending_email,
        "role": user.role,
        "created_at": user.created_at,
        "email_verified_at": user.email_verified_at,
        "email_verified_via": user.email_verified_via,
        "account_origin": user.account_origin,
        "has_password": bool(user.has_usable_password),
        "last_login_at": user.last_login_at,
        "password_changed_at": user.password_changed_at,
        "disabled_at": user.disabled_at,
        "is_service_account": bool(user.is_service_account),
    }


def export_account(user) -> dict:
    """The whole export of ``user``: when it was made, auth's part and every
    registered feature's, ready for json.dumps."""
    export = {
        "exported_at": datetime.now(timezone.utc),
        ACCOUNT_KEY: account_part(user),
    }
    incomplete = []
    for key, exporter in account_exporters().items():
        try:
            export[key] = exporter(user)
        except Exception:
            logger.exception(
                "auth: the %r part of account %s's export failed", key, user.id
            )
            incomplete.append(key)
    if incomplete:
        export["incomplete"] = incomplete
    return _jsonable(export)


def _jsonable(value):
    """``value`` with every date and datetime written in ISO 8601 (UTC for
    the naive ones, which is how every DateTime column here stores them)."""
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(v) for v in value]
    return value
