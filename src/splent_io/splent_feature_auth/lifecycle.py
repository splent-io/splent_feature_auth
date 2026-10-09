"""Announce account deletions to the features that hold data for them.

The announcement is made from the database session, just before it flushes,
rather than from AuthenticationService.delete_account: the admin panel's
generic CRUD and the terminal delete a User with the session directly and
know nothing about auth, and a feature whose rows point at the account must
hear about those deletions too, or the database refuses them.
"""

from flask import current_app, has_app_context
from sqlalchemy import event

from splent_framework.db import db
from splent_io.splent_feature_auth.models import User
from splent_io.splent_feature_auth.signals import user_deleting


def announce_deleted_users(session, flush_context, instances):
    """Send user-deleting for every account this flush is about to delete."""
    leaving = [obj for obj in session.deleted if isinstance(obj, User)]
    if not leaving:
        return
    sender = current_app._get_current_object() if has_app_context() else None
    # A receiver looks up its own rows, and a lookup must not try to flush
    # the session that is in the middle of flushing.
    with session.no_autoflush:
        for user in leaving:
            user_deleting.send(sender, user=user, session=session)


def install() -> None:
    """Listen on the shared session, once however many apps are created."""
    if not event.contains(db.session, "before_flush", announce_deleted_users):
        event.listen(db.session, "before_flush", announce_deleted_users)
