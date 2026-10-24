"""
Signals emitted by the auth feature.

Other features can listen to these signals to react to auth events
without importing auth's internal modules.

``user-registered``
    Sent right after public signup creates an account, with ``user`` and
    whatever else the signup form posted (a profile feature reads the name
    from there, a confirmation feature sends its e-mail). Signup never passes
    on fields named ``role``, ``active``, ``user`` or ``sender``. The first
    two are not the visitor's to choose and the last two are the signal's own.

    E-mail confirmation plugs in here. A feature that confirms addresses
    registers a service named ``ConfirmemailService``
    (``services.EMAIL_CONFIRMATION_SERVICE``) and listens to this signal to
    send its e-mail. While such a service is registered, signup creates the
    account inactive and that feature activates it when the link is followed.
    Without one, the account opens at once.

``user-deleting``
    Sent while an account is being deleted, before the row goes, with
    ``user`` and ``session``. A feature that keeps rows pointing at the
    account removes them through that ``session`` (``session.delete(row)``,
    never a commit), so they go in the same transaction as the account and a
    refusal rolls everything back. It is sent from the session itself, so it
    covers every way an account is deleted: the accounts screen, the admin
    panel's generic CRUD, the terminal. A bulk ``query.delete()`` bypasses the
    session and is not announced.

    Example, in a feature's ``signals.py``::

        @connect_signal("user-deleting", "splent_feature_apikeys")
        def forget_tokens(sender, user, session, **kwargs):
            for token in session.query(ApiToken).filter_by(user_id=user.id):
                session.delete(token)

``user-password-changed``
    Sent while an account that had a password of its own is given a new one,
    with ``user`` and ``session``, before the row is written. A first
    password set by an account whose password nobody knew (one a provider
    opened, ``has_usable_password`` False) is not announced: it is no sign
    that an old one leaked. Taking the password away (set_unusable_password
    on an account that had one) is, since the old one stops working. The
    same hash written back (a form that posts it as it was) is not.

``user-disabled`` and ``user-enabled``
    Sent while an account is switched off (``disabled_at`` goes from nothing
    to a time) or on again (from a time to nothing), with ``user`` and
    ``session``. An account created switched off is announced by neither.

    The three are sent from the session, like ``user-deleting``, so they
    cover every way the change is made: a reset link, My account, the
    accounts screen, the admin panel's generic CRUD, the terminal. A bulk
    ``query.update()`` bypasses the session and is not announced. A receiver
    writes through ``session`` and never commits, so its rows go in the same
    transaction as the change and a rollback undoes both. Anything outside
    the database (a mail) waits for the commit, for instance by enqueueing a
    task (splent_framework.tasks), which waits for it and is dropped on a
    rollback.

    A service account (``user.is_service_account``, see models.User) is
    announced like any other. A receiver that would cut a machine client
    off (revoking its API tokens) leaves it alone, since a password reset or
    a switch off meant for the person behind it must not break the client.

    Example, in a feature's ``signals.py``::

        @connect_signal("user-password-changed", "splent_feature_apikeys")
        def revoke_tokens(sender, user, session, **kwargs):
            if user.is_service_account:
                return
            for token in session.query(ApiToken).filter_by(user_id=user.id):
                token.revoked_at = utcnow()
"""

from splent_framework.signals.signal_utils import define_signal

user_registered = define_signal("user-registered", "splent_feature_auth")
user_deleting = define_signal("user-deleting", "splent_feature_auth")
user_password_changed = define_signal("user-password-changed", "splent_feature_auth")
user_disabled = define_signal("user-disabled", "splent_feature_auth")
user_enabled = define_signal("user-enabled", "splent_feature_auth")
