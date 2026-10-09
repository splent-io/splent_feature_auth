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
"""

from splent_framework.signals.signal_utils import define_signal

user_registered = define_signal("user-registered", "splent_feature_auth")
user_deleting = define_signal("user-deleting", "splent_feature_auth")
