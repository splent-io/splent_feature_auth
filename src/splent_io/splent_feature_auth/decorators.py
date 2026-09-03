from functools import wraps

from flask import abort, redirect
from flask_login import current_user, login_required  # noqa: F401
from splent_framework.decorators.decorators import (  # noqa: F401
    pass_or_abort,
    role_required,
)


def guest_required(f):
    """Require that the user is NOT authenticated (e.g., login/signup pages).

    A signed-in reader who reaches one of these is sent to the landing page,
    not shown a 404. Someone opening a bookmarked /login, or pressing Back
    right after signing in, has done nothing wrong and the site has a
    perfectly good page for them; a "not found" on a URL that plainly exists
    reads as the site being broken.
    """

    @wraps(f)
    def wrapper(*args, **kwargs):
        if current_user.is_authenticated:
            # Imported here because routes imports this module.
            from splent_io.splent_feature_auth.routes import landing_url

            return redirect(landing_url())
        return f(*args, **kwargs)

    return wrapper


def active_required(f):
    """Require that the user is authenticated AND active (user.active == True)."""

    @login_required
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not current_user.active:
            abort(403)
        return f(*args, **kwargs)

    return wrapper


def owner_required(model, url_param="id", owner_field="user_id"):
    """Require that the current user owns the resource.

    Args:
        model: SQLAlchemy model class (e.g., Note).
        url_param: Name of the URL parameter with the resource ID (e.g., "note_id").
        owner_field: Name of the model field that stores the owner's user ID.

    Usage::

        @notes_bp.route("/notes/<int:note_id>/edit")
        @owner_required(Note, "note_id")
        def edit(note_id):
            ...
    """

    def decorator(f):
        @login_required
        @wraps(f)
        def wrapper(*args, **kwargs):
            resource_id = kwargs.get(url_param)
            if resource_id is None:
                abort(400)
            resource = model.query.get_or_404(resource_id)
            if getattr(resource, owner_field) != current_user.id:
                abort(403)
            return f(*args, **kwargs)

        return wrapper

    return decorator
