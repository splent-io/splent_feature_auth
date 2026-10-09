from datetime import datetime

from flask_login import UserMixin
import pytz
from splent_framework.db import db
from werkzeug.security import generate_password_hash, check_password_hash


# The shared authorization vocabulary, in order of privilege. role_required()
# gates compare against these names, so a product adds a role by using it in
# a gate and here, never in a migration.
ROLES = ("admin", "staff", "user")


class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)

    email = db.Column(db.String(256), unique=True, nullable=True)
    password = db.Column(db.String(256), nullable=False)
    created_at = db.Column(
        db.DateTime, nullable=False, default=lambda: datetime.now(pytz.utc)
    )
    active = db.Column(db.Boolean, default=True, nullable=False)
    # Shared authorization vocabulary consumed by role_required(). Least
    # privilege by default. The migration that adds it gives pre-existing rows
    # the role in AUTH_MIGRATION_LEGACY_ROLE (see auth0002_role).
    role = db.Column(
        db.String(32), default="user", server_default="user", nullable=False
    )

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        if "password" in kwargs:
            self.set_password(kwargs["password"])

    def __repr__(self):
        return f"<User {self.email}>"

    def has_role(self, *roles) -> bool:
        return self.role in roles

    def set_password(self, password):
        self.password = generate_password_hash(password)

    def check_password(self, password):
        # A row written past this model (an INSERT by hand, an import, an
        # old panel that stored the clear text) holds something that is not
        # a hash. werkzeug raises on that, which turned the login page into a
        # 500 for exactly the accounts an admin had just created. A password
        # that cannot be checked is simply wrong.
        try:
            return check_password_hash(self.password or "", password)
        except (ValueError, TypeError):
            return False

    def temp_folder(self) -> str:
        import os
        from splent_framework.configuration.configuration import uploads_folder_name

        return os.path.join(uploads_folder_name(), "temp", str(self.id))
