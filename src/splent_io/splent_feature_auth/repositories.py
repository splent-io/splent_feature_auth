from sqlalchemy import or_

from splent_io.splent_feature_auth.models import User, canonical_email
from splent_framework.repositories.BaseRepository import BaseRepository


class UserRepository(BaseRepository):
    def __init__(self):
        super().__init__(User)

    def create(self, commit: bool = True, **kwargs):
        password = kwargs.pop("password")
        usable = kwargs.pop("has_usable_password", True)
        instance = self.model(**kwargs)
        if usable is False:
            instance.set_unusable_password()
        else:
            instance.set_password(password)
        self.session.add(instance)
        if commit:
            self.session.commit()
        else:
            self.session.flush()
        return instance

    def find_by_email(self, email: str | None):
        """The account the address belongs to, in any state, or None.

        Compared on the canonical form, byte for byte (models.canonical_email),
        never under the column's collation: MariaDB's ignores accents, so
        "üser@example.com" used to find user@example.com.
        """
        canonical = canonical_email(email)
        if canonical is None:
            return None
        return self.model.query.filter(self.model.email_canonical == canonical).first()

    def get_by_email(self, email: str, active: bool = True):
        """The account the address belongs to, among those that may sign in
        (``active=True``) or those that may not (``active=False``)."""
        canonical = canonical_email(email)
        if canonical is None:
            return None
        return self.model.query.filter(
            self.model.email_canonical == canonical,
            self.model.active == bool(active),
        ).first()

    def email_exists(self, email: str) -> bool:
        """Whether the address is taken, in any account state.

        get_by_email filters on active because login must ignore disabled
        accounts. Availability is a different question: an account can be
        inactive (switched off, or waiting for its address to be confirmed),
        and an active-only check reports its address as free, so the insert
        then dies on the unique index.

        The canonical form answers for the address, and the plain column is
        asked too: its unique index compares under the table's collation,
        which also refuses an accented spelling of a taken address, and a
        check that said yes there would end in that refusal.
        """
        canonical = canonical_email(email)
        if canonical is None:
            return False
        plain = (email or "").strip()
        return (
            self.model.query.filter(
                or_(
                    self.model.email_canonical == canonical,
                    self.model.email == plain,
                )
            ).first()
            is not None
        )
