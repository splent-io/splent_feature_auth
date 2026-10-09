from splent_io.splent_feature_auth.models import User
from splent_framework.repositories.BaseRepository import BaseRepository


class UserRepository(BaseRepository):
    def __init__(self):
        super().__init__(User)

    def create(self, commit: bool = True, **kwargs):
        password = kwargs.pop("password")
        instance = self.model(**kwargs)
        instance.set_password(password)
        self.session.add(instance)
        if commit:
            self.session.commit()
        else:
            self.session.flush()
        return instance

    def get_by_email(self, email: str, active: bool = True):
        return self.model.query.filter_by(email=email, active=active).first()

    def email_exists(self, email: str) -> bool:
        """Whether the address is taken, in any account state.

        get_by_email filters on active because login must ignore disabled
        accounts. Availability is a different question: an account can be
        inactive (switched off, or waiting for its address to be confirmed),
        and an active-only check reports its address as free, so the insert
        then dies on the unique index.
        """
        return self.model.query.filter_by(email=email).first() is not None
