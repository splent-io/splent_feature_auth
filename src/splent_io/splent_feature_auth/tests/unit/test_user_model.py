from splent_io.splent_feature_auth.models import User


def test_password_is_hashed_by_the_constructor():
    user = User(email="a@example.com", password="secret")
    assert user.password != "secret"
    assert user.check_password("secret") is True
    assert user.check_password("other") is False


def test_a_stored_clear_text_password_never_matches_and_never_raises():
    # What an INSERT by hand or an old panel leaves behind. It used to make
    # werkzeug raise, and the login page answered 500 to that account.
    user = User(email="a@example.com")
    user.password = "secret"
    assert user.check_password("secret") is False


def test_an_empty_or_missing_hash_is_a_wrong_password():
    user = User(email="a@example.com")
    user.password = ""
    assert user.check_password("anything") is False
    user.password = None
    assert user.check_password("anything") is False
