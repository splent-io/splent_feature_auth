"""Anyone not logged in who meets a protected page is sent to the login form.

The gate's message used to be a lazy string, which flash() stored in the
session as is. A Redis-backed session cannot serialise a LazyString, so the
redirect never happened: every protected page answered 500 instead.
"""


def test_protected_page_redirects_with_a_plain_string_message(test_client):
    response = test_client.get("/account")

    assert response.status_code == 302
    assert "/login" in response.headers["Location"]
    with test_client.session_transaction() as session:
        flashes = session.get("_flashes", [])
    assert flashes
    category, message = flashes[-1]
    assert category == "warning"
    assert type(message) is str
