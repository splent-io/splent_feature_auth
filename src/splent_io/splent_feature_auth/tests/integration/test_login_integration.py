def test_login_sets_session_cookie(test_client, auth_test_user):
    response = test_client.post(
        "/login",
        data={"email": "user1@example.com", "password": "1234"},
    )

    # The landing page belongs to whichever feature the product chose, so
    # the session is checked on a page of auth's own: /account needs one.
    assert response.status_code == 302
    cookie = test_client.application.config["SESSION_COOKIE_NAME"]
    assert test_client.get_cookie(cookie) is not None
    assert test_client.get("/account").status_code == 200
