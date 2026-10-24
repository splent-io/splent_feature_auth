"""A page that holds a token sends it nowhere else (ID-14).

keep_token_private sends no Referer, keeps no copy and runs no script of
another site, beside whatever policy the product sends.
"""

from flask import Flask, Response

from splent_io.splent_feature_auth.tokens import TOKEN_PAGE_SCRIPTS, keep_token_private


def _headers(**config):
    app = Flask(__name__)
    app.config.update(config)
    with app.test_request_context("/reset/password/abc"):
        return keep_token_private(Response("page")).headers


def test_no_referer_no_copy_and_no_other_site_s_scripts():
    headers = _headers()
    assert headers["Referrer-Policy"] == "no-referrer"
    assert headers["Cache-Control"] == "no-store"
    assert headers.getlist("Content-Security-Policy") == [TOKEN_PAGE_SCRIPTS]
    assert "'self'" in TOKEN_PAGE_SCRIPTS


def test_the_product_s_policy_still_applies():
    headers = _headers(SPLENT_CONTENT_SECURITY_POLICY="default-src 'self'")
    assert headers.getlist("Content-Security-Policy") == [
        "default-src 'self'",
        TOKEN_PAGE_SCRIPTS,
    ]


def test_a_policy_the_product_only_reports_is_left_to_the_framework():
    headers = _headers(
        SPLENT_CONTENT_SECURITY_POLICY="default-src 'self'", SPLENT_CSP_REPORT_ONLY=True
    )
    assert headers.getlist("Content-Security-Policy") == [TOKEN_PAGE_SCRIPTS]
