"""
Unit tests for the ``next`` a login may honour.

flask-login sends a reader who met a gate to /login?next=<the page>. The
login must take the reader there afterwards, and must not become an open
redirect in the process: only a path on this site qualifies, and anything
else is quietly ignored, never refused with an error, since the reader did
not write it.
"""

import pytest

from splent_io.splent_feature_auth.routes import safe_next_url


@pytest.mark.parametrize(
    "candidate",
    [
        "/",
        "/admin/courses",
        "/courses/1?tab=notes#top",
        "  /admin/courses  ",
    ],
)
def test_a_path_on_this_site_is_honoured(candidate):
    assert safe_next_url(candidate) == candidate.strip()


@pytest.mark.parametrize(
    "candidate",
    [
        None,
        "",
        "admin/courses",
        "https://elsewhere.example/admin",
        "http://elsewhere.example",
        "//elsewhere.example/admin",
        "/\\elsewhere.example",
        "javascript:alert(1)",
        "/admin\ncourses",
        "/admin\r\nLocation: https://elsewhere.example",
        42,
    ],
)
def test_anything_else_is_ignored(candidate):
    assert safe_next_url(candidate) is None
