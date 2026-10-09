"""The public header's sign-in control keeps its name.

A skin that draws its own account control (skin_store) removes this one
with remove_template_hook("layout.nav.end", auth_hooks.public_nav_account).
Renaming the function would leave both controls in the header with nothing
failing, so the name is pinned here. The registry itself is not asserted on:
in a product with such a skin the hook has rightly been removed from it.
"""

import inspect

from splent_io.splent_feature_auth import hooks as auth_hooks


def test_the_public_nav_hook_is_public_nav_account():
    assert auth_hooks.public_nav_account.__name__ == "public_nav_account"


def test_it_is_the_function_registered_on_the_public_nav():
    source = inspect.getsource(auth_hooks)
    assert 'register_template_hook("layout.nav.end", public_nav_account)' in source
