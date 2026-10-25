"""The registry of what an account's export holds (account_data.py, ID-13),
and the pages legal keeps open for an account's rights."""

import sys
import types
from datetime import datetime

import pytest

from splent_io.splent_feature_auth import _keep_the_rights_open, account_data


@pytest.fixture
def exporters(monkeypatch):
    monkeypatch.setattr(account_data, "_exporters", {})


class _Account:
    id = 7
    email = "ada@example.com"
    pending_email = None
    role = "user"
    created_at = datetime(2026, 1, 2, 3, 4, 5)
    email_verified_at = None
    email_verified_via = None
    account_origin = "local"
    has_usable_password = True
    last_login_at = None
    password_changed_at = None
    disabled_at = None
    is_service_account = False
    password = "scrypt:secret-hash"
    session_version = 3


def test_a_key_registered_again_replaces_its_exporter(exporters):
    account_data.register_account_exporter("reports", lambda user: 1)
    account_data.register_account_exporter("reports", lambda user: 2)

    assert account_data.export_account(_Account())["reports"] == 2


@pytest.mark.parametrize("key", ["", "  ", "account", "exported_at", "incomplete"])
def test_the_keys_of_the_file_itself_are_refused(exporters, key):
    with pytest.raises(ValueError):
        account_data.register_account_exporter(key, lambda user: None)


def test_an_exporter_must_be_callable(exporters):
    with pytest.raises(TypeError):
        account_data.register_account_exporter("reports", "not a function")


def test_dates_are_iso_8601_in_utc(exporters):
    export = account_data.export_account(_Account())

    assert export["account"]["created_at"] == "2026-01-02T03:04:05+00:00"


def test_the_account_part_carries_no_secret(exporters):
    part = account_data.export_account(_Account())["account"]

    assert "password" not in part
    assert "session_version" not in part
    assert part["has_password"] is True


def test_a_removed_exporter_is_not_called(exporters):
    account_data.register_account_exporter("reports", lambda user: 1)
    account_data.remove_account_exporter("reports")
    account_data.remove_account_exporter("never-there")

    assert "reports" not in account_data.export_account(_Account())


def test_legal_keeps_deleting_and_exporting_open(monkeypatch):
    kept = []
    registry = types.ModuleType("splent_io.splent_feature_legal.registry")
    registry.register_gate_exemption = kept.append
    monkeypatch.setitem(
        sys.modules, "splent_io.splent_feature_legal.registry", registry
    )

    _keep_the_rights_open()

    assert kept == ["auth.delete_account", "auth.export_account"]
