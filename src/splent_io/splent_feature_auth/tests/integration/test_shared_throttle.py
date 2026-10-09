"""
Integration tests: the login throttle is one count for every worker.

Gunicorn runs each worker as its own process with its own application and
its own connection pool. Here two application instances are created
independently, each with its own engine, and play two workers: whatever one
records, the other has to see, through the database alone.

The per process fallback counters are module level, so the two instances in
this one test process would share them. Every test checks they stayed empty,
which is what proves the count went through the database.
"""

import threading

import pytest
import sqlalchemy as sa

from splent_framework.db import db
from splent_framework.nav.nav_registry import (
    clear_nav_items,
    get_nav_items,
    register_nav_item,
)
from splent_framework.utils.app_loader import get_create_app_in_testing_mode
from splent_io.splent_feature_auth.models import ThrottleFailure
from splent_io.splent_feature_auth.throttle import (
    bucket_key,
    login_account_throttle,
    login_address_throttle,
)

EMAIL = "user1@example.com"
PASSWORD = "1234"


@pytest.fixture
def workers(test_client):
    """Two independently created application instances on one database."""
    first = test_client.application
    nav_snapshot = get_nav_items()
    second = get_create_app_in_testing_mode()
    try:
        yield first, second
    finally:
        with second.app_context():
            db.engine.dispose()
        clear_nav_items()
        for item in nav_snapshot:
            register_nav_item(**item)


def _engine(app):
    with app.app_context():
        return db.engine


def _rows(app):
    with app.app_context():
        with db.engine.connect() as connection:
            return connection.execute(
                sa.select(sa.func.count()).select_from(ThrottleFailure.__table__)
            ).scalar_one()


def _nothing_counted_in_the_process():
    assert login_address_throttle.size() == 0
    assert login_account_throttle.size() == 0


def test_the_two_workers_do_not_share_a_connection_pool(workers):
    first, second = workers
    assert first is not second
    assert _engine(first) is not _engine(second)


def test_a_failure_recorded_by_one_worker_is_seen_by_the_other(workers):
    first, second = workers
    key = bucket_key("address", "10.9.0.1", EMAIL)

    for index in range(login_address_throttle.max_attempts):
        with (first if index % 2 else second).app_context():
            login_address_throttle.record_failure(key)

    with first.app_context():
        assert login_address_throttle.retry_after(key) > 0
    with second.app_context():
        assert login_address_throttle.retry_after(key) > 0
    _nothing_counted_in_the_process()


def test_a_success_on_one_worker_clears_the_other(workers):
    first, second = workers
    key = bucket_key("account", EMAIL)
    with first.app_context():
        for _ in range(login_account_throttle.max_attempts):
            login_account_throttle.record_failure(key)

    with second.app_context():
        login_account_throttle.clear(key)
    with first.app_context():
        assert login_account_throttle.retry_after(key) == 0


def test_guessing_across_workers_is_refused_after_one_budget(workers, auth_test_user):
    """The rehearsal's case: attempts spread over workers, one budget in all.

    With the counters in each process, seventeen workers gave a guesser
    seventeen budgets. Alternating between two workers here must not double
    the one budget there is.
    """
    first, second = workers
    clients = (first.test_client(), second.test_client())
    budget = login_address_throttle.max_attempts

    statuses = [
        clients[index % 2]
        .post(
            "/login",
            data={"email": EMAIL, "password": f"guess {index}"},
            environ_overrides={"REMOTE_ADDR": "10.9.0.2"},
        )
        .status_code
        for index in range(budget + 2)
    ]

    assert statuses[:budget] == [200] * budget
    assert statuses[budget:] == [429, 429]
    _nothing_counted_in_the_process()


def test_concurrent_failures_are_all_counted(workers):
    """Every failure is its own INSERT, so no worker overwrites another's."""
    first, second = workers
    key = bucket_key("account", "busy@example.com")
    threads_per_worker, failures_per_thread = 4, 10
    errors = []

    def record(app):
        try:
            with app.app_context():
                for _ in range(failures_per_thread):
                    login_account_throttle.record_failure(key)
        except Exception as error:  # surfaced below, a thread cannot fail a test
            errors.append(error)

    threads = [
        threading.Thread(target=record, args=(app,))
        for app in (first, second)
        for _ in range(threads_per_worker)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    assert _rows(first) == 2 * threads_per_worker * failures_per_thread
    _nothing_counted_in_the_process()
