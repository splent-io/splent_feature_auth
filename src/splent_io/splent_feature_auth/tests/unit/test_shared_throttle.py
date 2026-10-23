"""
Unit tests for the shared login throttle and the store behind it.

The store runs against an in-memory SQLite database here, so these need no
product. The same code runs against the product's MariaDB in the integration
tests, where two app instances share one count.

Time is passed in explicitly so the sliding window is exercised without any
waiting.
"""

import logging

import pytest
import sqlalchemy as sa
from sqlalchemy.pool import StaticPool

from splent_io.splent_feature_auth import throttle as throttle_module
from splent_io.splent_feature_auth.models import ThrottleFailure
from splent_io.splent_feature_auth.throttle import (
    DatabaseThrottleStore,
    SharedThrottle,
    SlidingWindowThrottle,
    bucket_key,
)

SECRET = "test secret"
KEY = bucket_key("address", "10.0.0.1", "someone@example.com")


def _engine(with_table=True):
    engine = sa.create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    if with_table:
        ThrottleFailure.__table__.create(engine)
    return engine


def _rows(engine):
    with engine.connect() as connection:
        return connection.execute(sa.select(ThrottleFailure.__table__)).all()


@pytest.fixture
def engine():
    return _engine()


@pytest.fixture
def store(engine):
    return DatabaseThrottleStore(engine, SECRET)


@pytest.fixture(autouse=True)
def warn_again(monkeypatch):
    """The fallback warns once per process; every test starts unwarned."""
    monkeypatch.setattr(throttle_module, "_fallback_warned", False)


def shared(store, max_attempts=3, window=60):
    return SharedThrottle(
        "test", max_attempts=max_attempts, window_seconds=window, store=store
    )


def spent(throttle, key, times, now):
    for _ in range(times):
        throttle.record_failure(key, now=now)


# ── The store keeps digests, never what the caller sent ──────────────


def test_the_store_keeps_a_digest_of_the_key_never_the_key(engine, store):
    address = "203.0.113.77"
    email = "victim@example.com"
    throttle = shared(store)

    throttle.record_failure(f"{address}|{email}", now=100.0)

    (row,) = _rows(engine)
    assert address not in row.bucket
    assert email not in row.bucket
    assert len(row.bucket) == 64


def test_the_digest_is_keyed_by_the_product_secret(engine):
    """A plain sha256 of an IPv4 address is reversed by trying all 2**32.

    Keyed with the product's SECRET_KEY, a dump of the table says nothing
    about who failed to log in.
    """
    one = DatabaseThrottleStore(engine, "one secret").digest("test", KEY)
    other = DatabaseThrottleStore(engine, "another secret").digest("test", KEY)

    assert one != other


def test_throttles_with_different_names_never_share_a_bucket(store):
    login = SharedThrottle("login", max_attempts=3, window_seconds=60, store=store)
    api = SharedThrottle("api", max_attempts=3, window_seconds=60, store=store)

    spent(login, KEY, 3, now=100.0)

    assert login.retry_after(KEY, now=100.0) > 0
    assert api.retry_after(KEY, now=100.0) == 0


# ── The sliding window, counted in the database ──────────────────────


def test_a_caller_with_no_history_is_allowed(store):
    assert shared(store).retry_after(KEY, now=100.0) == 0


def test_failures_below_the_budget_do_not_block(store):
    throttle = shared(store)
    spent(throttle, KEY, 2, now=100.0)
    assert throttle.retry_after(KEY, now=100.0) == 0


def test_spending_the_budget_blocks_the_caller(store):
    throttle = shared(store)
    spent(throttle, KEY, 3, now=100.0)
    assert throttle.retry_after(KEY, now=100.0) > 0


def test_the_block_names_how_long_to_wait(store):
    throttle = shared(store)
    spent(throttle, KEY, 3, now=100.0)
    # The failures leave the window at t=160.
    assert 30 <= throttle.retry_after(KEY, now=130.0) <= 31


def test_the_wait_is_for_the_slot_that_frees_first(store):
    """With failures spread out, the caller waits for the oldest one only."""
    throttle = shared(store)
    throttle.record_failure(KEY, now=100.0)
    throttle.record_failure(KEY, now=110.0)
    throttle.record_failure(KEY, now=120.0)

    # The one at t=100 leaves the window at t=160 and frees a slot.
    assert 39 <= throttle.retry_after(KEY, now=121.0) <= 40


def test_an_overshoot_still_names_the_right_wait(store):
    """Two workers can both pass the check and both record, so a bucket can
    hold more than the budget. The caller then waits until enough failures
    have left the window to bring it back under, not just the first."""
    throttle = shared(store)
    for at in (100.0, 110.0, 120.0, 130.0):
        throttle.record_failure(KEY, now=at)

    # Three must remain under a budget of three, so two have to leave: the
    # second one leaves at t=170.
    assert 39 <= throttle.retry_after(KEY, now=131.0) <= 40


def test_the_window_slides_and_frees_the_caller(store):
    throttle = shared(store)
    spent(throttle, KEY, 3, now=100.0)
    assert throttle.retry_after(KEY, now=161.0) == 0


# Clocks that are not on a whole second, as time.time() never is: the
# failures at one instant, and the refusal at that instant or a moment later.
FRACTIONAL = [
    (100.3, 100.3),
    (100.3, 100.35),
    (100.0, 100.001),
    (100.999, 100.999),
    (100.999, 101.2),
]


@pytest.mark.parametrize("failed_at, refused_at", FRACTIONAL)
def test_the_wait_is_never_longer_than_the_window(store, failed_at, refused_at):
    """The expiry stored rounded up and the wait rounded up again said 61
    seconds for a window of 60, and Retry-After: 901 on the login form."""
    throttle = shared(store, window=60)
    spent(throttle, KEY, 3, now=failed_at)

    assert 0 < throttle.retry_after(KEY, now=refused_at) <= 60


@pytest.mark.parametrize("failed_at, refused_at", FRACTIONAL)
def test_waiting_what_the_refusal_says_is_enough(store, failed_at, refused_at):
    throttle = shared(store, window=60)
    spent(throttle, KEY, 3, now=failed_at)

    wait = throttle.retry_after(KEY, now=refused_at)

    assert throttle.retry_after(KEY, now=refused_at + wait) == 0


def test_a_failure_counts_for_no_longer_than_the_window(store):
    throttle = shared(store, window=60)
    spent(throttle, KEY, 3, now=100.5)

    assert throttle.retry_after(KEY, now=159.9) > 0
    assert throttle.retry_after(KEY, now=160.5) == 0


def test_a_worker_whose_clock_lags_names_no_more_than_the_window(store):
    """Workers on other hosts read the time from their own clocks. One
    running five seconds behind the worker that recorded the failures still
    names a wait within the window."""
    throttle = shared(store, window=60)
    spent(throttle, KEY, 3, now=105.5)

    assert throttle.retry_after(KEY, now=100.0) == 60


def test_a_success_clears_the_history(store):
    throttle = shared(store)
    spent(throttle, KEY, 3, now=100.0)
    throttle.clear(KEY)
    assert throttle.retry_after(KEY, now=100.0) == 0


def test_clearing_one_caller_leaves_the_others(store):
    throttle = shared(store)
    other = bucket_key("address", "10.0.0.2", "someone@example.com")
    spent(throttle, KEY, 3, now=100.0)
    spent(throttle, other, 3, now=100.0)

    throttle.clear(KEY)

    assert throttle.retry_after(other, now=100.0) > 0


def test_callers_are_counted_apart(store):
    throttle = shared(store)
    spent(throttle, KEY, 3, now=100.0)
    assert throttle.retry_after(bucket_key("10.0.0.2"), now=100.0) == 0


def test_a_new_budget_applies_at_once(store):
    """configure_from_app sets the budget after the throttle is built."""
    throttle = shared(store)
    spent(throttle, KEY, 3, now=100.0)

    throttle.max_attempts = 5

    assert throttle.retry_after(KEY, now=100.0) == 0


# ── Expired rows go without a cron ───────────────────────────────────


def test_expired_rows_are_removed_by_the_next_write(engine, store):
    throttle = shared(store)
    for index in range(50):
        throttle.record_failure(bucket_key(str(index)), now=100.0)
    assert len(_rows(engine)) == 50

    # One failure long after the window, and the stale rows go with it.
    throttle.record_failure(bucket_key("late"), now=1000.0)

    assert len(_rows(engine)) == 1


def test_rows_still_inside_the_window_are_kept(engine, store):
    throttle = shared(store)
    throttle.record_failure(bucket_key("recent"), now=100.0)

    throttle.record_failure(bucket_key("other"), now=130.0)

    assert len(_rows(engine)) == 2


def test_a_long_backlog_is_removed_a_batch_at_a_time(engine, store, monkeypatch):
    """Each write removes a bounded number of rows, so the request that
    happens to arrive after a flood is not the one that pays for all of it."""
    monkeypatch.setattr(throttle_module, "PURGE_BATCH", 10)
    throttle = shared(store)
    for index in range(35):
        throttle.record_failure(bucket_key(str(index)), now=100.0)

    throttle.record_failure(bucket_key("late"), now=1000.0)
    assert len(_rows(engine)) == 35 + 1 - 10

    for _ in range(3):
        throttle.record_failure(bucket_key("late"), now=1000.0)
    assert len(_rows(engine)) == 4


# ── When the table is not there yet ──────────────────────────────────


def test_a_missing_table_falls_back_to_this_process(caplog):
    """Code deployed before its migration ran must still log people in."""
    store = DatabaseThrottleStore(_engine(with_table=False), SECRET)
    throttle = shared(store)

    with caplog.at_level(logging.WARNING, logger=throttle_module.__name__):
        spent(throttle, KEY, 3, now=100.0)
        blocked = throttle.retry_after(KEY, now=100.0)

    assert blocked > 0
    assert throttle.size() == 1
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1
    assert "db:upgrade" in warnings[0].getMessage()


def test_the_fallback_warns_once_for_every_throttle_in_the_process(caplog):
    store = DatabaseThrottleStore(_engine(with_table=False), SECRET)
    first, second = shared(store), shared(store)

    with caplog.at_level(logging.WARNING, logger=throttle_module.__name__):
        spent(first, KEY, 2, now=100.0)
        spent(second, KEY, 2, now=100.0)
        second.clear(KEY)

    assert len([r for r in caplog.records if r.levelno == logging.WARNING]) == 1


def test_the_table_is_used_as_soon_as_it_appears():
    engine = _engine(with_table=False)
    throttle = shared(DatabaseThrottleStore(engine, SECRET))
    throttle.record_failure(KEY, now=100.0)

    ThrottleFailure.__table__.create(engine)
    throttle.record_failure(KEY, now=100.0)

    assert len(_rows(engine)) == 1


def test_without_an_application_the_process_counts_alone():
    """Outside any app context there is no database to ask."""
    throttle = SharedThrottle("test", max_attempts=3, window_seconds=60)
    spent(throttle, KEY, 3, now=100.0)
    assert throttle.retry_after(KEY, now=100.0) > 0
    throttle.reset()
    assert throttle.retry_after(KEY, now=100.0) == 0


# ── The per process counter the fallback uses ────────────────────────
#
# Moved here from apikeys, which keeps importing it under its old names.


def test_the_process_counter_never_grows_past_its_ceiling():
    counter = SlidingWindowThrottle(max_attempts=3, window_seconds=60, max_keys=50)
    for index in range(5_000):
        counter.record_failure(bucket_key("10.0.0.1", f"{index}@x"), now=100.0)

    assert counter.size() <= 50


@pytest.mark.parametrize("failed_at, refused_at", FRACTIONAL)
def test_the_process_counter_names_no_wait_longer_than_the_window(
    failed_at, refused_at
):
    """It truncated the wait and added a second, so a refusal at the instant
    of the last failure said 61 seconds for a window of 60."""
    counter = SlidingWindowThrottle(max_attempts=3, window_seconds=60)
    for _ in range(3):
        counter.record_failure(KEY, now=failed_at)

    wait = counter.retry_after(KEY, now=refused_at)

    assert 0 < wait <= 60
    assert counter.retry_after(KEY, now=refused_at + wait) == 0


def test_the_process_counter_sweeps_what_left_the_window():
    counter = SlidingWindowThrottle(max_attempts=3, window_seconds=60)
    for index in range(100):
        counter.record_failure(bucket_key("10.0.0.1", f"{index}@x"), now=100.0)

    counter.record_failure(bucket_key("10.0.0.1", "late@x"), now=1000.0)

    assert counter.size() == 1


def test_a_bucket_key_is_the_same_size_whatever_it_is_built_from():
    assert len(bucket_key("a")) == len(bucket_key("b" * 100_000)) == 32


def test_bucket_keys_do_not_collide_across_the_separator():
    assert bucket_key("a", "bc") != bucket_key("ab", "c")


# ── The warning, after the database answers again ───────────────────


def _warnings(caplog):
    return [r for r in caplog.records if r.levelno == logging.WARNING]


def test_the_warning_comes_back_after_the_database_answered_again(caplog):
    """A table missing at boot, then there, then gone again, says so twice.

    One warning per process used to be spent by the first hiccup, so a
    lasting fallback later in the life of the worker stayed silent.
    """
    engine = _engine(with_table=False)
    throttle = shared(DatabaseThrottleStore(engine, SECRET))

    with caplog.at_level(logging.WARNING, logger=throttle_module.__name__):
        throttle.record_failure(KEY, now=100.0)
        ThrottleFailure.__table__.create(engine)
        throttle.record_failure(KEY, now=100.0)
        ThrottleFailure.__table__.drop(engine)
        throttle.record_failure(KEY, now=100.0)

    assert len(_warnings(caplog)) == 2


class _LockedStore(DatabaseThrottleStore):
    """A store whose every call meets a lock conflict, not a missing table."""

    def _conflict(self, *args, **kwargs):
        raise sa.exc.OperationalError(
            "DELETE ...", {}, Exception(1205, "Lock wait timeout exceeded")
        )

    live_expiries = add = clear = _conflict


def test_a_lock_conflict_does_not_send_the_operator_to_db_upgrade(caplog):
    throttle = shared(_LockedStore(_engine(), SECRET))

    with caplog.at_level(logging.WARNING, logger=throttle_module.__name__):
        throttle.record_failure(KEY, now=100.0)
        throttle.retry_after(KEY, now=100.0)

    warnings = _warnings(caplog)
    assert len(warnings) == 1
    assert "db:upgrade" not in warnings[0].getMessage()


def test_a_clear_that_meets_a_lock_does_not_send_the_operator_to_db_upgrade(caplog):
    throttle = shared(_LockedStore(_engine(), SECRET))

    with caplog.at_level(logging.WARNING, logger=throttle_module.__name__):
        throttle.clear(KEY)

    assert all("db:upgrade" not in r.getMessage() for r in _warnings(caplog))


def test_a_missing_table_is_told_apart_from_other_errors():
    missing_mariadb = sa.exc.ProgrammingError(
        "SELECT", {}, Exception(1146, "Table 'db.auth_throttle_failure' doesn't exist")
    )
    missing_sqlite = sa.exc.OperationalError(
        "SELECT", {}, Exception("no such table: auth_throttle_failure")
    )
    locked = sa.exc.OperationalError(
        "SELECT", {}, Exception(1205, "Lock wait timeout exceeded")
    )

    assert throttle_module.is_missing_table(missing_mariadb)
    assert throttle_module.is_missing_table(missing_sqlite)
    assert not throttle_module.is_missing_table(locked)


# ── clear() deletes by primary key, like the purge ───────────────────


def _statements(engine):
    seen = []
    sa.event.listen(
        engine,
        "before_cursor_execute",
        lambda conn, cursor, statement, *rest: seen.append(statement),
    )
    return seen


def test_a_clear_deletes_by_primary_key_never_by_range(engine, store):
    """A range DELETE on the bucket index takes gap locks, which is what the
    purge already avoids so concurrent INSERTs do not deadlock against it."""
    throttle = shared(store)
    spent(throttle, KEY, 3, now=100.0)
    seen = _statements(engine)

    throttle.clear(KEY)

    deletes = [s for s in seen if s.lstrip().upper().startswith("DELETE")]
    assert deletes
    for statement in deletes:
        where = statement.upper().split("WHERE", 1)[1]
        assert "BUCKET" not in where
        assert "ID IN" in where
    assert _rows(engine) == []


def test_a_clear_removes_more_rows_than_one_batch(engine, store, monkeypatch):
    monkeypatch.setattr(throttle_module, "PURGE_BATCH", 4)
    throttle = shared(store, max_attempts=100)
    spent(throttle, KEY, 11, now=100.0)

    throttle.clear(KEY)

    assert _rows(engine) == []


# ── Which account a bucket counts against ────────────────────────────
#
# MariaDB compares addresses under an accent and width insensitive
# collation, so "üser1@example.com" and full-width spellings reach the same
# account as "user1@example.com". A bucket keyed on the typed text gave every
# spelling a fresh budget. Buckets are keyed on the account the database
# resolves instead.


def test_an_address_an_account_holds_is_counted_against_that_account(monkeypatch):
    monkeypatch.setattr(throttle_module, "_account_id", lambda email: 7)

    assert throttle_module.account_identity("user1@example.com") == "user:7"
    assert throttle_module.account_identity("üser1@example.com") == "user:7"


def test_an_address_no_account_holds_is_counted_as_typed_normalised(monkeypatch):
    monkeypatch.setattr(throttle_module, "_account_id", lambda email: None)
    identity = throttle_module.account_identity

    assert identity(" ＵＳＥＲ1@Example.COM ") == identity("user1@example.com")
    assert identity("Straße@example.com") == identity("STRASSE@example.com")
    # Typed text can never pass for an account's identity.
    assert identity("user:7") != "user:7"


def test_without_an_application_the_typed_address_is_used(monkeypatch):
    assert throttle_module._account_id("user1@example.com") is None
    assert throttle_module.account_identity("User1@Example.com").startswith("typed:")


# ── The address on its own, for one address spraying many accounts ──


def test_the_login_form_has_a_budget_for_one_address_on_its_own():
    assert throttle_module.login_source_throttle.namespace not in (
        throttle_module.login_address_throttle.namespace,
        throttle_module.login_account_throttle.namespace,
    )


def test_the_product_sets_every_login_budget():
    class App:
        config = {
            "AUTH_LOGIN_MAX_ATTEMPTS": 3,
            "AUTH_LOGIN_MAX_ACCOUNT_ATTEMPTS": 30,
            "AUTH_LOGIN_MAX_ADDRESS_ATTEMPTS": 300,
            "AUTH_LOGIN_WINDOW_SECONDS": 60,
        }

    saved = [
        (t, t.max_attempts, t.window_seconds)
        for t in (
            throttle_module.login_address_throttle,
            throttle_module.login_account_throttle,
            throttle_module.login_source_throttle,
        )
    ]
    try:
        throttle_module.configure_from_app(App())
        assert throttle_module.login_address_throttle.max_attempts == 3
        assert throttle_module.login_account_throttle.max_attempts == 30
        assert throttle_module.login_source_throttle.max_attempts == 300
        assert throttle_module.login_source_throttle.window_seconds == 60
    finally:
        for throttle, attempts, window in saved:
            throttle.max_attempts, throttle.window_seconds = attempts, window


def test_the_default_address_budget_tolerates_a_campus_nat():
    """Far above what the people behind one NAT mistype in a window, and far
    above the budget one address has against one account."""
    assert throttle_module.LOGIN_MAX_ADDRESS_ATTEMPTS >= 10 * (
        throttle_module.LOGIN_MAX_ATTEMPTS
    )
