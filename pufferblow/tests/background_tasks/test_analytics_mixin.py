"""Analytics: server statistics, the daily/weekly/monthly chart points, chart reads and the release check."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest

from pufferblow.core.bootstrap import api_initializer
from pufferblow.database.tables.channels import Channels
from pufferblow.database.tables.chart_data import ChartData
from pufferblow.database.tables.messages import Messages
from pufferblow.database.tables.users import Users
from pufferblow.services.background_tasks.background_tasks_manager import (
    BackgroundTasksManager,
)


@pytest.fixture
def manager(client):
    """The instance's real manager over the per-test database, with the chart table present."""
    handler = api_initializer.database_handler
    ChartData.__table__.create(bind=handler.database_engine, checkfirst=True)
    return api_initializer.background_tasks_manager


def add_user(
    *,
    name: str,
    status: str = "offline",
    created: datetime | None = None,
    seen: datetime | None = None,
) -> None:
    now = datetime.now()
    with api_initializer.database_handler.database_session() as session:
        session.add(
            Users(
                user_id=uuid4(),
                username=name,
                password="x",
                auth_token=f"tok-{name}",
                status=status,
                created_at=created or now,
                updated_at=now,
                last_seen=seen or now,
            )
        )
        session.commit()


def add_channel(
    name: str, *, private: bool = False, created: datetime | None = None
) -> None:
    with api_initializer.database_handler.database_session() as session:
        session.add(
            Channels(
                channel_id=uuid4().hex,
                channel_name=name,
                is_private=private,
                created_at=created or datetime.now(),
            )
        )
        session.commit()


def add_message(*, sent: datetime) -> None:
    sender = api_initializer.user_manager.sign_up(
        username=f"sender_{uuid4().hex[:12]}", password="12345678"
    )
    with api_initializer.database_handler.database_session() as session:
        session.add(
            Messages(
                message_id=uuid4().hex,
                hashed_message="h",
                sender_id=sender.user_id,
                channel_id=None,
                sent_at=sent,
            )
        )
        session.commit()


def rows(chart_type: str, period_type: str) -> list[ChartData]:
    with api_initializer.database_handler.database_session() as session:
        found = (
            session.query(ChartData)
            .filter_by(chart_type=chart_type, period_type=period_type)
            .order_by(ChartData.time_start)
            .all()
        )
        for row in found:
            session.expunge(row)
        return found


# ── server statistics ─────────────────────────────────────────────


def test_user_statistics_count_by_status_and_age(manager):
    now = datetime.now()
    add_user(
        name="online-new", status="online", created=now - timedelta(days=2), seen=now
    )
    add_user(
        name="offline-old",
        created=now - timedelta(days=60),
        seen=now - timedelta(days=10),
    )
    add_user(
        name="month-old", created=now - timedelta(days=20), seen=now - timedelta(days=3)
    )

    stats = manager._calculate_user_statistics()

    assert stats["total"] >= 3 and stats["online"] == 1
    assert stats["new_this_week"] >= 1 and stats["new_this_month"] >= 2
    assert stats["recently_active"] >= 1


def test_channel_statistics_split_public_and_private(manager):
    base = manager._calculate_channel_statistics()
    add_channel("open")
    add_channel("closed", private=True)
    add_channel("ancient", created=datetime.now() - timedelta(days=90))

    stats = manager._calculate_channel_statistics()

    assert stats["total"] - base["total"] == 3
    assert (
        stats["public"] - base["public"] == 2
        and stats["private"] - base["private"] == 1
    )
    assert stats["new_this_week"] - base["new_this_week"] == 2


def test_message_statistics_use_rolling_windows(manager):
    assert manager._calculate_message_statistics()["total"] == 0
    now = datetime.now()
    for age in (
        timedelta(hours=1),
        timedelta(days=3),
        timedelta(days=20),
        timedelta(days=60),
        timedelta(days=200),
        timedelta(days=500),
    ):
        add_message(sent=now - age)

    stats = manager._calculate_message_statistics()

    assert stats == {
        "total": 6,
        "past_24h": 1,
        "past_week": 2,
        "past_month": 3,
        "past_quarter": 4,
        "past_year": 5,
    }


def test_statistics_fall_back_to_zeroes_when_the_database_fails(manager, monkeypatch):
    monkeypatch.setattr(
        manager.database_handler,
        "database_session",
        lambda: (_ for _ in ()).throw(RuntimeError("db down")),
    )

    assert manager._calculate_user_statistics()["total"] == 0
    assert manager._calculate_channel_statistics()["total"] == 0
    assert manager._calculate_message_statistics()["total"] == 0


def test_update_server_statistics_stores_and_exposes_the_snapshot(manager):
    add_channel("general")
    assert manager.get_server_stats() is None or isinstance(
        manager.get_server_stats(), dict
    )

    manager.update_server_statistics()

    stats = manager.get_server_stats()
    assert stats["channels"]["total"] >= 1 and set(stats) == {
        "timestamp",
        "users",
        "channels",
        "messages",
        "system",
    }


def test_update_server_statistics_raises_when_the_calculation_does(
    manager, monkeypatch
):
    monkeypatch.setattr(
        manager,
        "_calculate_server_statistics",
        lambda: (_ for _ in ()).throw(RuntimeError("no stats")),
    )
    with pytest.raises(RuntimeError, match="no stats"):
        manager.update_server_statistics()


# ── activity metrics ──────────────────────────────────────────────


def test_activity_metrics_are_saved_when_there_are_some(manager, monkeypatch):
    saved: list = []
    monkeypatch.setattr(
        manager.database_handler, "calculate_daily_activity_metrics", lambda: "metrics"
    )
    monkeypatch.setattr(manager.database_handler, "save_activity_metrics", saved.append)
    manager.update_activity_metrics()
    assert saved == ["metrics"]

    monkeypatch.setattr(
        manager.database_handler, "calculate_daily_activity_metrics", lambda: None
    )
    manager.update_activity_metrics()
    assert saved == ["metrics"]  # nothing to save

    monkeypatch.setattr(
        manager.database_handler,
        "calculate_daily_activity_metrics",
        lambda: (_ for _ in ()).throw(RuntimeError("x")),
    )
    with pytest.raises(RuntimeError):
        manager.update_activity_metrics()


def test_activity_metrics_run_against_the_real_database_and_update_in_place(manager):
    from pufferblow.database.tables.activity_metrics import ActivityMetrics

    add_user(name="active-today", status="online")
    manager.update_activity_metrics()
    manager.update_activity_metrics()  # a second run the same day rewrites the day's row

    with api_initializer.database_handler.database_session() as session:
        stored = session.query(ActivityMetrics).filter_by(period="daily").all()
        assert (
            len(stored) == 1
            and stored[0].total_users >= 1
            and stored[0].created_at is not None
        )


# ── chart points ──────────────────────────────────────────────────


def test_month_starts_cross_year_boundaries_without_skipping_months():
    march = datetime(2026, 3, 15, 10, 30)
    starts = [BackgroundTasksManager._month_start(march, back) for back in range(0, 5)]

    assert [d.strftime("%Y-%m") for d in starts] == [
        "2026-03",
        "2026-02",
        "2026-01",
        "2025-12",
        "2025-11",
    ]
    assert all(d.day == 1 and d.hour == 0 and d.minute == 0 for d in starts)
    assert BackgroundTasksManager._month_start(march, -1).strftime("%Y-%m") == "2026-04"
    assert (
        BackgroundTasksManager._month_start(datetime(2026, 1, 31), -12).strftime(
            "%Y-%m"
        )
        == "2027-01"
    )


def test_every_month_gets_its_own_point(manager, monkeypatch):
    monkeypatch.setattr(
        manager.database_handler,
        "get_user_registration_count_by_period",
        lambda start, end: 1,
    )

    manager._update_user_registration_chart()

    keys = [row.time_key for row in rows("user_registrations", "monthly")]
    assert len(keys) == 12 and len(set(keys)) == 12
    consecutive = [datetime.strptime(k, "%Y-%m") for k in keys]
    assert all(
        (b.year * 12 + b.month) - (a.year * 12 + a.month) == 1
        for a, b in zip(consecutive, consecutive[1:])
    )


def test_each_day_is_counted_on_its_own_day(manager):
    now = datetime.now()
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    add_user(
        name="three-days-ago", created=today - timedelta(days=3) + timedelta(hours=5)
    )
    add_user(name="also-three", created=today - timedelta(days=3) + timedelta(hours=9))
    add_user(name="today", created=now)

    manager._update_user_registration_chart()

    daily = {
        row.time_key: row.primary_value for row in rows("user_registrations", "daily")
    }
    assert len(daily) == 30
    assert daily[(today - timedelta(days=3)).strftime("%Y-%m-%d")] == 2
    assert daily[today.strftime("%Y-%m-%d")] >= 1
    assert daily[(today - timedelta(days=10)).strftime("%Y-%m-%d")] == 0


def test_weeks_start_on_monday_and_refreshing_rewrites_instead_of_duplicating(manager):
    manager._update_message_activity_chart()
    manager._update_message_activity_chart()

    weekly = rows("message_activity", "weekly")
    assert len(weekly) == 12
    assert all(row.time_start.weekday() == 0 for row in weekly)
    assert all((row.time_end - row.time_start) == timedelta(days=7) for row in weekly)
    assert len(rows("message_activity", "daily")) == 30


def test_channel_creations_are_charted_too(manager):
    add_channel("today-channel")

    manager._update_channel_creation_chart()

    today_key = datetime.now().strftime("%Y-%m-%d")
    daily = {
        row.time_key: row.primary_value for row in rows("channel_creation", "daily")
    }
    assert daily[today_key] >= 1


def test_a_failing_count_surfaces_from_the_chart_updates(manager, monkeypatch):
    def boom(start, end):
        raise RuntimeError("count failed")

    for method, handler_name in (
        ("_update_user_registration_chart", "get_user_registration_count_by_period"),
        ("_update_message_activity_chart", "get_message_count_by_period"),
        ("_update_channel_creation_chart", "get_channel_creation_count_by_period"),
    ):
        monkeypatch.setattr(manager.database_handler, handler_name, boom)
        with pytest.raises(RuntimeError, match="count failed"):
            getattr(manager, method)()


def test_update_chart_data_runs_every_chart_and_reports_failures(manager, monkeypatch):
    add_user(name="somebody", status="online")
    manager.update_chart_data()

    assert (
        rows("online_users", "hourly")
        and manager.chart_data["user_status"].get("online", 0) >= 1
    )

    monkeypatch.setattr(
        manager,
        "_update_online_users_chart",
        lambda: (_ for _ in ()).throw(RuntimeError("chart failed")),
    )
    with pytest.raises(RuntimeError, match="chart failed"):
        manager.update_chart_data()


def test_a_failing_status_count_is_logged_not_raised(manager, monkeypatch):
    monkeypatch.setattr(
        manager.database_handler,
        "get_user_status_counts",
        lambda: (_ for _ in ()).throw(RuntimeError("x")),
    )
    manager._update_user_status_chart()


def test_the_initial_chart_structure(manager):
    fresh = BackgroundTasksManager(manager.database_handler, None, SimpleNamespace())
    assert set(fresh.chart_data) == {
        "user_registrations",
        "message_activity",
        "online_users",
        "channel_creation",
        "user_status",
    }
    assert fresh.chart_data["user_status"] == {"online": 0, "offline": 0, "away": 0}


# ── reading charts ────────────────────────────────────────────────


def test_chart_data_is_returned_flat_for_a_period_and_grouped_without_one(manager):
    manager._update_user_registration_chart()

    daily = manager.get_chart_data("user_registrations", "daily")
    everything = manager.get_chart_data("user_registrations")

    assert (
        daily["period"] == "daily"
        and len(daily["chart_data"]) == 30
        and "raw_stats" in daily
    )
    assert set(everything["chart_data"]) == {"daily", "weekly", "monthly"}


def test_chart_data_reports_a_read_failure(manager, monkeypatch):
    monkeypatch.setattr(
        manager.database_handler,
        "database_session",
        lambda: (_ for _ in ()).throw(RuntimeError("db down")),
    )

    result = manager.get_chart_data("user_registrations")

    assert "db down" in result["error"] and result["chart_data"] == {}


def test_raw_stats_per_chart_type(manager):
    add_user(name="u1", status="online")
    manager.update_server_statistics()
    for chart in ("user_registrations", "message_activity", "channel_creation"):
        getattr(
            manager,
            f"_update_{chart.replace('user_registrations', 'user_registration_chart').replace('message_activity', 'message_activity_chart').replace('channel_creation', 'channel_creation_chart')}",
        )()

    users = manager.get_raw_stats("user_registrations", "daily")
    messages = manager.get_raw_stats("message_activity", "daily")
    channels = manager.get_raw_stats("channel_creation", "daily")

    assert (
        users["total_users"] >= 1
        and users["online_now"] >= 1
        and "avg_daily_registrations" in users
    )
    assert {"total_messages", "messages_per_user", "peak_activity"} <= set(messages)
    assert {"total_channels", "public_channels", "avg_daily_creations"} <= set(channels)
    assert manager._calculate_raw_stats_for_chart("nonsense") == {}


def test_online_user_raw_stats_only_count_the_last_day_of_hourly_snapshots(manager):
    add_user(name="u1", status="online")
    manager.update_server_statistics()
    now = datetime.now().replace(minute=0, second=0, microsecond=0)
    for hours_ago, value in (
        (0, 4),
        (3, 8),
        (50, 99),
    ):  # the 99 is two days old: history, not today
        manager.database_handler.save_chart_data_entry(
            ChartData.save_hourly_metric(
                chart_type="online_users",
                metric_name="count",
                value=value,
                timestamp=now - timedelta(hours=hours_ago),
            )
        )
    stats = manager.get_raw_stats("online_users")

    assert stats["peak_online_today"] == 8 and stats["avg_online_today"] == 6.0
    assert stats["currently_online"] >= 1


def test_user_status_raw_stats_and_empty_inputs(manager):
    assert (
        manager._calculate_raw_stats_for_chart("user_status", None, [])["total_users"]
        == 0
    )
    assert manager._calculate_growth_stats([]) == {
        "weekly_growth": 0,
        "monthly_growth": 0,
        "peak": 0,
        "avg_daily": 0,
    }
    assert manager._calculate_online_user_stats([]) == {
        "peak_today": 0,
        "avg_today": 0,
        "peak_week": 0,
        "avg_week": 0,
    }


def test_growth_compares_the_second_half_with_the_first(manager):
    entries = [SimpleNamespace(primary_value=v) for v in (1, 1, 3, 3)]

    stats = manager._calculate_growth_stats(entries)

    assert (
        stats["peak"] == 3
        and stats["avg_daily"] == 2.0
        and stats["weekly_growth"] == 200.0
        and stats["monthly_growth"] == 800.0
    )
    assert manager._calculate_growth_stats([{"y": 5}, {"data": 7}])["peak"] == 7
    assert manager._calculate_growth_stats([object()])["peak"] == 0


def test_raw_stats_degrade_to_empty_on_failure(manager, monkeypatch):
    monkeypatch.setattr(
        manager.database_handler,
        "database_session",
        lambda: (_ for _ in ()).throw(RuntimeError("db down")),
    )
    assert manager.get_raw_stats("user_registrations") == {}


# ── GitHub release check ──────────────────────────────────────────


class FakeHTTP:
    def __init__(self, response=None, error: Exception | None = None):
        self.response, self.error = response, error

    def __call__(self, *args, **kwargs):
        return self

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def get(self, url):
        if self.error:
            raise self.error
        return self.response


def reply(status: int, body: dict | None = None):
    return SimpleNamespace(status_code=status, json=lambda: body or {})


def test_the_latest_release_is_remembered(manager, monkeypatch):
    body = {
        "tag_name": "v1.2.3",
        "html_url": "https://example.test/r",
        "published_at": "2026-01-01",
        "body": "x" * 900,
    }
    monkeypatch.setattr(httpx, "AsyncClient", FakeHTTP(reply(200, body)))

    asyncio.run(manager.check_github_releases())

    release = manager.get_latest_release()
    assert (
        release["version"] == "v1.2.3"
        and release["url"] == "https://example.test/r"
        and len(release["body"]) == 500
    )


@pytest.mark.parametrize("status", [404, 500])
def test_a_missing_or_failing_release_endpoint_is_not_an_error(
    manager, monkeypatch, status
):
    manager.latest_release = {"version": "kept"}
    monkeypatch.setattr(httpx, "AsyncClient", FakeHTTP(reply(status)))

    asyncio.run(manager.check_github_releases())

    assert manager.get_latest_release() == {"version": "kept"}


def test_a_network_failure_surfaces(manager, monkeypatch):
    monkeypatch.setattr(
        httpx, "AsyncClient", FakeHTTP(error=httpx.ConnectError("offline"))
    )
    with pytest.raises(httpx.ConnectError):
        asyncio.run(manager.check_github_releases())
