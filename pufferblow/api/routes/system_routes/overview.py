"""The control panel's overview: what waits for somebody, and whether people use the server."""

from __future__ import annotations

from datetime import UTC, date, datetime, time, timedelta
from typing import Literal
from zoneinfo import ZoneInfo, available_timezones

from fastapi import APIRouter, Query

from .shared import require_component, require_privilege

router = APIRouter()

#: How many channels each of the two lists names.
CHANNELS_NAMED = 5


def _day_start(day: date, zone: ZoneInfo) -> datetime:
    return datetime.combine(day, time.min, tzinfo=zone).astimezone(UTC)


def _aware(moment: datetime) -> datetime:
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


@router.get("/api/v1/system/overview", status_code=200)
def overview_route(
    auth_token: str,
    days: Literal["7", "30", "90"] = "30",
    tz: str = Query(default="UTC", max_length=64),
):
    """How the last 7, 30 or 90 days went, today included (needs ``view_server_stats``).

    Days begin at midnight in ``tz``, an IANA name; a name this server does not know counts as UTC. Direct messages
    and bots are never counted, and private channels only for a reader who may see them. ``before`` holds the same
    figures for the same length of time just before, or null when the server is younger than that.
    """
    reader_id = require_privilege(auth_token, "view_server_stats")
    database = require_component("database_handler")
    users = require_component("user_manager")

    def may(privilege: str) -> bool:
        return users.has_privilege(reader_id, privilege)

    sees_private = may("view_private_channels")
    name = tz if tz in available_timezones() else "UTC"
    zone = ZoneInfo(name)
    length = int(days)
    now = datetime.now(UTC)
    first_day = now.astimezone(zone).date() - timedelta(days=length - 1)
    since = _day_start(first_day, zone)
    # Today is not over, so it is compared with a period that ends at the same hour.
    before_until = now - timedelta(days=length)
    before_since = _day_start(first_day - timedelta(days=length), zone)

    began = database.first_account_at()
    comparable = began is not None and _aware(began) <= before_since
    by_day = database.activity_by_day(since, now, zone=name, sees_private=sees_private)
    nothing = {"people": 0, "messages": 0, "joined": 0}
    channels = database.channel_activity(since, now, sees_private=sees_private)
    # A channel made during the period has not had the time to be used.
    quiet = [
        channel
        for channel in channels
        if channel["people"] == 0 and _aware(channel["created_at"]) < since
    ]

    def shown(channel: dict) -> dict:
        return {key: value for key, value in channel.items() if key != "created_at"}

    return {
        "status_code": 200,
        "overview": {
            "days": length,
            "tz": name,
            "members": database.count_members(now),
            "totals": database.activity_totals(since, now, sees_private=sees_private),
            "before": (
                database.activity_totals(
                    before_since, before_until, sees_private=sees_private
                )
                if comparable
                else None
            ),
            "series": [
                {"day": day, **by_day.get(day, nothing)}
                for day in (
                    (first_day + timedelta(days=n)).isoformat() for n in range(length)
                )
            ],
            "busiest": [
                shown(channel)
                for channel in channels[:CHANNELS_NAMED]
                if channel["people"] > 0
            ],
            "quiet": {
                "count": len(quiet),
                "channels": [shown(channel) for channel in quiet[:CHANNELS_NAMED]],
            },
            "newest": database.newest_members(now, sees_private=sees_private),
            # Null for what the reader could not do anything about.
            "waiting": {
                "join_requests": (
                    database.waiting_join_requests()
                    if may("manage_join_requests")
                    else None
                ),
                "reports": (
                    database.waiting_reports() if may("view_audit_logs") else None
                ),
            },
        },
    }
