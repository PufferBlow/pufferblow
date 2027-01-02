"""The figures behind the control panel's overview: who takes part, where, and who just arrived.

Only channels are counted. Direct messages are between two people, and nothing about them is reported, not even how
many there are. What bots write is left out too, so a noisy bot does not make a quiet server look busy.
"""

from __future__ import annotations

import json
from datetime import datetime

from sqlalchemy import (
    Date,
    String,
    and_,
    cast,
    exists,
    func,
    literal,
    or_,
    select,
    union_all,
)

from pufferblow.database.mixins.members_mixin import _state_conditions
from pufferblow.database.tables.activity_audit import ActivityAudit
from pufferblow.database.tables.channels import Channels
from pufferblow.database.tables.member_restrictions import MemberRestrictions
from pufferblow.database.tables.messages import Messages
from pufferblow.database.tables.server_access import ServerJoinRequests
from pufferblow.database.tables.users import Users
from pufferblow.database.tables.voice_sessions import (
    VoiceSession,
    VoiceSessionParticipant,
)

REPORT_ACTIONS = ("message_report_submitted", "user_report_submitted")


def _said(sees_private: bool, *columns):
    """Messages people wrote in channels the reader may see."""
    found = (
        select(*columns)
        .select_from(Messages)
        .join(Channels, Channels.channel_id == Messages.channel_id)
        .where(Messages.sender_bot_id.is_(None))
    )
    return found if sees_private else found.where(Channels.is_private.is_(False))


def _called(sees_private: bool, *columns):
    """People who joined a voice channel the reader may see."""
    found = (
        select(*columns)
        .select_from(VoiceSessionParticipant)
        .join(
            VoiceSession, VoiceSession.session_id == VoiceSessionParticipant.session_id
        )
        .join(Channels, Channels.channel_id == VoiceSession.channel_id)
    )
    return found if sees_private else found.where(Channels.is_private.is_(False))


def _between(column, since: datetime, until: datetime):
    return and_(column >= since, column < until)


def _taking_part(sees_private: bool, since: datetime, until: datetime, *, zone: str):
    """One row per person, channel and day, with how many messages that was (none for a call)."""
    said_day = cast(func.timezone(zone, Messages.sent_at), Date)
    called_day = cast(func.timezone(zone, VoiceSessionParticipant.joined_at), Date)
    said = (
        _said(
            sees_private,
            cast(Messages.sender_id, String).label("person"),
            Messages.channel_id.label("channel_id"),
            said_day.label("day"),
            func.count().label("messages"),
        )
        .where(_between(Messages.sent_at, since, until))
        .group_by(Messages.sender_id, Messages.channel_id, said_day)
    )
    called = (
        _called(
            sees_private,
            VoiceSessionParticipant.user_id.label("person"),
            VoiceSession.channel_id.label("channel_id"),
            called_day.label("day"),
            literal(0).label("messages"),
        )
        .where(_between(VoiceSessionParticipant.joined_at, since, until))
        .distinct()
    )
    return union_all(said, called).subquery()


class DatabaseOverviewMixin:
    def first_account_at(self) -> datetime | None:
        """When the server got its first account, which is when its figures begin."""
        with self.database_session() as session:
            return session.execute(
                select(func.min(Users.created_at)).where(
                    Users.membership_status == "active"
                )
            ).scalar()

    def activity_totals(
        self, since: datetime, until: datetime, *, sees_private: bool
    ) -> dict[str, int]:
        """People who took part, messages and newcomers between two moments."""
        part = _taking_part(sees_private, since, until, zone="UTC")
        with self.database_session() as session:
            people, messages = session.execute(
                select(
                    func.count(part.c.person.distinct()),
                    func.coalesce(func.sum(part.c.messages), 0),
                )
            ).one()
            joined = session.execute(
                self._newcomers(until, func.count()).where(
                    _between(Users.created_at, since, until)
                )
            ).scalar_one()
        return {"people": int(people), "messages": int(messages), "joined": int(joined)}

    def activity_by_day(
        self, since: datetime, until: datetime, *, zone: str, sees_private: bool
    ) -> dict[str, dict[str, int]]:
        """The same three figures for each day, as ``zone`` counts days. Days with nothing are left out."""
        part = _taking_part(sees_private, since, until, zone=zone)
        join_day = cast(func.timezone(zone, Users.created_at), Date)
        days: dict[str, dict[str, int]] = {}
        with self.database_session() as session:
            for day, people, messages in session.execute(
                select(
                    part.c.day,
                    func.count(part.c.person.distinct()),
                    func.sum(part.c.messages),
                ).group_by(part.c.day)
            ):
                days[day.isoformat()] = {
                    "people": int(people),
                    "messages": int(messages),
                    "joined": 0,
                }
            for day, joined in session.execute(
                self._newcomers(until, join_day, func.count())
                .where(_between(Users.created_at, since, until))
                .group_by(join_day)
            ):
                figures = days.setdefault(
                    day.isoformat(), {"people": 0, "messages": 0, "joined": 0}
                )
                figures["joined"] = int(joined)
        return days

    def channel_activity(
        self, since: datetime, until: datetime, *, sees_private: bool
    ) -> list[dict]:
        """Every channel the reader may see, the ones most people took part in first."""
        part = _taking_part(sees_private, since, until, zone="UTC")
        use = (
            select(
                part.c.channel_id,
                func.count(part.c.person.distinct()).label("people"),
                func.sum(part.c.messages).label("messages"),
            )
            .group_by(part.c.channel_id)
            .subquery()
        )
        people = func.coalesce(use.c.people, 0)
        messages = func.coalesce(use.c.messages, 0)
        stmt = (
            select(
                Channels.channel_id,
                Channels.channel_name,
                Channels.channel_type,
                Channels.is_private,
                Channels.created_at,
                people,
                messages,
            )
            .select_from(Channels)
            .outerjoin(use, use.c.channel_id == Channels.channel_id)
            .order_by(people.desc(), messages.desc(), func.lower(Channels.channel_name))
        )
        if not sees_private:
            stmt = stmt.where(Channels.is_private.is_(False))
        with self.database_session() as session:
            return [
                {
                    "channel_id": channel_id,
                    "channel_name": name,
                    "channel_type": kind,
                    "is_private": private,
                    "created_at": created_at,
                    "people": int(taking_part),
                    "messages": int(written),
                }
                for channel_id, name, kind, private, created_at, taking_part, written in session.execute(
                    stmt
                )
            ]

    def newest_members(
        self, now: datetime, *, sees_private: bool, limit: int = 5
    ) -> list[dict]:
        """Whoever joined last, and whether they have taken part in anything yet."""
        took_part = or_(
            exists(
                _said(sees_private, Messages.message_id)
                .where(Messages.sender_id == Users.user_id)
                .correlate(Users)
            ),
            exists(
                _called(sees_private, VoiceSessionParticipant.id)
                .where(VoiceSessionParticipant.user_id == cast(Users.user_id, String))
                .correlate(Users)
            ),
        )
        stmt = (
            self._newcomers(
                now,
                Users.user_id,
                Users.username,
                Users.avatar_url,
                Users.created_at,
                took_part,
            )
            .order_by(Users.created_at.desc(), Users.user_id)
            .limit(limit)
        )
        with self.database_session() as session:
            return [
                {
                    "user_id": str(user_id),
                    "username": username,
                    "avatar_url": avatar_url,
                    "joined_at": joined_at.isoformat(),
                    "took_part": bool(took),
                }
                for user_id, username, avatar_url, joined_at, took in session.execute(
                    stmt
                )
            ]

    def count_members(self, now: datetime) -> int:
        """People on the member list: not the banned, the removed, or those still waiting to be let in."""
        with self.database_session() as session:
            return int(session.execute(self._newcomers(now, func.count())).scalar_one())

    @staticmethod
    def _newcomers(now: datetime, *columns):
        """People who are members now. Someone who joined and was removed again is not counted as having joined."""
        return (
            select(*columns)
            .select_from(Users)
            .outerjoin(MemberRestrictions, MemberRestrictions.user_id == Users.user_id)
            .where(_state_conditions(now)["active"])
        )

    def waiting_join_requests(self) -> dict:
        """How many people ask to join, and since when the first of them has."""
        with self.database_session() as session:
            count, oldest = session.execute(
                select(func.count(), func.min(ServerJoinRequests.created_at)).where(
                    ServerJoinRequests.status == "pending"
                )
            ).one()
        return {
            "count": int(count),
            "oldest_at": oldest.isoformat() if oldest else None,
        }

    def waiting_reports(self) -> dict:
        """How many reports nobody has dealt with, and since when the first of them waits."""
        with self.database_session() as session:
            resolved = set()
            for metadata in session.execute(
                select(ActivityAudit.metadata_json).where(
                    ActivityAudit.activity_type == "report_resolved"
                )
            ).scalars():
                try:
                    resolved.add(json.loads(metadata or "{}").get("original_report_id"))
                except (json.JSONDecodeError, AttributeError):
                    continue
            waiting = [
                created_at
                for report_id, created_at in session.execute(
                    select(ActivityAudit.activity_id, ActivityAudit.created_at).where(
                        ActivityAudit.activity_type.in_(REPORT_ACTIONS)
                    )
                )
                if report_id not in resolved
            ]
        return {
            "count": len(waiting),
            "oldest_at": min(waiting).isoformat() if waiting else None,
        }
