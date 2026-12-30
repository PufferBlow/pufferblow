from __future__ import annotations

import datetime
import json
import uuid
from contextlib import contextmanager
from typing import Any

from sqlalchemy import delete, select, text

from pufferblow.database.tables.realtime_bus import (
    DmCallFinished,
    DmCallLive,
    DmCallRecent,
)
from pufferblow.services.friends.friends_manager import FriendsManager
from pufferblow.voice.voice_session_manager import VoiceSessionManager

_ACTIVE_STATUSES = {"ringing", "accepted"}

#: What one relayed signal (an SDP, a candidate, a relay key) may weigh. A real SDP is a few KB.
MAX_SIGNAL_BYTES = 32 * 1024


#: The same person may not ring the same person more often than this.
PAIR_COOLDOWN_SECONDS = 5

#: Held for the length of a transaction that changes calls, so two workers cannot both start a call for someone, or both
#: answer the same one. (PostgreSQL; the SQLite test database has one process and needs none.)
_LOCK_KEY = 727_001


class CallBusy(ValueError):
    """The caller cannot start a call: they are already on one, ringing out, or rang this person a moment ago.

    Only the caller's own state (or their own recent behaviour) can cause this. Whether the *callee* is busy
    is never reported to the caller; see ``invite``.
    """


def _aware(moment: datetime.datetime | None) -> datetime.datetime | None:
    """SQLite hands datetimes back without a zone; they are all UTC."""
    if moment is not None and moment.tzinfo is None:
        return moment.replace(tzinfo=datetime.UTC)
    return moment


class DmCallManager:
    """Control-plane signaling relay for 1:1 DM voice calls.

    Pufferblow has never had DM voice calling (channel voice is SFU-only,
    per `docs/developer/architecture.md`). This adds the P2P-first path for
    exactly the 2-party case: this manager never touches media, it only
    brokers `call_invite`/`call_accept`/`call_reject`/`call_offer`/
    `call_answer`/`call_candidate`/`call_end` between the two participants
    over the existing global WebSocket stream (`WebSocketsManager.broadcast_to_user`).
    If direct `RTCPeerConnection` negotiation doesn't complete in time, the
    client falls back to `VoiceSessionManager.create_or_join_dm_fallback_session`
    — same SFU join/bootstrap path channel voice uses, including multi-instance
    selection.

    Call state lives in the database (``dm_calls_live`` and friends), not in this process: a server runs several
    workers, and the person who rings and the person who answers are usually served by different ones. Every change is
    one transaction that holds an advisory lock, so the rules below ("already on a call", the cooldown) hold across
    workers. Passing signals back and forth, which is most of the traffic, only reads and takes no lock.
    """

    def __init__(
        self,
        *,
        friends_manager: FriendsManager,
        voice_session_manager: VoiceSessionManager,
        database_handler,
        ring_timeout_seconds: int = 45,
    ) -> None:
        self.friends_manager = friends_manager
        self.voice_session_manager = voice_session_manager
        self.ring_timeout_seconds = ring_timeout_seconds
        self._db = database_handler

    # ── plumbing ────────────────────────────────────────────────────────────

    @staticmethod
    def _now() -> datetime.datetime:
        return datetime.datetime.now(datetime.UTC)

    @contextmanager
    def _transaction(self):
        """One transaction that changes calls, serialised across workers. Commits when it ends normally."""
        with self._db.database_session() as session:
            if self._db.database_engine.dialect.name == "postgresql":
                session.execute(
                    text("SELECT pg_advisory_xact_lock(:k)"), {"k": _LOCK_KEY}
                )
            yield session
            session.commit()

    @staticmethod
    def _fail(session, error: Exception):
        """Refuse, but keep what was already done in this transaction (a call that rang out is gone either way)."""
        session.commit()
        raise error

    @staticmethod
    def _snapshot(row: DmCallLive) -> dict[str, Any]:
        return {
            "call_id": row.call_id,
            "caller_id": row.caller_id,
            "callee_id": row.callee_id,
            "status": row.status,
            "delivered": bool(row.delivered),
            "created_at": _aware(row.created_at),
            "updated_at": _aware(row.updated_at),
            **(
                {"accepted_at": _aware(row.accepted_at)}
                if row.accepted_at is not None
                else {}
            ),
        }

    def _other_participant(self, call: dict[str, Any], user_id: str) -> str:
        caller_id, callee_id = call["caller_id"], call["callee_id"]
        if str(user_id) == str(caller_id):
            return callee_id
        if str(user_id) == str(callee_id):
            return caller_id
        raise ValueError("User is not a participant in this call")

    def _record_finished(
        self, session, call: dict[str, Any], *, by: str | None, expired: bool = False
    ) -> None:
        """Note how a call ended, for its line in the conversation.

        ``by`` is who ended it (None when nobody did: it rang out). A call that was picked up *completed* and
        kept how long it lasted; one that was not is *missed* (rang out, or the callee went away), *cancelled*
        (the caller hung up first) or *declined* (the callee did).
        """
        now = self._now()
        if call["status"] == "accepted":
            outcome = "completed"
            started = call.get("accepted_at") or call["created_at"]
            duration = max(0, int((now - started).total_seconds()))
        else:
            duration = 0
            if expired or by is None:
                outcome = "missed"
            elif by == call["caller_id"]:
                outcome = "cancelled"
            elif by == call["callee_id"]:
                outcome = "declined"
            else:
                outcome = "missed"
        session.add(
            DmCallFinished(
                call_id=call["call_id"],
                caller_id=call["caller_id"],
                callee_id=call["callee_id"],
                outcome=outcome,
                duration_seconds=duration,
                ended_at=now,
                logged=False,
            )
        )

    def _expire(self, session) -> list[dict[str, Any]]:
        """Drop calls nobody answered in time. Returns what was dropped."""
        now = self._now()
        limit = datetime.timedelta(seconds=self.ring_timeout_seconds)
        dropped: list[dict[str, Any]] = []
        for row in (
            session.execute(select(DmCallLive).where(DmCallLive.status == "ringing"))
            .scalars()
            .all()
        ):
            if now - _aware(row.created_at) > limit:
                call = self._snapshot(row)
                self._record_finished(session, call, by=None, expired=True)
                session.delete(row)
                dropped.append(call)
        if dropped:
            session.flush()
        return dropped

    def _in_call(self, session, user_id: str) -> bool:
        """On a call, or ringing someone. Being rung does not count: that is not something the person chose."""
        uid = str(user_id)
        rows = (
            session.execute(
                select(DmCallLive).where(
                    (DmCallLive.caller_id == uid) | (DmCallLive.callee_id == uid)
                )
            )
            .scalars()
            .all()
        )
        return any(
            r.status == "accepted" or (r.status == "ringing" and r.caller_id == uid)
            for r in rows
        )

    def _get_call(self, session, call_id: str) -> DmCallLive:
        self._expire(session)
        row = session.get(DmCallLive, call_id)
        if row is None:
            self._fail(session, ValueError("Call not found"))
        return row

    # ── the lifecycle ───────────────────────────────────────────────────────

    def drain_finished(self) -> list[dict[str, Any]]:
        """The calls that finished since the last time, each once (by whichever worker asks first), oldest first."""
        with self._transaction() as session:
            rows = (
                session.execute(
                    select(DmCallFinished)
                    .where(DmCallFinished.logged.is_(False))
                    .order_by(DmCallFinished.finished_id)
                )
                .scalars()
                .all()
            )
            done = [
                {
                    "call_id": r.call_id,
                    "caller_id": r.caller_id,
                    "callee_id": r.callee_id,
                    "outcome": r.outcome,
                    "duration_seconds": int(r.duration_seconds),
                    "ended_at": _aware(r.ended_at),
                }
                for r in rows
            ]
            for r in rows:
                r.logged = True
            # Lines already written are not needed for long.
            session.execute(
                delete(DmCallFinished)
                .where(
                    DmCallFinished.logged.is_(True),
                    DmCallFinished.ended_at < self._now() - datetime.timedelta(days=1),
                )
                # Compared by the database: SQLite's dates come back without a zone, which Python won't compare.
                .execution_options(synchronize_session=False)
            )
            return done

    def sweep_expired(self) -> list[dict[str, Any]]:
        """Give up on calls that rang too long; the caller of each is who should be told."""
        with self._transaction() as session:
            return self._expire(session)

    def end_all_for_user(self, user_id: str) -> list[dict[str, Any]]:
        """End every call a person is in (their last connection went away). Returns each call with who to tell."""
        uid = str(user_id)
        ended: list[dict[str, Any]] = []
        with self._transaction() as session:
            for row in (
                session.execute(
                    select(DmCallLive).where(
                        (DmCallLive.caller_id == uid) | (DmCallLive.callee_id == uid)
                    )
                )
                .scalars()
                .all()
            ):
                call = self._snapshot(row)
                call["other_user_id"] = self._other_participant(call, uid)
                # Whoever went away ended it; a callee who left before picking up simply missed it.
                self._record_finished(session, call, by=uid)
                session.delete(row)
                ended.append(call)
        return ended

    def invite(self, *, caller_id: str, callee_id: str) -> dict[str, Any]:
        """Start a call. Fails if either side has blocked the other, or the caller is busy.

        A callee who is already on a call is simply not rung: the call is created and rings out like one
        nobody answered, so the caller cannot tell "busy" from "away". The result's ``deliver`` is False
        for that case; the route uses it to skip the ring and removes it before replying.
        """
        if str(caller_id) == str(callee_id):
            raise ValueError("Cannot call yourself")

        if self.friends_manager.is_viewer_blocked_by(
            viewer_id=caller_id, target_id=callee_id
        ) or self.friends_manager.is_viewer_blocked_by(
            viewer_id=callee_id, target_id=caller_id
        ):
            # Deliberately the same generic error a blocked DM send would
            # give — no signal to the caller about which side blocked whom.
            raise ValueError("Cannot call this user")

        call_id = str(uuid.uuid4())
        now = self._now()
        with self._transaction() as session:
            self._expire(session)
            if self._in_call(session, caller_id):
                self._fail(session, CallBusy("You are already on a call"))
            # Before the pair's own row is read, so that one is never deleted and then updated.
            session.execute(
                delete(DmCallRecent)
                .where(DmCallRecent.started_at < now - datetime.timedelta(seconds=60))
                .execution_options(synchronize_session=False)
            )
            recent = session.get(DmCallRecent, (str(caller_id), str(callee_id)))
            if (
                recent is not None
                and (now - _aware(recent.started_at)).total_seconds()
                < PAIR_COOLDOWN_SECONDS
            ):
                self._fail(
                    session, CallBusy("Please wait a moment before calling them again")
                )
            if recent is None:
                session.add(
                    DmCallRecent(
                        caller_id=str(caller_id),
                        callee_id=str(callee_id),
                        started_at=now,
                    )
                )
            else:
                recent.started_at = now
            deliver = not self._in_call(session, callee_id)
            session.add(
                DmCallLive(
                    call_id=call_id,
                    caller_id=str(caller_id),
                    callee_id=str(callee_id),
                    status="ringing",
                    #: False when the callee was never rung (already on a call): they hear nothing about this call.
                    delivered=deliver,
                    created_at=now,
                    updated_at=now,
                )
            )

        return {
            "call_id": call_id,
            "caller_id": str(caller_id),
            "callee_id": str(callee_id),
            "status": "ringing",
            "deliver": deliver,
        }

    def accept(self, *, call_id: str, user_id: str) -> dict[str, Any]:
        with self._transaction() as session:
            row = self._get_call(session, call_id)
            if str(user_id) != str(row.callee_id):
                self._fail(session, ValueError("Only the callee can accept this call"))
            if row.status != "ringing":
                self._fail(
                    session, ValueError(f"Call is not ringing (status={row.status})")
                )
            now = self._now()
            row.status = "accepted"
            row.updated_at = row.accepted_at = now
            session.flush()
            return self._snapshot(row)

    def reject(self, *, call_id: str, user_id: str) -> dict[str, Any]:
        with self._transaction() as session:
            row = self._get_call(session, call_id)
            call = self._snapshot(row)
            try:
                other_user_id = self._other_participant(call, user_id)
            except ValueError as error:
                self._fail(session, error)
            self._record_finished(session, call, by=str(user_id))
            call["status"] = "ended"
            call["updated_at"] = self._now()
            session.delete(row)
            call["other_user_id"] = other_user_id
            return call

    def end(self, *, call_id: str, user_id: str) -> dict[str, Any]:
        with self._transaction() as session:
            row = self._get_call(session, call_id)
            call = self._snapshot(row)
            try:
                other_user_id = self._other_participant(call, user_id)
            except ValueError as error:
                self._fail(session, error)
            self._record_finished(session, call, by=str(user_id))
            session.delete(row)
            call["other_user_id"] = other_user_id
            return call

    def _live_call(self, call_id: str) -> dict[str, Any]:
        """Read a call without taking the lock or changing anything (what passing a signal needs)."""
        with self._db.database_session() as session:
            row = session.get(DmCallLive, call_id)
            if row is None:
                raise ValueError("Call not found")
            return self._snapshot(row)

    def relay_signal(
        self, *, call_id: str, user_id: str, signal_type: str, payload: dict
    ) -> dict[str, Any]:
        """Validate a signaling message and return who it should be relayed to.

        `signal_type` is one of offer/answer/candidate — this manager doesn't
        interpret SDP/ICE content at all, it only enforces that the sender is
        one of the call's two participants and the call is still live.
        """
        if (
            len(json.dumps(payload, separators=(",", ":"), default=str))
            > MAX_SIGNAL_BYTES
        ):
            raise ValueError("Signal is too large")

        call = self._live_call(call_id)
        # Nothing is negotiated until the callee has picked up; before that there is no one to signal.
        if call["status"] != "accepted":
            raise ValueError(f"Call is not active (status={call['status']})")
        other_user_id = self._other_participant(call, user_id)

        return {
            "call_id": call_id,
            "from_user_id": str(user_id),
            "to_user_id": other_user_id,
            "signal_type": signal_type,
            "payload": payload,
        }

    def request_sfu_fallback(
        self, *, call_id: str, user_id: str, quality_profile: str = "balanced"
    ) -> dict[str, Any]:
        """Join the SFU fallback session for a call whose P2P path failed."""
        call = self._live_call(call_id)
        if call["status"] != "accepted":
            raise ValueError(f"Call is not active (status={call['status']})")
        self._other_participant(call, user_id)  # raises if not a participant

        return self.voice_session_manager.create_or_join_dm_fallback_session(
            user_id=user_id,
            call_id=call_id,
            quality_profile=quality_profile,
        )
