"""Database side of the cross-worker realtime bus (PostgreSQL only; the SQLite test database keeps the in-process publisher)."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from datetime import UTC, datetime, timedelta

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import delete, func, select, text, update

from pufferblow.database.tables.realtime_bus import (
    RealtimeConnection,
    RealtimeMeta,
    RealtimeSpool,
)

#: How long a parked frame is kept. The workers read it within moments of it being sent.
SPOOL_KEEP_SECONDS = 60


class DatabaseRealtimeBusMixin:
    def _spool_cipher(self) -> Fernet:
        """What seals parked frames: a key made from the server's secret, which every worker has. A frame can carry
        a message's text, and messages are encrypted at rest, so it must not sit in a table in the clear.
        """
        secret = str(getattr(self.config, "JWT_SECRET", "") or "")
        key = hashlib.sha256(
            b"pufferblow:realtime-spool:" + secret.encode("utf-8")
        ).digest()
        return Fernet(base64.urlsafe_b64encode(key))

    def next_channel_event_seq(self, channel_id: str) -> int:
        """The next sequence number of a channel's events, taken atomically so every worker agrees on the order."""
        with self.database_session() as session:
            value = session.execute(
                text(
                    "INSERT INTO channel_event_seq (channel_id, high_water) VALUES (:c, 1) "
                    "ON CONFLICT (channel_id) DO UPDATE SET high_water = channel_event_seq.high_water + 1 "
                    "RETURNING high_water"
                ),
                {"c": str(channel_id)},
            ).scalar_one()
            session.commit()
        return int(value)

    def get_realtime_epoch(self) -> str:
        """The epoch all workers put on their frames: made once, then shared (clients resynchronise when it changes)."""
        with self.database_session() as session:
            session.execute(
                text(
                    "INSERT INTO realtime_meta (key, value) VALUES ('epoch', :v) ON CONFLICT (key) DO NOTHING"
                ),
                {"v": secrets.token_urlsafe(8)},
            )
            session.commit()
            return session.execute(
                select(RealtimeMeta.value).where(RealtimeMeta.key == "epoch")
            ).scalar_one()

    def notify_realtime(self, channel: str, payload: str) -> None:
        """Send a notification to every worker that is listening on ``channel`` (delivered when this commits)."""
        with self.database_session() as session:
            session.execute(
                text("SELECT pg_notify(:c, :p)"), {"c": channel, "p": payload}
            )
            session.commit()

    def spool_realtime_frame(self, frame: dict) -> int:
        """Keep a frame too big for a notification, sealed, for the receivers to read by id."""
        sealed = (
            self._spool_cipher()
            .encrypt(json.dumps(frame, default=str).encode("utf-8"))
            .decode("ascii")
        )
        with self.database_session() as session:
            row = RealtimeSpool(frame={"v": 1, "sealed": sealed})
            session.add(row)
            session.flush()
            spool_id = int(row.spool_id)
            session.commit()
        self.purge_realtime_spool()
        return spool_id

    def read_spooled_realtime_frame(self, spool_id: int) -> dict | None:
        with self.database_session() as session:
            row = session.get(RealtimeSpool, int(spool_id))
            sealed = (row.frame or {}).get("sealed") if row is not None else None
        if not sealed:
            return None
        try:
            return json.loads(
                self._spool_cipher().decrypt(
                    sealed.encode("ascii"), ttl=SPOOL_KEEP_SECONDS * 5
                )
            )
        except (InvalidToken, ValueError):
            return None

    def purge_realtime_spool(self) -> int:
        """Remove parked frames older than they are ever read. Run after each new one and on a timer."""
        with self.database_session() as session:
            result = session.execute(
                delete(RealtimeSpool).where(
                    RealtimeSpool.created_at
                    < datetime.now(UTC) - timedelta(seconds=SPOOL_KEEP_SECONDS)
                )
            )
            session.commit()
            return int(result.rowcount or 0)

    # ── who is connected, on which worker ──────────────────────────────────────

    def registry_connection_opened(self, worker_id: str, user_id: str) -> None:
        """This worker holds one more socket of this person."""
        now = datetime.now(UTC)
        with self.database_session() as session:
            row = session.get(RealtimeConnection, (worker_id, str(user_id)))
            if row is None:
                session.add(
                    RealtimeConnection(
                        worker_id=worker_id,
                        user_id=str(user_id),
                        connections=1,
                        beat_at=now,
                    )
                )
            else:
                row.connections = int(row.connections) + 1
                row.beat_at = now
            session.commit()

    def registry_connection_closed(self, worker_id: str, user_id: str) -> None:
        with self.database_session() as session:
            row = session.get(RealtimeConnection, (worker_id, str(user_id)))
            if row is not None:
                if int(row.connections) <= 1:
                    session.delete(row)
                else:
                    row.connections = int(row.connections) - 1
            session.commit()

    def registry_user_elsewhere(
        self, user_id: str, worker_id: str, fresh_seconds: int = 90
    ) -> bool:
        """Does a worker other than this one hold a socket of this person (and was it heard from lately)?"""
        since = datetime.now(UTC) - timedelta(seconds=fresh_seconds)
        with self.database_session() as session:
            found = session.execute(
                select(func.count())
                .select_from(RealtimeConnection)
                .where(
                    RealtimeConnection.user_id == str(user_id),
                    RealtimeConnection.worker_id != worker_id,
                    RealtimeConnection.connections > 0,
                    RealtimeConnection.beat_at >= since,
                )
            ).scalar_one()
        return bool(found)

    def registry_beat(self, worker_id: str) -> None:
        """Say this worker is alive, and forget what workers that stopped answering held."""
        now = datetime.now(UTC)
        with self.database_session() as session:
            session.execute(
                update(RealtimeConnection)
                .where(RealtimeConnection.worker_id == worker_id)
                .values(beat_at=now)
            )
            session.execute(
                delete(RealtimeConnection).where(
                    RealtimeConnection.beat_at < now - timedelta(minutes=5)
                )
            )
            session.commit()

    def registry_clear(self, worker_id: str) -> None:
        with self.database_session() as session:
            session.execute(
                delete(RealtimeConnection).where(
                    RealtimeConnection.worker_id == worker_id
                )
            )
            session.commit()
