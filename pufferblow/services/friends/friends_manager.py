"""Friend graph manager — business logic over the `friendships` table.

The route layer (`api/routes/friends.py`) is a thin wrapper over this
class; the lifecycle invariants live here so they're testable
independently of FastAPI plumbing.

Invariants enforced:

  * No self-friend. A user can't friend themselves.
  * No duplicate pair, in either direction. If A already has a
    pending or accepted friendship with B, sending B → A returns
    the existing row instead of creating a second one.
  * Only the addressee can accept a pending request. Either side
    can cancel (delete the row).
  * `accept_request` only flips status when the actor is the
    addressee AND the current status is `pending`.

Status taxonomy is intentionally small for the v1.0 foundation —
just `pending` and `accepted`. `blocked` is a separate concern that
needs its own table (see the rationale in `tables/friendships.py`).
"""

from __future__ import annotations

import datetime
import uuid
from typing import TYPE_CHECKING

from loguru import logger
from sqlalchemy import and_, or_, select

from pufferblow.database.tables.friend_request_blocks import FriendRequestBlocks
from pufferblow.database.tables.friendships import Friendships
from pufferblow.database.tables.users import Users

if TYPE_CHECKING:
    from pufferblow.database.database_handler import DatabaseHandler


# Lifecycle states. Stored as plain text in the DB; this constant is
# the source of truth and any new state added here must be reflected
# in the route layer's response validation.
STATUS_PENDING = "pending"
STATUS_ACCEPTED = "accepted"


class FriendsError(Exception):
    """Raised for any client-recoverable friend-graph error.

    Carries a `status_code` so the route layer can translate it to
    the right HTTP status without re-matching exception classes.
    """

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


class FriendsManager:
    """Friend-graph lifecycle: send, accept, cancel, list."""

    def __init__(self, database_handler: DatabaseHandler) -> None:
        self.database_handler = database_handler

    # ── Internal helpers ──────────────────────────────────────────

    def _find_pair(self, session, user_a: str, user_b: str) -> Friendships | None:
        """Return the friendship row between two users (any direction).

        We don't normalize the pair on insert (`requester_id` /
        `addressee_id` keep their original roles for provenance), so
        the lookup walks both directions in one query.
        """
        a = self._normalize_user_id(user_a)
        b = self._normalize_user_id(user_b)
        stmt = select(Friendships).where(
            or_(
                and_(
                    Friendships.requester_id == a,
                    Friendships.addressee_id == b,
                ),
                and_(
                    Friendships.requester_id == b,
                    Friendships.addressee_id == a,
                ),
            )
        )
        return session.execute(stmt).scalar_one_or_none()

    def _normalize_user_id(self, value):
        """Coerce a user_id input to a `uuid.UUID`."""
        if isinstance(value, uuid.UUID):
            return value
        try:
            return uuid.UUID(str(value))
        except (TypeError, ValueError):
            # Bubble up as a 400 so the route can return a clean
            # "invalid user_id" instead of a 500.
            raise FriendsError(f"Invalid user_id: {value!r}", status_code=400)

    # ── Lifecycle ────────────────────────────────────────────────

    def send_request(self, *, requester_id: str, addressee_id: str) -> Friendships:
        """Send a friend request from `requester` to `addressee`.

        Returns the resulting friendship row. If a row already exists
        for the pair (either direction, either status), it's returned
        unchanged — the operation is idempotent and the caller can
        check `.status` to know whether anything actually happened.

        Raises:
          * `FriendsError(400)` on self-friend or invalid id.
          * `FriendsError(403)` when the addressee has blocked
            incoming requests from the requester. We do NOT reveal
            "you are blocked" to keep the failure indistinguishable
            from other server-side rejections; the wire message
            simply says the request was rejected by the recipient.
        """
        if str(requester_id) == str(addressee_id):
            raise FriendsError("You can't friend yourself.", status_code=400)

        with self.database_handler.database_session() as session:
            # Block check — the addressee may have blocked incoming
            # requests from this requester. Single point lookup on
            # the composite PK; cheap on the hot path.
            blocked_row = session.execute(
                select(FriendRequestBlocks).where(
                    FriendRequestBlocks.blocker_id
                    == self._normalize_user_id(addressee_id),
                    FriendRequestBlocks.blocked_id
                    == self._normalize_user_id(requester_id),
                )
            ).scalar_one_or_none()
            if blocked_row is not None:
                # Deliberately vague — see docstring above.
                raise FriendsError(
                    "This user is not accepting friend requests.",
                    status_code=403,
                )

            existing = self._find_pair(session, requester_id, addressee_id)
            if existing is not None:
                # Already on the graph in some form. Return as-is —
                # this matches the "send a request you already sent"
                # idempotency contract used by most messaging apps.
                return existing

            row = Friendships(
                friendship_id=str(uuid.uuid4()),
                requester_id=self._normalize_user_id(requester_id),
                addressee_id=self._normalize_user_id(addressee_id),
                status=STATUS_PENDING,
            )
            session.add(row)
            session.commit()
            session.refresh(row)
            logger.info(
                "Friend request sent: {req} -> {ad} (friendship_id={fid})",
                req=requester_id,
                ad=addressee_id,
                fid=row.friendship_id,
            )
            return row

    def accept_request(self, *, friendship_id: str, actor_user_id: str) -> Friendships:
        """Flip a pending request to accepted.

        Only the addressee can accept. Anyone else (including the
        original requester) gets a 403.

        Raises `FriendsError(404)` if the row doesn't exist,
        `FriendsError(403)` if the actor isn't the addressee,
        `FriendsError(409)` if the row is not in `pending`.
        """
        with self.database_handler.database_session() as session:
            row = session.execute(
                select(Friendships).where(Friendships.friendship_id == friendship_id)
            ).scalar_one_or_none()
            if row is None:
                raise FriendsError("Friendship not found.", status_code=404)
            if str(row.addressee_id) != str(actor_user_id):
                raise FriendsError(
                    "Only the recipient can accept this request.",
                    status_code=403,
                )
            if row.status != STATUS_PENDING:
                raise FriendsError(
                    f"This request is already {row.status}.", status_code=409
                )

            row.status = STATUS_ACCEPTED
            row.updated_at = datetime.datetime.now(datetime.UTC)
            session.add(row)
            session.commit()
            session.refresh(row)
            logger.info(
                "Friend request accepted: friendship_id={fid} by user={u}",
                fid=friendship_id,
                u=actor_user_id,
            )
            return row

    def delete_relationship(self, *, friendship_id: str, actor_user_id: str) -> str:
        """Cancel a pending request OR unfriend an accepted relationship.

        Either side of the pair can call this; the requester
        "cancels" a pending row, the addressee "rejects" it, and
        either side "unfriends" an accepted row. Returns the user id
        of the other person in the row that was deleted.

        Raises `FriendsError(404)` if the row doesn't exist,
        `FriendsError(403)` if the actor isn't part of the pair.
        """
        with self.database_handler.database_session() as session:
            row = session.execute(
                select(Friendships).where(Friendships.friendship_id == friendship_id)
            ).scalar_one_or_none()
            if row is None:
                raise FriendsError("Friendship not found.", status_code=404)
            if str(row.requester_id) != str(actor_user_id) and str(
                row.addressee_id
            ) != str(actor_user_id):
                raise FriendsError(
                    "You aren't a member of this friendship.",
                    status_code=403,
                )

            other_user_id = (
                str(row.addressee_id)
                if str(row.requester_id) == str(actor_user_id)
                else str(row.requester_id)
            )
            session.delete(row)
            session.commit()
            logger.info(
                "Friendship deleted: friendship_id={fid} by user={u}",
                fid=friendship_id,
                u=actor_user_id,
            )
            return other_user_id

    def unfriend(self, *, actor_user_id: str, other_user_id: str) -> bool:
        """Delete the accepted friendship between two users (by other-side id).

        Convenience over `delete_relationship` for the
        `DELETE /api/v1/friends/{user_id}` shape — the client knows
        the other person's user_id but not the friendship row id.
        Returns True iff a row was deleted; False if there was no
        accepted relationship to remove (idempotent).
        """
        with self.database_handler.database_session() as session:
            row = self._find_pair(session, actor_user_id, other_user_id)
            if row is None or row.status != STATUS_ACCEPTED:
                return False
            session.delete(row)
            session.commit()
            logger.info(
                "Unfriend: actor={a} other={o}",
                a=actor_user_id,
                o=other_user_id,
            )
            return True

    # ── Reads ────────────────────────────────────────────────────

    def _hydrate_other_user(self, session, user_ids: list[str]) -> dict[str, dict]:
        """One-shot lookup of identity fields for a batch of user ids.

        Returns a dict keyed by stringified user_id whose values are
        small dicts of the user-facing identity:

            {
                "username": <str>,
                "origin_server": <str>,
                "avatar_url": <str | None>,
                "status": <str>,
            }

        For shadow rows (federated users mirrored via WebFinger)
        the stored `origin_server` is the remote host, which is
        exactly what the client wants to render as
        "username@remote-host". For native local users `origin_server`
        is empty / None and the client treats it as "this instance".

        `avatar_url` and `status` let the client render an avatar
        circle + presence dot on each friend / pending / blocked row
        without a follow-up `/users/{id}` lookup per row. Both
        degrade gracefully — empty avatar_url falls back to the
        client's DiceBear identicon keyed on username.

        Empty input → empty dict; missing rows → omitted from the
        result so the caller can detect dangling foreign-key
        references (shouldn't happen given CASCADE, but defensive).
        """
        if not user_ids:
            return {}
        normalized = [self._normalize_user_id(uid) for uid in user_ids]
        rows = session.execute(
            select(
                Users.user_id,
                Users.username,
                Users.origin_server,
                Users.avatar_url,
                Users.status,
            ).where(Users.user_id.in_(normalized))
        ).all()
        return {
            str(row[0]): {
                "username": row[1] or "",
                "origin_server": row[2] or "",
                "avatar_url": row[3] or None,
                "status": row[4] or "offline",
            }
            for row in rows
        }

    def _attach_identity(self, payload: dict, identity_map: dict[str, dict]) -> dict:
        """Splice the resolved identity onto a friendship dict."""
        identity = identity_map.get(payload.get("other_user_id", ""), {})
        payload["other_username"] = identity.get("username", "")
        payload["other_origin_server"] = identity.get("origin_server", "")
        payload["other_avatar_url"] = identity.get("avatar_url")
        payload["other_status"] = identity.get("status", "offline")
        return payload

    def list_friends(self, *, user_id: str) -> list[dict]:
        """Return every accepted friend for `user_id`.

        Each row carries the friendship row PLUS:
          * `other_user_id`        — the side of the pair that isn't `user_id`
          * `other_username`       — joined from `users.username`
          * `other_origin_server`  — joined from `users.origin_server`;
                                     empty string for local users.
        Client renders `<username>@<origin_server>` or just `<username>`
        when origin is empty (local).
        """
        normalized = self._normalize_user_id(user_id)
        with self.database_handler.database_session() as session:
            rows = (
                session.execute(
                    select(Friendships).where(
                        Friendships.status == STATUS_ACCEPTED,
                        or_(
                            Friendships.requester_id == normalized,
                            Friendships.addressee_id == normalized,
                        ),
                    )
                )
                .scalars()
                .all()
            )

            shaped: list[dict] = []
            other_ids: list[str] = []
            for row in rows:
                other_user_id = (
                    str(row.addressee_id)
                    if str(row.requester_id) == str(user_id)
                    else str(row.requester_id)
                )
                other_ids.append(other_user_id)
                shaped.append(
                    {
                        **row.to_dict(),
                        "other_user_id": other_user_id,
                    }
                )

            identity_map = self._hydrate_other_user(session, other_ids)
            return [self._attach_identity(p, identity_map) for p in shaped]

    def list_pending(self, *, user_id: str) -> dict:
        """Return the user's incoming + outgoing pending requests.

        Same identity hydration as `list_friends`. Split by direction
        so the UI can label each section ("Sent" vs "Received") without
        re-deriving from requester / addressee on the client.
        """
        normalized = self._normalize_user_id(user_id)
        with self.database_handler.database_session() as session:
            incoming = (
                session.execute(
                    select(Friendships).where(
                        Friendships.status == STATUS_PENDING,
                        Friendships.addressee_id == normalized,
                    )
                )
                .scalars()
                .all()
            )
            outgoing = (
                session.execute(
                    select(Friendships).where(
                        Friendships.status == STATUS_PENDING,
                        Friendships.requester_id == normalized,
                    )
                )
                .scalars()
                .all()
            )

            shaped_in = [
                {**row.to_dict(), "other_user_id": str(row.requester_id)}
                for row in incoming
            ]
            shaped_out = [
                {**row.to_dict(), "other_user_id": str(row.addressee_id)}
                for row in outgoing
            ]
            identity_map = self._hydrate_other_user(
                session,
                [p["other_user_id"] for p in shaped_in + shaped_out],
            )

        return {
            "incoming": [self._attach_identity(p, identity_map) for p in shaped_in],
            "outgoing": [self._attach_identity(p, identity_map) for p in shaped_out],
        }

    # ── Block list ───────────────────────────────────────────────

    def block_user(self, *, blocker_id: str, blocked_id: str) -> FriendRequestBlocks:
        """Block incoming friend requests from `blocked_id` toward `blocker_id`.

        Side effects on existing graph state:
          * Any pending friend request from `blocked_id` → `blocker_id`
            is DELETED in the same transaction so the blocker isn't
            left with a stale inbox row.
          * An ACCEPTED friendship is left intact — see the rationale
            in the table docstring. To end the friendship the user
            calls `unfriend` separately.

        Idempotent — re-blocking returns the existing row unchanged.
        """
        if str(blocker_id) == str(blocked_id):
            raise FriendsError("You can't block yourself.", status_code=400)

        blocker = self._normalize_user_id(blocker_id)
        blocked = self._normalize_user_id(blocked_id)
        with self.database_handler.database_session() as session:
            existing = session.execute(
                select(FriendRequestBlocks).where(
                    FriendRequestBlocks.blocker_id == blocker,
                    FriendRequestBlocks.blocked_id == blocked,
                )
            ).scalar_one_or_none()
            if existing is not None:
                return existing

            row = FriendRequestBlocks(
                blocker_id=blocker,
                blocked_id=blocked,
            )
            session.add(row)

            # Delete any pending request from blocked → blocker so the
            # blocker's inbox reflects the block immediately. Pending
            # requests in the OTHER direction (blocker → blocked) are
            # the blocker's own outgoing — left alone; they can
            # cancel via the normal delete path if they want to.
            pending = session.execute(
                select(Friendships).where(
                    Friendships.requester_id == blocked,
                    Friendships.addressee_id == blocker,
                    Friendships.status == STATUS_PENDING,
                )
            ).scalar_one_or_none()
            if pending is not None:
                session.delete(pending)

            session.commit()
            session.refresh(row)
            logger.info(
                "Friend-request block: blocker={a} blocked={b}",
                a=blocker_id,
                b=blocked_id,
            )
            return row

    def unblock_user(self, *, blocker_id: str, blocked_id: str) -> bool:
        """Remove a friend-request block.

        Returns True iff a row was deleted; False if there was no
        block to remove (idempotent).
        """
        with self.database_handler.database_session() as session:
            row = session.execute(
                select(FriendRequestBlocks).where(
                    FriendRequestBlocks.blocker_id
                    == self._normalize_user_id(blocker_id),
                    FriendRequestBlocks.blocked_id
                    == self._normalize_user_id(blocked_id),
                )
            ).scalar_one_or_none()
            if row is None:
                return False
            session.delete(row)
            session.commit()
            logger.info(
                "Friend-request unblock: blocker={a} blocked={b}",
                a=blocker_id,
                b=blocked_id,
            )
            return True

    def is_viewer_blocked_by(self, *, viewer_id: str, target_id: str) -> bool:
        """Has ``target_id`` blocked ``viewer_id`` from sending them
        friend requests?

        Used by the profile-read paths to scrub identifying fields
        (avatar / banner / about / status) so a viewer the target
        has blocked sees only the bare username — same wire shape
        for them as a stranger they've never met. The block remains
        silent from the viewer's perspective: no special error, no
        UI hint, the redaction looks identical to a profile that
        was simply never customised.

        Returns False when the table doesn't exist (test path that
        skips the friend-block migration) or on any other read
        failure — fail open rather than block-by-default, because
        the failure mode of "redact everyone's avatar" is worse
        than the failure mode of "miss a block check."
        """
        if not viewer_id or not target_id:
            return False
        try:
            with self.database_handler.database_session() as session:
                row = session.execute(
                    select(FriendRequestBlocks).where(
                        FriendRequestBlocks.blocker_id
                        == self._normalize_user_id(target_id),
                        FriendRequestBlocks.blocked_id
                        == self._normalize_user_id(viewer_id),
                    )
                ).scalar_one_or_none()
                return row is not None
        except Exception as exc:
            logger.warning(
                "is_viewer_blocked_by failed: viewer={v} target={t}: {err}",
                v=viewer_id,
                t=target_id,
                err=str(exc),
            )
            return False

    def either_blocked(self, user_a: str, user_b: str) -> bool:
        """Has one of the two blocked the other? Then neither can write to or call the other."""
        return self.is_viewer_blocked_by(
            viewer_id=user_a, target_id=user_b
        ) or self.is_viewer_blocked_by(viewer_id=user_b, target_id=user_a)

    def list_blocks(self, *, blocker_id: str) -> list[dict]:
        """Return every user the actor has blocked from sending requests.

        Hydrated with the blocked user's `username` + `origin_server`
        so the client's Blocked tab can render
        "<username>@<origin>" instead of a raw user_id.
        """
        normalized = self._normalize_user_id(blocker_id)
        with self.database_handler.database_session() as session:
            rows = (
                session.execute(
                    select(FriendRequestBlocks).where(
                        FriendRequestBlocks.blocker_id == normalized
                    )
                )
                .scalars()
                .all()
            )
            identity_map = self._hydrate_other_user(
                session, [str(row.blocked_id) for row in rows]
            )

        results: list[dict] = []
        for row in rows:
            blocked_id = str(row.blocked_id)
            identity = identity_map.get(blocked_id, {})
            results.append(
                {
                    **row.to_dict(),
                    "blocked_username": identity.get("username", ""),
                    "blocked_origin_server": identity.get("origin_server", ""),
                    "blocked_avatar_url": identity.get("avatar_url"),
                }
            )
        return results
