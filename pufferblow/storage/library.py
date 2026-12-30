"""What the instance is holding, where each file is used, and which files nothing uses any more.

``file_references`` cannot answer that: a reference is written when a file arrives and is never taken away, so
a replaced avatar and the attachment of a deleted message still look referenced. This reads the places a file
can actually be shown (messages, profile and server pictures, role badges, emoji and stickers) and compares.

The answer is a :class:`Snapshot`, kept for a few seconds so that paging through the list does not read every
message again. Anything that deletes takes a fresh one.

A file that is only in a direct message, or in a private channel the viewer cannot open, is listed by size and
sender alone: its name and address are left out, and its id does not give the address away.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from loguru import logger
from sqlalchemy import String, cast, delete, func, inspect, select

from pufferblow.database.tables.channels import Channels
from pufferblow.database.tables.file_objects import FileObjects, FileReferences
from pufferblow.database.tables.messages import Messages
from pufferblow.database.tables.roles import Roles
from pufferblow.database.tables.server import Server
from pufferblow.database.tables.sticker_catalog import ServerGIFs, ServerStickers
from pufferblow.database.tables.users import Users

from .path_utils import ORPHAN_GRACE_SECONDS

SNAPSHOT_SECONDS = 20
MAX_PER_PAGE = 100

#: What a file is, for the breakdown and the filter.
KINDS = ("image", "video", "audio", "file", "profile", "emoji")
#: ``new`` is a file nothing uses yet but that arrived too recently to call unused; ``loose`` is one that was
#: uploaded by itself (a bot, or a direct message that is gone) and that nothing here points to.
STATES = ("used", "unused", "loose", "new")
SORTS = ("newest", "oldest", "largest", "name")

#: Places a file is part of. Deleting it there would break something its owner chose, so it is refused.
FIXED_PLACES = (
    "profile_picture",
    "profile_banner",
    "server_icon",
    "server_banner",
    "role_badge",
    "emoji",
)

_HASH = re.compile(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])")


def _hashes(text: str | None) -> set[str]:
    return set(_HASH.findall(text)) if text else set()


def _aware(value: datetime | None) -> datetime:
    """SQLite hands back naive datetimes; treat them as UTC."""
    if value is None:
        return datetime.fromtimestamp(0, UTC)
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _kind(file_path: str, mime_type: str) -> str:
    folder = file_path.replace("\\", "/").split("/", 1)[0]
    if folder in ("avatars", "banners"):
        return "profile"
    if folder in ("stickers", "badges"):
        return "emoji"
    family = (mime_type or "").split("/", 1)[0]
    return family if family in ("image", "video", "audio") else "file"


@dataclass(slots=True)
class Uses:
    """Where one file is shown."""

    #: channel id -> [messages, the first message's id]
    channels: dict[str, list] = field(default_factory=dict)
    direct_messages: int = 0
    #: how many times, by one of ``FIXED_PLACES``
    fixed: dict[str, int] = field(default_factory=dict)

    @property
    def any(self) -> bool:
        return bool(self.channels or self.direct_messages or self.fixed)


@dataclass(slots=True)
class StoredFile:
    id: str
    file_hash: str
    path: str
    preview_path: str | None
    name: str
    size: int
    mime_type: str
    kind: str
    created_at: datetime
    last_referenced: datetime
    uploader_id: str | None
    #: Every time it arrived it was uploaded by itself, not with a message or as a picture of something.
    direct: bool
    uses: Uses
    state: str


@dataclass(slots=True)
class Channel:
    name: str
    is_private: bool


@dataclass(slots=True)
class Snapshot:
    taken_at: float
    files: list[StoredFile]
    by_id: dict[str, StoredFile]
    channels: dict[str, Channel]
    people: dict[str, dict]


def _tally(files: Iterable[StoredFile]) -> dict[str, int]:
    count = size = 0
    for file in files:
        count += 1
        size += file.size
    return {"files": count, "bytes": size}


def can_name(file: StoredFile, snapshot: Snapshot, sees_private: bool) -> bool:
    """Whether someone may be told what this file is called and where it is."""
    if file.uses.fixed:
        return True
    if any(
        sees_private or not snapshot.channels[channel].is_private
        for channel in file.uses.channels
        if channel in snapshot.channels
    ):
        return True
    if file.uses.any:
        return False
    # Nothing shows it any more, so where it was is not known. One uploaded by itself may have been in a direct
    # message; one that came with a message may have been in a private channel.
    return sees_private and not file.direct


class StorageLibrary:
    def __init__(
        self,
        database_handler: Any,
        storage_manager: Any,
        config: Any,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.database = database_handler
        self.storage = storage_manager
        self.config = config
        self._clock = clock
        self._lock = threading.Lock()
        self._snapshot: Snapshot | None = None
        #: What the file table looked like when the snapshot was taken.
        self._mark: tuple | None = None

    # ── reading ───────────────────────────────────────────────────

    def snapshot(self, *, fresh: bool = False) -> Snapshot:
        with self._lock:
            mark = self._table_mark()
            held = self._snapshot
            if (
                fresh
                or held is None
                or mark != self._mark
                or self._clock() - held.taken_at > SNAPSHOT_SECONDS
            ):
                held = self._snapshot = self._take()
                self._mark = mark
            return held

    def _table_mark(self) -> tuple:
        """Changes when a file comes or goes, so a worker notices what another one just deleted."""
        with self.database.database_session() as session:
            count, newest = session.execute(
                select(func.count(), func.max(FileObjects.last_referenced)).select_from(
                    FileObjects
                )
            ).one()
        return count, newest

    def forget(self) -> None:
        with self._lock:
            self._snapshot = None

    def _opaque_id(self, file_hash: str) -> str:
        secret = str(getattr(self.config, "JWT_SECRET", "") or "").encode()
        return hmac.new(
            secret, b"stored-file:" + file_hash.encode(), hashlib.sha256
        ).hexdigest()[:32]

    def _read_uses(self, session: Any) -> dict[str, Uses]:
        uses: dict[str, Uses] = {}

        def fixed(place: str, *texts: str | None) -> None:
            for text in texts:
                for file_hash in _hashes(text):
                    entry = uses.setdefault(file_hash, Uses())
                    entry.fixed[place] = entry.fixed.get(place, 0) + 1

        rows = session.execute(
            select(
                Messages.message_id,
                Messages.channel_id,
                cast(Messages.attachments, String),
            )
            .where(Messages.attachments.is_not(None))
            .order_by(Messages.sent_at)
            .execution_options(yield_per=1000)
        )
        for message_id, channel_id, attachments in rows:
            for file_hash in _hashes(attachments):
                entry = uses.setdefault(file_hash, Uses())
                if channel_id:
                    entry.channels.setdefault(channel_id, [0, message_id])[0] += 1
                else:
                    entry.direct_messages += 1

        for avatar, banner in session.execute(
            select(Users.avatar_url, Users.banner_url)
        ):
            fixed("profile_picture", avatar)
            fixed("profile_banner", banner)
        for avatar, banner in session.execute(
            select(Server.avatar_url, Server.banner_url)
        ):
            fixed("server_icon", avatar)
            fixed("server_banner", banner)
        for (badge,) in session.execute(select(cast(Roles.badge, String))):
            fixed("role_badge", badge)
        tables = inspect(session.connection())
        for column in (ServerStickers.sticker_url, ServerGIFs.gif_url):
            if not tables.has_table(column.class_.__tablename__):
                continue  # a new database has these only once they are used
            for (url,) in session.execute(select(column)):
                fixed("emoji", url)
        return uses

    def _take(self) -> Snapshot:
        now = self._clock()
        settled = datetime.fromtimestamp(now, UTC) - timedelta(
            seconds=ORPHAN_GRACE_SECONDS
        )
        with self.database.database_session() as session:
            # The files first: one that arrives after this is not in the list, so it cannot be called unused.
            rows = session.execute(
                select(
                    FileObjects.file_hash,
                    FileObjects.file_path,
                    FileObjects.lqip_path,
                    FileObjects.filename,
                    FileObjects.file_size,
                    FileObjects.mime_type,
                    FileObjects.created_at,
                    FileObjects.last_referenced,
                )
            ).all()
            uploader: dict[str, str] = {}
            arrived_with: set[str] = set()
            for file_hash, reference_type, entity in session.execute(
                select(
                    FileReferences.file_hash,
                    FileReferences.reference_type,
                    FileReferences.reference_entity_id,
                ).order_by(FileReferences.created_at)
            ):
                uploader.setdefault(file_hash, entity)
                if reference_type != "storage_upload":
                    arrived_with.add(file_hash)
            uses = self._read_uses(session)
            channels = {
                channel_id: Channel(name, bool(is_private))
                for channel_id, name, is_private in session.execute(
                    select(
                        Channels.channel_id, Channels.channel_name, Channels.is_private
                    )
                )
            }
            people = {
                str(user_id): {
                    "user_id": str(user_id),
                    "username": username,
                    "avatar_url": avatar_url,
                }
                for user_id, username, avatar_url in session.execute(
                    select(Users.user_id, Users.username, Users.avatar_url)
                )
            }

        files = []
        for row in rows:
            used = uses.get(row.file_hash) or Uses()
            direct = row.file_hash in uploader and row.file_hash not in arrived_with
            touched = max(_aware(row.created_at), _aware(row.last_referenced))
            if used.any:
                state = "used"
            elif touched > settled:
                state = "new"
            else:
                state = "loose" if direct else "unused"
            files.append(
                StoredFile(
                    id=self._opaque_id(row.file_hash),
                    file_hash=row.file_hash,
                    path=row.file_path,
                    preview_path=row.lqip_path,
                    name=row.filename,
                    size=int(row.file_size or 0),
                    mime_type=row.mime_type,
                    kind=_kind(row.file_path, row.mime_type),
                    created_at=_aware(row.created_at),
                    last_referenced=_aware(row.last_referenced),
                    uploader_id=(
                        uploader[row.file_hash]
                        if uploader.get(row.file_hash) in people
                        else None
                    ),
                    direct=direct,
                    uses=used,
                    state=state,
                )
            )
        return Snapshot(now, files, {f.id: f for f in files}, channels, people)

    def overview(self) -> dict:
        """How much is stored, out of how much, and what it is made of."""
        snapshot = self.snapshot()
        files = snapshot.files
        registered = sum(file.size for file in files)
        self.storage.refresh_space_limit()
        space = self.storage.backend.space()
        # What is on the disk beyond the files themselves is their small previews and a little encryption overhead.
        used = registered if space["used_bytes"] is None else space["used_bytes"]
        by_person: dict[str, list[StoredFile]] = {}
        for file in files:
            if file.uploader_id:
                by_person.setdefault(file.uploader_id, []).append(file)
        people = sorted(
            (
                {**snapshot.people[user], **_tally(own)}
                for user, own in by_person.items()
            ),
            key=lambda person: (-person["bytes"], person["username"]),
        )
        return {
            **space,
            "used_bytes": used,
            "encrypted": bool(self.storage.sse_enabled),
            "files": len(files),
            "other_bytes": max(0, used - registered),
            "kinds": [
                {"kind": kind, **_tally(f for f in files if f.kind == kind)}
                for kind in KINDS
            ],
            "unused": _tally(f for f in files if f.state == "unused"),
            "loose": _tally(f for f in files if f.state == "loose"),
            "people": people[:5],
            "grace_hours": ORPHAN_GRACE_SECONDS // 3600,
        }

    def browse(
        self,
        *,
        query: str = "",
        kind: str | None = None,
        state: str | None = None,
        uploader: str | None = None,
        sort: str = "newest",
        page: int = 1,
        per_page: int = 50,
        sees_private: bool = False,
    ) -> dict:
        """One page of the files that match, with how many there are in all."""
        snapshot = self.snapshot()
        needle = query.strip().casefold()

        def matches(file: StoredFile) -> bool:
            if kind and file.kind != kind:
                return False
            if state and file.state != state:
                return False
            if uploader and file.uploader_id != uploader:
                return False
            # A name that is withheld must not be found by guessing at it either.
            return not needle or (
                needle in file.name.casefold()
                and can_name(file, snapshot, sees_private)
            )

        found = [file for file in snapshot.files if matches(file)]
        if sort == "largest":
            found.sort(key=lambda f: (-f.size, f.id))
        elif sort == "oldest":
            found.sort(key=lambda f: (f.created_at, f.id))
        elif sort == "name":
            # Withheld names go last, in no telling order.
            found.sort(
                key=lambda f: (
                    (0, f.name.casefold(), f.id)
                    if can_name(f, snapshot, sees_private)
                    else (1, "", f.id)
                )
            )
        else:
            found.sort(key=lambda f: (-f.created_at.timestamp(), f.id))

        pages = max(1, -(-len(found) // per_page))
        page = min(page, pages)
        shown = found[(page - 1) * per_page : page * per_page]
        return {
            "files": [self._describe(f, snapshot, sees_private) for f in shown],
            "total": len(found),
            "total_bytes": sum(f.size for f in found),
            "page": page,
            "pages": pages,
            "per_page": per_page,
        }

    def _describe(
        self, file: StoredFile, snapshot: Snapshot, sees_private: bool
    ) -> dict:
        named = can_name(file, snapshot, sees_private)
        base = str(self.config.STORAGE_BASE_URL).rstrip("/")
        url = f"{base}/{file.file_hash}" if named else None
        places: list[dict] = [
            {"place": place, "count": count} for place, count in file.uses.fixed.items()
        ]
        hidden = 0
        for channel_id, (count, message_id) in file.uses.channels.items():
            channel = snapshot.channels.get(channel_id)
            if channel is None or (channel.is_private and not sees_private):
                hidden += count
                continue
            places.append(
                {
                    "place": "channel",
                    "count": count,
                    "channel_id": channel_id,
                    "channel_name": channel.name,
                    "message_id": message_id,
                }
            )
        if hidden:
            places.append({"place": "private_channel", "count": hidden})
        if file.uses.direct_messages:
            places.append(
                {"place": "direct_message", "count": file.uses.direct_messages}
            )
        return {
            "id": file.id,
            "name": file.name if named else None,
            "url": url,
            "preview_url": (
                f"{url}?variant=lqip" if url and file.preview_path else None
            ),
            "type": file.mime_type,
            "kind": file.kind,
            "size": file.size,
            "uploaded_at": file.created_at.isoformat(),
            "uploader": snapshot.people.get(file.uploader_id or ""),
            "state": file.state,
            "places": places,
            "locked": bool(file.uses.fixed),
        }

    def withheld_hashes(self, sees_private: bool) -> set[str]:
        """The files that are only in places this viewer cannot open."""
        snapshot = self.snapshot()
        return {
            f.file_hash
            for f in snapshot.files
            if f.uses.any and not can_name(f, snapshot, sees_private)
        }

    # ── deleting ──────────────────────────────────────────────────

    def _unregister(self, file: StoredFile) -> bool:
        """Drop the file's rows, unless it was uploaded again since it was looked at."""
        with self.database.database_session() as session:
            row = session.get(FileObjects, file.file_hash, with_for_update=True)
            if row is None or _aware(row.last_referenced) > file.last_referenced:
                return False
            session.execute(
                delete(FileReferences).where(FileReferences.file_hash == file.file_hash)
            )
            session.delete(row)
            session.commit()
        return True

    async def _delete(self, files: Iterable[StoredFile]) -> tuple[list[str], int]:
        from fastapi.concurrency import run_in_threadpool

        gone: list[str] = []
        freed = 0
        try:
            for file in files:
                if not await run_in_threadpool(self._unregister, file):
                    continue
                gone.append(file.id)
                freed += file.size
                for path in filter(None, (file.path, file.preview_path)):
                    try:
                        await self.storage.delete_file(path)
                    except Exception as exc:
                        # The rows are gone, so the daily sweep takes what is left on the disk.
                        logger.warning(f"Could not remove {path}: {exc}")
        finally:
            self.forget()
        return gone, freed

    async def delete(self, ids: Iterable[str]) -> dict:
        """Delete these files, except the ones that are somebody's picture, a badge or an emoji."""
        from fastapi.concurrency import run_in_threadpool

        snapshot = await run_in_threadpool(self.snapshot, fresh=True)
        wanted = list(dict.fromkeys(ids))
        files = [snapshot.by_id[i] for i in wanted if i in snapshot.by_id]
        gone, freed = await self._delete(f for f in files if not f.uses.fixed)
        return {
            "deleted": gone,
            "freed_bytes": freed,
            "kept": [f.id for f in files if f.id not in set(gone)],
        }

    async def clear_unused(self, include_loose: bool = False) -> dict:
        """Delete every file nothing uses. Ones uploaded by themselves only go when asked for."""
        from fastapi.concurrency import run_in_threadpool

        snapshot = await run_in_threadpool(self.snapshot, fresh=True)
        states = ("unused", "loose") if include_loose else ("unused",)
        gone, freed = await self._delete(f for f in snapshot.files if f.state in states)
        return {"deleted_count": len(gone), "freed_bytes": freed}
