"""The sticker and GIF catalog. Part of ``DatabaseHandler``."""

from __future__ import annotations

import datetime
import uuid

from sqlalchemy import select, update

from pufferblow.database.tables.sticker_catalog import ServerGIFs, ServerStickers


class DatabaseStickersMixin:
    """The sticker and GIF catalog."""

    def add_sticker_to_catalog(
        self,
        sticker_url: str,
        filename: str,
        uploaded_by: uuid.UUID,
        display_name: str | None = None,
        alias: str | None = None,
        kind: str = "sticker",
    ) -> str:
        """Add a sticker (or, with ``kind="emoji"``, a custom emoji) to the server catalog if it doesn't already exist.

        Args:
            sticker_url: The storage URL of the sticker.
            filename: Original filename of the sticker.
            uploaded_by: User ID of who uploaded it.
            display_name: User-facing label for the
                sticker. Falls back to the filename without its
                extension when not provided — gives a clean default
                without the admin having to type anything.
            alias: Optional ``:shortcode:``-style
                handle. Unique per instance; passing a duplicate raises.

        Returns:
            str: The sticker ID.
        """
        # Check if this sticker URL already exists. Dedup at the
        # URL layer covers the case where the admin re-uploads the
        # same file bytes (StorageManager dedupes by hash, so the
        # URL collides) — we bump usage and return the existing id.
        existing_sticker = self.get_sticker_by_url(sticker_url)
        if existing_sticker and (existing_sticker.kind or "sticker") == kind:
            self.increment_sticker_usage(existing_sticker.sticker_id)
            return existing_sticker.sticker_id

        # Sensible default for display_name: filename minus the last
        # extension. The migration backfills the same way for legacy
        # rows, so we keep that convention here.
        resolved_display_name = (display_name or "").strip()
        if not resolved_display_name:
            resolved_display_name = (
                filename.rsplit(".", 1)[0] if "." in filename else filename
            )

        resolved_alias = (alias or "").strip() or None

        sticker_id = str(uuid.uuid4())
        sticker = ServerStickers(
            sticker_id=sticker_id,
            sticker_url=sticker_url,
            filename=filename,
            display_name=resolved_display_name,
            alias=resolved_alias,
            kind=kind,
            uploaded_by=uploaded_by,
        )

        with self.database_session() as session:
            session.add(sticker)
            session.commit()

        return sticker_id

    def get_sticker_by_id(self, sticker_id: str) -> ServerStickers | None:
        """Fetch a single sticker by primary key. Returns None on miss."""
        with self.database_session() as session:
            stmt = select(ServerStickers).where(ServerStickers.sticker_id == sticker_id)
            result = session.execute(stmt).fetchone()
            return result[0] if result else None

    def get_sticker_by_alias(self, alias: str) -> ServerStickers | None:
        """Fetch a single sticker by its unique alias. Returns None on miss."""
        with self.database_session() as session:
            stmt = select(ServerStickers).where(ServerStickers.alias == alias)
            result = session.execute(stmt).fetchone()
            return result[0] if result else None

    def update_sticker_metadata(
        self,
        sticker_id: str,
        display_name: str | None = None,
        alias: str | None = None,
        is_active: bool | None = None,
    ) -> ServerStickers | None:
        """Patch a sticker's mutable metadata.

        Each arg is independently optional — pass only the fields the
        admin actually changed. Passing ``alias=""`` clears the alias
        (DB NULL); passing a value reassigns it (unique check is
        enforced by the DB index, so a 409-shaped error bubbles up
        from the session.commit()).

        Returns the refreshed row, or ``None`` if the sticker_id
        doesn't exist.
        """
        import datetime

        with self.database_session() as session:
            sticker = session.get(ServerStickers, sticker_id)
            if sticker is None:
                return None
            if display_name is not None:
                cleaned = display_name.strip()
                if cleaned:
                    sticker.display_name = cleaned
            if alias is not None:
                # Empty string explicitly clears the alias.
                cleaned_alias = alias.strip()
                sticker.alias = cleaned_alias or None
            if is_active is not None:
                sticker.is_active = is_active
            sticker.updated_at = datetime.datetime.now(datetime.UTC)
            session.commit()
            session.refresh(sticker)
            session.expunge(sticker)
            return sticker

    def delete_sticker(self, sticker_id: str) -> str | None:
        """Hard-delete a sticker row by id.

        Returns the row's ``sticker_url`` so the caller can dereference
        the underlying storage file (ref-count decrement; the file is
        only removed when no other references hold it). Returns
        ``None`` when the sticker_id doesn't exist.

        We delete rather than soft-deactivate here because the
        management UI exposes ``is_active`` separately — when the
        admin clicks Delete they want it gone, full stop. Already-
        sent messages keep their inline rendering because they
        reference the storage URL directly, not the sticker_id.
        """
        with self.database_session() as session:
            sticker = session.get(ServerStickers, sticker_id)
            if sticker is None:
                return None
            sticker_url = sticker.sticker_url
            session.delete(sticker)
            session.commit()
            return sticker_url

    def add_gif_to_catalog(
        self, gif_url: str, filename: str, uploaded_by: uuid.UUID
    ) -> str:
        """Add a GIF to the server catalog if it doesn't already exist.

        Args:
            gif_url: The storage URL of the GIF
            filename: Original filename of the GIF
            uploaded_by: User ID of who uploaded it

        Returns:
            str: The GIF ID
        """
        # Check if this GIF URL already exists
        existing_gif = self.get_gif_by_url(gif_url)
        if existing_gif:
            # Increment usage count
            self.increment_gif_usage(existing_gif.gif_id)
            return existing_gif.gif_id

        # Generate new GIF ID
        gif_id = str(uuid.uuid4())

        gif = ServerGIFs(
            gif_id=gif_id, gif_url=gif_url, filename=filename, uploaded_by=uploaded_by
        )

        with self.database_session() as session:
            session.add(gif)
            session.commit()

        return gif_id

    def get_sticker_by_url(self, sticker_url: str) -> ServerStickers | None:
        """Get a sticker by its URL.

        Args:
            sticker_url: The sticker URL

        Returns:
            ServerStickers | None: The sticker object if found
        """
        with self.database_session() as session:
            stmt = select(ServerStickers).where(
                ServerStickers.sticker_url == sticker_url
            )
            result = session.execute(stmt).fetchone()
            return result[0] if result else None

    def get_gif_by_url(self, gif_url: str) -> ServerGIFs | None:
        """Get a GIF by its URL.

        Args:
            gif_url: The GIF URL

        Returns:
            ServerGIFs | None: The GIF object if found
        """
        with self.database_session() as session:
            stmt = select(ServerGIFs).where(ServerGIFs.gif_url == gif_url)
            result = session.execute(stmt).fetchone()
            return result[0] if result else None

    def increment_sticker_usage(self, sticker_id: str) -> None:
        """Increment the usage count of a sticker.

        Args:
            sticker_id: The sticker ID
        """
        with self.database_session() as session:
            stmt = (
                update(ServerStickers)
                .values(
                    usage_count=ServerStickers.usage_count + 1,
                    updated_at=datetime.datetime.now(datetime.UTC),
                )
                .where(ServerStickers.sticker_id == sticker_id)
            )
            session.execute(stmt)
            session.commit()

    def increment_gif_usage(self, gif_id: str) -> None:
        """Increment the usage count of a GIF.

        Args:
            gif_id: The GIF ID
        """
        import datetime

        with self.database_session() as session:
            stmt = (
                update(ServerGIFs)
                .values(
                    usage_count=ServerGIFs.usage_count + 1,
                    updated_at=datetime.datetime.now(datetime.UTC),
                )
                .where(ServerGIFs.gif_id == gif_id)
            )
            session.execute(stmt)
            session.commit()

    def list_server_stickers(
        self,
        limit: int = 200,
        offset: int = 0,
        include_inactive: bool = False,
    ) -> list[dict]:
        """
        List server stickers ordered by usage count then recency.

        Args:
            limit: Maximum number of stickers to return. Default
                bumped to 200 — the picker requests the full library
                in one shot, and 200 is a comfortable ceiling for
                v1 instance libraries; pagination kicks in past that.
            offset: Pagination offset.
            include_inactive: Owner/admin view returns deactivated
                stickers too so the management UI can show them.
                Default False — the picker only ever wants active
                stickers.

        Returns:
            List of sticker dicts in the client wire shape
            (``ServerStickers.to_dict()``).
        """
        with self.database_session() as session:
            stmt = select(ServerStickers)
            if not include_inactive:
                stmt = stmt.where(ServerStickers.is_active == True)
            stmt = (
                stmt.order_by(
                    ServerStickers.usage_count.desc(),
                    ServerStickers.created_at.desc(),
                )
                .limit(limit)
                .offset(offset)
            )

            stickers = session.execute(stmt).fetchall()

            # Use the model's ``to_dict`` so the wire shape stays in
            # one place — adding a column means changing one method,
            # not three call sites.
            return [s[0].to_dict() for s in stickers]

    def list_server_gifs(self, limit: int = 50, offset: int = 0) -> list[dict]:
        """List server GIFs ordered by usage count.

        Args:
            limit: Maximum number of GIFs to return
            offset: Offset for pagination

        Returns:
            list[dict]: List of GIF dictionaries
        """
        with self.database_session() as session:
            stmt = (
                select(ServerGIFs)
                .where(ServerGIFs.is_active == True)
                .order_by(ServerGIFs.usage_count.desc(), ServerGIFs.created_at.desc())
                .limit(limit)
                .offset(offset)
            )

            gifs = session.execute(stmt).fetchall()

            return [
                {
                    "gif_id": g.gif_id,
                    "gif_url": g.gif_url,
                    "filename": g.filename,
                    "uploaded_by": str(g.uploaded_by),
                    "usage_count": g.usage_count,
                    "created_at": g.created_at,
                    "updated_at": g.updated_at,
                }
                for g in gifs
            ]
