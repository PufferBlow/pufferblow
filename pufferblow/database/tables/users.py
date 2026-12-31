from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import JSON, DateTime, String
from sqlalchemy.orm import Mapped, mapped_column

# Base
from pufferblow.database.tables.declarative_base import Base
from pufferblow.database.tables.uuid_type import SA_UUID
from pufferblow.services.appearance.profile_settings import effective_profile_settings


def in_utc(value: datetime | None) -> datetime | None:
    """These columns hold UTC without saying so. A client reads a time with no zone as its own local time."""
    return value.replace(tzinfo=UTC) if value and value.tzinfo is None else value


class Users(Base):
    """SQLAlchemy model representing the Users table.

    This table stores user account information including authentication
    details, profile data, and server relationships.

    Attributes:
        user_id (Mapped[UUID]): Primary key, unique user identifier.
        username (Mapped[str]): Unique username for the user.
        password (Mapped[str]): Hashed password for authentication.
        about (Mapped[Optional[str]]): User's bio/description.
        avatar_url (Mapped[Optional[str]]): URL to user's avatar image.
        banner_url (Mapped[Optional[str]]): URL to user's banner image.
        inbox_id (Mapped[Optional[UUID]]): ID of user's inbox channel.
        origin_server (Mapped[str]): Origin server identifier.
        status (Mapped[str]): User's current status (online/offline).
        roles_ids (Mapped[List[str]]): List of role IDs assigned to user.
        last_seen (Mapped[Optional[datetime]]): Last seen timestamp.
        joined_servers_ids (Mapped[List[str]]): Server IDs user has joined.
        auth_token (Mapped[str]): Encrypted auth token for sessions.
        raw_auth_token (Optional[str]): Unencrypted auth token (not mapped).
        auth_token_expire_time (Mapped[Optional[datetime]]): Token expiration.
        created_at (Mapped[datetime]): Account creation timestamp.
        updated_at (Mapped[datetime]): Last update timestamp.

    Example:
        >>> user = Users(username="example", password="hashed")
        >>> print(user.username)
        'example'
    """

    __tablename__ = "users"
    __allow_unmapped__ = True

    user_id: Mapped[UUID] = mapped_column(
        SA_UUID(as_uuid=True), primary_key=True, default=uuid4
    )
    username: Mapped[str] = mapped_column(
        String(64), nullable=False, unique=True, index=True
    )
    password: Mapped[str] = mapped_column(String, default="")
    about: Mapped[str | None] = mapped_column(String, nullable=True)
    avatar_url: Mapped[str | None] = mapped_column(String, nullable=True)
    banner_url: Mapped[str | None] = mapped_column(String, nullable=True)
    # Appearance mode + identicon/color state. See
    # ``pufferblow.services.appearance.appearance`` for the curated palette and
    # seed format. avatar_kind/banner_kind are explicit so a user who
    # uploaded a custom image and then deleted it still has a sane
    # fallback (set kind back to identicon/solid manually).
    avatar_kind: Mapped[str] = mapped_column(
        String(16), nullable=False, default="identicon", server_default="identicon"
    )
    banner_kind: Mapped[str] = mapped_column(
        String(16), nullable=False, default="solid", server_default="solid"
    )
    accent_color: Mapped[str | None] = mapped_column(String(7), nullable=True)
    avatar_seed: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Profile customisation (see ``pufferblow.services.appearance.profile_settings``). ``profile_settings`` is
    # one JSON object of choices from short lists; null means "all defaults".
    pronouns: Mapped[str | None] = mapped_column(String(40), nullable=True)
    custom_status: Mapped[str | None] = mapped_column(String(60), nullable=True)
    profile_settings: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    inbox_id: Mapped[UUID | None] = mapped_column(SA_UUID(as_uuid=True), nullable=True)
    origin_server: Mapped[str] = mapped_column(String(255), default="", index=True)
    status: Mapped[str] = mapped_column(String(24), default="offline", index=True)
    roles_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    # ``active``; ``federated`` for someone who only follows the community from other software; ``pending`` while someone waits for a request-to-join to be decided (no sign-in until then); ``denied``.
    membership_status: Mapped[str] = mapped_column(
        String(12), nullable=False, default="active", server_default="active"
    )
    last_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    joined_servers_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    auth_token: Mapped[str] = mapped_column(String, default="", index=True)
    raw_auth_token: str | None = None
    auth_token_expire_time: Mapped[datetime | None] = mapped_column(
        DateTime, nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
    )

    def __repr__(self) -> str:
        """Repr special method. Credentials are masked: reprs end up in logs and tracebacks."""
        return (
            f"Users(user_id={self.user_id!r}, username={self.username!r}, "
            f"password=<redacted>, avatar_url={self.avatar_url!r}, "
            f"banner_url={self.banner_url!r}, inbox_id={self.inbox_id!r}, "
            f"origin_server={self.origin_server!r}, status={self.status!r}, "
            f"roles_ids={self.roles_ids!r}, last_seen={self.last_seen!r}, "
            f"joined_servers_ids={self.joined_servers_ids!r}, auth_token=<redacted>, "
            f"auth_token_expire_time={self.auth_token_expire_time!r}, created_at={self.created_at!r}, "
            f"updated_at={self.updated_at!r})"
        )

    def to_dict(self) -> dict:
        """The user as it may be shown to other people (and logged).

        Credentials are never included: not the password hash, nor the stored or raw auth
        token. This dict is what `/users/profile` and `/users/list` return to any signed-in
        user, so anything secret added to the table must stay out of it.
        """
        return {
            "user_id": self.user_id,
            "username": self.username,
            "about": self.about,
            "avatar_url": self.avatar_url,
            "banner_url": self.banner_url,
            "avatar_kind": self.avatar_kind,
            "banner_kind": self.banner_kind,
            "accent_color": self.accent_color,
            "avatar_seed": self.avatar_seed,
            "pronouns": self.pronouns,
            "custom_status": self.custom_status,
            "profile_settings": effective_profile_settings(self.profile_settings),
            "status": self.status,
            "origin_server": self.origin_server,
            "inbox_id": self.inbox_id,
            "roles_ids": self.roles_ids,
            "membership_status": self.membership_status or "active",
            "last_seen": in_utc(self.last_seen),
            "joined_servers_ids": self.joined_servers_ids,
            "auth_token_expire_time": in_utc(self.auth_token_expire_time),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }
