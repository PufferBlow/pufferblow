"""
Pydantic models for API request/response validation.

This module contains all Pydantic schemas used for validating
API requests and responses across all routes.
"""

from typing import Any

from pydantic import BaseModel, Field, field_validator, model_validator

from pufferblow.services.channels.channel_rules import (
    MAX_SLOW_MODE_SECONDS,
    MAX_USER_LIMIT,
)

# ============================================================================
# User Authentication Schemas
# ============================================================================


class SignupRequest(BaseModel):

    username: str
    password: str
    # Needed when the server is invite-only (and lets someone skip the wait on a request-to-join server).
    invite_code: str | None = None
    # For a request-to-join server: what to tell the people who decide.
    message: str | None = Field(default=None, max_length=300)
    email: str | None = Field(default=None, max_length=254)


class SigninRequest(BaseModel):

    username: str
    password: str


class SigninQuery(BaseModel):

    username: str = Field(min_length=1)
    password: str = Field(min_length=1)


class AuthTokenQuery(BaseModel):

    auth_token: str = Field(min_length=1)


class JoinServerRequest(BaseModel):
    """Body shape for `POST /api/v1/users/joined-servers`.

    `target` is the remote instance's host:port (since v1.0 that's
    the canonical server identifier — it doubles as the addressable
    location). Accepts forms with or without an http(s):// prefix;
    the route normalizes before persisting.
    """

    auth_token: str = Field(min_length=1)
    target: str = Field(min_length=1, max_length=255)


class RefreshTokenRequest(BaseModel):

    refresh_token: str = Field(min_length=1)


class DecentralizedChallengeRequest(BaseModel):

    auth_token: str = Field(min_length=1)
    node_id: str = Field(min_length=1, max_length=255)


class DecentralizedVerifyRequest(BaseModel):

    challenge_id: str = Field(min_length=1)
    node_public_key: str = Field(min_length=1)
    challenge_signature: str = Field(min_length=1)
    shared_secret: str = Field(min_length=8)


class DecentralizedSessionIntrospectRequest(BaseModel):

    session_token: str = Field(min_length=1)


class DecentralizedSessionRevokeRequest(BaseModel):

    auth_token: str = Field(min_length=1)
    session_id: str = Field(min_length=1)


# ============================================================================
# User Profile Schemas
# ============================================================================


class UserProfileRequest(BaseModel):

    auth_token: str = Field(min_length=1)
    user_id: str | None = None  # Optional for current user profile


class UserProfileQuery(BaseModel):

    user_id: str = Field(min_length=1)
    auth_token: str = Field(min_length=1)


class EditProfileRequest(BaseModel):

    auth_token: str
    new_username: str | None = None
    status: str | None = None
    new_password: str | None = None
    old_password: str | None = None
    about: str | None = None
    pronouns: str | None = None
    custom_status: str | None = None


class EditProfileQuery(BaseModel):

    auth_token: str = Field(min_length=1)
    new_username: str | None = None
    status: str | None = None
    new_password: str | None = None
    old_password: str | None = None
    about: str | None = None


class ResetTokenRequest(BaseModel):

    auth_token: str
    password: str


class ListUsersRequest(BaseModel):

    auth_token: str


class ListUsersResponse(BaseModel):

    status_code: int
    users: list[dict]  # Keep as dict for now since complex nested user structure


# ============================================================================
# Channel Schemas
# ============================================================================


class ListChannelsRequest(BaseModel):

    auth_token: str


class ListChannelsResponse(BaseModel):

    status_code: int
    channels: list = []  # Keep as list for now since complex nested channel structure


class CreateChannelRequest(BaseModel):

    auth_token: str = Field(min_length=1)
    channel_name: str = Field(min_length=1)
    is_private: bool = False
    channel_type: str = Field(default="text", pattern="^(text|voice|mixed)$")


class UpdateChannelRequest(BaseModel):
    """UpdateChannelRequest class.

    Used by the admin "edit channel" flow in the control panel.
    ``channel_type`` is intentionally NOT included here: switching a
    text channel into voice (or vice versa) is treated as a separate
    destructive operation (different message vs. participant
    semantics, different SFU plumbing) and the UI surfaces it as a
    fixed badge. To change a channel's medium, delete and recreate.
    """

    auth_token: str = Field(min_length=1)
    channel_name: str | None = Field(default=None, min_length=1)
    is_private: bool | None = None
    #: One line about what the channel is for; "" clears it.
    topic: str | None = Field(default=None, max_length=256)
    #: The category to put it in; "" or null takes it out of its category.
    category_id: str | None = None
    #: Its order among the channels of its category, smallest first.
    position: int | None = Field(default=None, ge=0, le=100000)
    #: Text and mixed channels: seconds a member waits between messages; 0 turns it off.
    slow_mode_seconds: int | None = Field(default=None, ge=0, le=MAX_SLOW_MODE_SECONDS)
    #: Text and mixed channels: whether stickers from other servers can be sent.
    outside_stickers: bool | None = None
    #: Voice and mixed channels: how many people fit in the call; 0 for no limit.
    user_limit: int | None = Field(default=None, ge=0, le=MAX_USER_LIMIT)
    #: Voice and mixed channels: the call's sound quality; "" goes back to the instance's.
    audio_quality: str | None = Field(default=None, pattern="^(low|balanced|high)?$")


class CategoryRequest(BaseModel):
    """Create or rename a channel category."""

    auth_token: str = Field(min_length=1)
    name: str = Field(min_length=1, max_length=64)


class CategoryOrderRequest(BaseModel):
    """Put these categories first, in this order."""

    auth_token: str = Field(min_length=1)
    category_ids: list[str] = Field(max_length=200)


class CreateChannelResponse(BaseModel):

    status_code: int
    message: str
    channel_data: dict  # Keep complex dict structure for channel data


class CreateChannelQuery(BaseModel):

    auth_token: str = Field(min_length=1)
    channel_name: str = Field(min_length=1)
    is_private: bool = False


class ChannelOperationsQuery(BaseModel):

    auth_token: str = Field(min_length=1)
    target_user_id: str = Field(min_length=1)


# ============================================================================
# Voice Channel Schemas
# ============================================================================


class VoiceSessionCreateRequest(BaseModel):
    """Create or join a voice session request."""

    auth_token: str = Field(min_length=1)
    #: Left out, the instance's default applies. A channel with its own quality uses that either way.
    quality_profile: str | None = Field(default=None, pattern="^(low|balanced|high)$")


class VoiceSessionLeaveRequest(BaseModel):
    """Leave voice session request."""

    auth_token: str = Field(min_length=1)


class VoiceSessionActionRequest(BaseModel):
    """Apply participant action inside voice session."""

    auth_token: str = Field(min_length=1)
    action: str = Field(min_length=1)
    payload: dict = Field(default_factory=dict)


class VoiceJoinTokenConsumeRequest(BaseModel):
    """Internal request payload for one-time join-token consume."""

    join_token: str = Field(min_length=1)


class InternalVoiceEventRequest(BaseModel):
    """Internal signed event payload emitted by SFU."""

    event_type: str = Field(min_length=1)
    payload: dict = Field(default_factory=dict)


class InternalVoiceBootstrapRequest(BaseModel):
    """Signed bootstrap request emitted by media-sfu at startup."""

    service: str = Field(min_length=1)
    nonce: str = Field(min_length=1)


class DmCallInviteRequest(BaseModel):
    """Start a 1:1 DM voice call."""

    auth_token: str = Field(min_length=1)
    callee_id: str = Field(min_length=1)


class DmCallActionRequest(BaseModel):
    """Accept/reject/end a DM call (no extra payload needed)."""

    auth_token: str = Field(min_length=1)


class DmCallSignalRequest(BaseModel):
    """Relay one P2P SDP offer/answer/ICE candidate to the other participant."""

    auth_token: str = Field(min_length=1)
    signal_type: str = Field(pattern="^(offer|answer|candidate|relay)$")
    payload: dict = Field(default_factory=dict)


class DmCallFallbackRequest(BaseModel):
    """Request the SFU fallback session after a failed P2P attempt."""

    auth_token: str = Field(min_length=1)
    quality_profile: str = Field(default="balanced", pattern="^(low|balanced|high)$")


class AdoptedBlock(BaseModel):
    """One entry taken from another instance's block list."""

    host: str = Field(min_length=1, max_length=255)
    reasons: list[str] = Field(default_factory=list)
    note: str | None = None


class InternalVoiceParticipant(BaseModel):
    """One person a media-sfu instance is holding in a room."""

    session_id: str = Field(min_length=1, max_length=64)
    user_id: str = Field(min_length=1, max_length=64)


class InternalVoiceCheckRequest(BaseModel):
    """Signed question from media-sfu: which of these people have to be dropped?"""

    participants: list[InternalVoiceParticipant] = Field(max_length=5000)


class InternalVoiceHeartbeatRequest(BaseModel):
    """Periodic signed heartbeat from one media-sfu instance into the registry."""

    instance_id: str = Field(min_length=1, max_length=64)
    region: str = Field(default="default", max_length=64)
    signaling_url: str = Field(min_length=1)
    internal_api_base: str | None = Field(default=None)
    current_peers: int = Field(default=0, ge=0)
    max_total_peers: int = Field(default=0, ge=0)


# ============================================================================
# Message Schemas
# ============================================================================


class MessageAttachment(BaseModel):
    """Pydantic model for message attachments"""

    url: str
    filename: str
    type: str
    size: int | None = None
    #: A tiny copy of a picture, to show while the picture loads.
    lqip_url: str | None = None
    #: What the file shows (alt text), when the sender wrote one.
    description: str | None = None
    #: A sticker's name, and the server it came from when that is not this one.
    display_name: str | None = None
    server: str | None = None


class ReactionSummary(BaseModel):
    """Aggregated reaction info attached to a message."""

    emoji: str
    count: int
    viewer_reacted: bool = False
    user_ids: list[str] = []


class MessageData(BaseModel):
    """Pydantic model for individual message data"""

    message_id: str
    channel_id: str | None = None
    conversation_id: str | None = None
    sender_id: str
    message: str
    sent_at: str
    attachments: list[MessageAttachment] = []
    reactions: list[ReactionSummary] = []
    username: str
    # User profile fields for reducing frontend requests
    sender_user_id: str | None = None
    sender_avatar_url: str | None = None
    sender_banner_url: str | None = None
    sender_status: str | None = None
    sender_roles: list | None = None
    sender_about: str | None = None
    sender_last_seen: str | None = None
    sender_created_at: str | None = None
    reply_to_message_id: str | None = None
    #: The answered message: {message_id, author_id, author_name, author_avatar_url,
    #: content, has_attachments, deleted}.
    reply_to: dict | None = None
    #: Set when this message was forwarded from another one.
    forwarded_from_message_id: str | None = None


class LoadMessagesQuery(BaseModel):

    auth_token: str = Field(min_length=1)
    page: int = Field(default=1, ge=1)
    messages_per_page: int = Field(default=20, ge=1, le=50)


class LoadMessagesResponse(BaseModel):
    """Pydantic model for load messages API response.

    `next_cursor` is populated when the request used the keyset
    pagination path (`before_cursor` query param). It is the opaque
    handle the client should send back as `before_cursor` to fetch
    the next page of older messages. `None` means "this is the last
    page" or "this request didn't use cursor pagination".
    """

    status_code: int
    messages: list[MessageData]
    next_cursor: str | None = None


class SearchMessagesResponse(BaseModel):
    """Pydantic model for channel message search API response."""

    status_code: int
    messages: list[MessageData]
    query: str
    scanned: int
    truncated_scan: bool


class SendMessageQuery(BaseModel):

    auth_token: str = Field(min_length=1)
    message: str = Field(min_length=1)


class SendMessageForm(BaseModel):
    """Message send request model for validation using Pydantic data classes"""

    auth_token: str = Field(
        ..., min_length=1, description="User's authentication token"
    )
    message: str = Field("", description="Message content")
    sent_at: str = Field(
        "", description="ISO timestamp when message was sent by client"
    )
    attachments: list = Field(
        default_factory=list, description="File attachments (optional)"
    )
    reply_to_message_id: str | None = Field(
        None, description="message_id (in the same channel) this message replies to"
    )
    nonce: str | None = Field(
        None,
        min_length=1,
        max_length=128,
        description="Client-generated idempotency key; a retry with the same nonce never posts twice",
    )

    @field_validator("auth_token")
    @classmethod
    def validate_auth_token(cls, v):
        if not v or not v.strip():
            raise ValueError("auth_token cannot be empty")
        return v.strip()

    @field_validator("sent_at")
    @classmethod
    def validate_sent_at(cls, v):
        if v and v.strip():
            # Validate ISO timestamp format if provided
            try:
                from datetime import datetime

                datetime.fromisoformat(v.replace("Z", "+00:00"))
            except ValueError:
                raise ValueError("sent_at must be a valid ISO timestamp")
        return v


class MessageOperationsQuery(BaseModel):

    auth_token: str = Field(min_length=1)
    message_id: str = Field(min_length=1)


class MessageReportRequest(BaseModel):
    """Submit one or more message reports."""

    auth_token: str = Field(min_length=1)
    message_ids: list[str] = Field(min_length=1)
    category: str = Field(min_length=1, max_length=100)
    description: str | None = Field(default=None, max_length=500)


class UserReportRequest(BaseModel):
    """Submit a report against a user."""

    auth_token: str = Field(min_length=1)
    target_user_id: str = Field(min_length=1)
    category: str = Field(min_length=1, max_length=100)
    description: str | None = Field(default=None, max_length=500)


class UserBanRequest(BaseModel):
    """Ban a user from the current home instance."""

    auth_token: str = Field(min_length=1)
    reason: str | None = Field(default=None, max_length=500)


class UserTimeoutRequest(BaseModel):
    """Apply a temporary communication timeout to a user."""

    auth_token: str = Field(min_length=1)
    duration_minutes: int = Field(ge=1, le=40320)
    reason: str | None = Field(default=None, max_length=500)


class GetReportsRequest(BaseModel):
    """Fetch moderation reports."""

    auth_token: str = Field(min_length=1)
    limit: int = Field(default=100, ge=1, le=500)


class ResolveReportRequest(BaseModel):
    """Resolve a moderation report."""

    auth_token: str = Field(min_length=1)
    action: str = Field(min_length=1, max_length=50)
    reason: str | None = Field(default=None, max_length=500)


class DirectMessageSendRequest(BaseModel):
    """Send direct message to local or remote peer."""

    auth_token: str = Field(min_length=1)
    peer: str = Field(
        min_length=1,
        description="Peer user_id/username for local DM, or remote handle user@domain, or actor URI",
    )
    # `min_length=1` removed — a sticker-only message has an empty
    # body. We validate "either body OR attachments OR stickers" at
    # the route layer below, same as the channel send path.
    message: str = Field(default="")
    sent_at: str | None = Field(
        default=None, description="Optional ISO timestamp sent by client"
    )
    nonce: str | None = Field(
        default=None,
        max_length=128,
        description="Given back in the live event to the sender's own devices, so the one that sent it knows it",
    )
    # Two shapes accepted, both for back-compat and for richer
    # rendering on read:
    #   * Plain URL strings (legacy / federation outbound form).
    #     The server forwards these as-is in the ActivityPub Note's
    #     `attachment` array.
    #   * Typed dicts {url, filename, type, size}. Same shape the
    #     channel send path uses internally. Carrying type/filename
    #     fixes the "image attachments render as a generic file"
    #     bug — the storage URL `/storage/<hash>` has no extension
    #     for the client renderer to infer the MIME from, so the
    #     server-known type has to ride along with it.
    # The route layer normalises both into the internal list of
    # dicts before storing.
    attachments: list = Field(
        default_factory=list,
        description=(
            "Optional attachments. Each entry may be a URL string "
            "(forwarded as-is to ActivityPub) or an object "
            "{url, filename, type, size} with MIME/filename hints "
            "that the renderer uses to pick the right bubble."
        ),
    )
    sticker_ids: list[str] = Field(
        default_factory=list,
        description=(
            "Sticker IDs from the instance library to attach. The "
            "server resolves each id to its storage URL and includes "
            "it in the federated Note's attachment array — remote "
            "peers see a normal media attachment, local renderers "
            "see the sticker_id and route through the inline "
            "StickerRenderer."
        ),
    )
    outside_sticker_server: str = Field(
        default="",
        max_length=255,
        description="To send another server's sticker: the server it is from, with `outside_sticker_pass`",
    )
    outside_sticker_pass: str = Field(
        default="",
        max_length=2048,
        description="The pass that server gave for the sticker (`POST /api/v1/stickers/{id}/pass` there)",
    )
    reply_to_message_id: str | None = Field(
        default=None,
        description="message_id this is a reply to, if any. Federated as the Note's inReplyTo.",
    )
    encrypted: dict | None = Field(
        default=None,
        description="The message sealed for both people's devices. `message` is then ignored.",
    )


class DirectMessageForwardRequest(BaseModel):
    """Forward an existing message (channel or DM) into a DM with `peer`, or into a channel."""

    auth_token: str = Field(min_length=1)
    peer: str | None = Field(
        default=None,
        min_length=1,
        description="Same peer formats as DirectMessageSendRequest.peer. Give this or `channel_id`.",
    )
    channel_id: str | None = Field(
        default=None,
        min_length=1,
        description="Forward into this channel of this instance instead. Give this or `peer`.",
    )
    # An encrypted message can only be passed on by an app that can read it, and a copy for an encrypted
    # conversation has to be made by the sender's app.
    message: str | None = Field(
        default=None,
        description="The text, when the original is encrypted and the server cannot read it",
    )
    encrypted: dict | None = Field(
        default=None,
        description="The copy, sealed for the conversation with `peer`",
    )
    attachments: list = Field(
        default_factory=list,
        description="With `message` or `encrypted`: the files, uploaded again by the sender",
    )

    @model_validator(mode="after")
    def _exactly_one_target(self):
        if (self.peer is None) == (self.channel_id is None):
            raise ValueError("Give exactly one of `peer` or `channel_id`.")
        if self.encrypted is not None and self.channel_id is not None:
            raise ValueError("Channels do not take encrypted messages.")
        return self


class DirectMessageReactionRequest(BaseModel):
    """Add/remove a reaction on a DM message."""

    auth_token: str = Field(min_length=1)
    emoji: str = Field(min_length=1, max_length=64)


class DirectMessageLoadQuery(BaseModel):
    """Load direct message conversation with a peer."""

    auth_token: str = Field(min_length=1)
    peer: str = Field(min_length=1)
    page: int = Field(default=1, ge=1)
    messages_per_page: int = Field(default=20, ge=1, le=50)


class ActivityPubFollowRequest(BaseModel):
    """Federated follow request."""

    auth_token: str = Field(min_length=1)
    remote_handle: str = Field(
        min_length=3, description="Remote account handle like user@example.org"
    )


class ActivityPubInboxRequest(BaseModel):
    """Incoming ActivityPub activity payload wrapper for typed routes."""

    activity: dict


# ============================================================================
# File Upload Schemas
# ============================================================================


class UploadAuthForm(BaseModel):
    """Pydantic model for authenticated file uploads"""

    auth_token: str = Field(
        ..., min_length=1, description="User's authentication token"
    )

    @field_validator("auth_token")
    @classmethod
    def validate_auth_token(cls, v):
        if not v or not v.strip():
            raise ValueError("auth_token cannot be empty")
        return v.strip()


# ============================================================================
# Storage Schemas
# ============================================================================


class StorageFilesRequest(BaseModel):

    auth_token: str = Field(min_length=1)
    directory: str = Field(default="uploads", min_length=1)


class StorageDeleteFileRequest(BaseModel):

    auth_token: str = Field(min_length=1)
    file_url: str = Field(min_length=1)


class StorageFileInfoRequest(BaseModel):

    auth_token: str = Field(min_length=1)
    file_url: str = Field(min_length=1)


class CleanupOrphanedRequest(BaseModel):

    auth_token: str = Field(min_length=1)
    subdirectory: str = Field(default="", min_length=0)


# ============================================================================
# Admin/System Schemas
# ============================================================================


def _normalized_ip(value: str) -> str:
    """The canonical text of an IPv4/IPv6 address, or ``ValueError`` if ``value`` is not one."""
    import ipaddress

    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise ValueError("ip must be a valid IPv4 or IPv6 address") from exc


class BlockIPRequest(BaseModel):

    auth_token: str = Field(min_length=1)
    ip: str = Field(
        min_length=2, max_length=45
    )  # IPv4/IPv6, checked by the validator below
    reason: str = Field(min_length=1, max_length=500)

    @field_validator("ip")
    @classmethod
    def _ip_is_an_address(cls, value: str) -> str:
        return _normalized_ip(value)


class UnblockIPRequest(BaseModel):

    auth_token: str = Field(min_length=1)
    ip: str = Field(min_length=2, max_length=45)

    @field_validator("ip")
    @classmethod
    def _ip_is_an_address(cls, value: str) -> str:
        return _normalized_ip(value)


class ServerSettingsRequest(BaseModel):

    auth_token: str = Field(min_length=1)
    server_name: str | None = None
    server_description: str | None = None
    welcome_message: str | None = Field(default=None, max_length=500)
    is_private: bool | None = None
    # ``open``, ``invite`` or ``request``: who may join (see ``services/instance/join_policy.py``).
    join_mode: str | None = Field(default=None, pattern="^(open|invite|request)$")
    max_users: int | None = None
    max_message_length: int | None = None
    max_image_size: int | None = Field(default=None, ge=1)
    max_video_size: int | None = Field(default=None, ge=1)
    max_sticker_size: int | None = Field(default=None, ge=1)
    max_gif_size: int | None = Field(default=None, ge=1)
    max_document_size: int | None = Field(default=None, ge=1)
    max_audio_size: int | None = Field(default=None, ge=1)
    max_total_attachment_size: int | None = Field(default=None, ge=1)
    allowed_image_types: list[str] | None = None
    allowed_video_types: list[str] | None = None
    allowed_file_types: list[str] | None = None
    allowed_sticker_types: list[str] | None = None
    allowed_gif_types: list[str] | None = None


class RunTaskRequest(BaseModel):

    auth_token: str = Field(min_length=1)
    task_id: str = Field(min_length=1)


class ToggleTaskRequest(BaseModel):
    """Enable or disable a background task."""

    auth_token: str = Field(min_length=1)
    task_id: str = Field(min_length=1)
    enabled: bool


class BackupConfigRequest(BaseModel):
    """Update database backup configuration."""

    auth_token: str = Field(min_length=1)
    enabled: bool
    mode: str = Field(default="file", pattern="^(file|mirror)$")
    path: str | None = Field(default=None)
    mirror_dsn: str | None = Field(default=None)
    schedule_hours: int = Field(default=24, ge=1, le=168)
    max_files: int = Field(default=7, ge=1, le=100)


class ChartRequest(BaseModel):

    auth_token: str = Field(min_length=1)
    period: str | None = Field(
        default=None, description="Time period (daily, weekly, monthly, 24h, 7d)"
    )


class UserStatusChartRequest(BaseModel):

    auth_token: str = Field(min_length=1)


class RecentActivityRequest(BaseModel):

    auth_token: str
    limit: int = 10


class ServerLogsRequest(BaseModel):

    auth_token: str = Field(min_length=1)
    lines: int = Field(default=50, ge=1, le=1000)
    search: str | None = Field(default=None)
    level: str | None = Field(
        default=None,
        description="Filter by log level (DEBUG, INFO, WARNING, ERROR, CRITICAL)",
    )


class RuntimeConfigRequest(BaseModel):

    auth_token: str = Field(min_length=1)
    include_secrets: bool = False


class RuntimeConfigUpdateRequest(BaseModel):

    auth_token: str = Field(min_length=1)
    settings: dict[str, Any] = Field(default_factory=dict)


class RoleListRequest(BaseModel):
    """List instance roles."""

    auth_token: str = Field(min_length=1)


class PrivilegeListRequest(BaseModel):
    """List available privileges for role composition."""

    auth_token: str = Field(min_length=1)


class DeleteAccountRequest(BaseModel):
    """Delete your own account. The password is asked for again: a stolen session alone must not be enough."""

    auth_token: str = Field(min_length=1)
    password: str = Field(min_length=1, max_length=256)


class RoleCreateRequest(BaseModel):
    """Create a custom instance role."""

    auth_token: str = Field(min_length=1)
    role_name: str = Field(min_length=1, max_length=64)
    privileges_ids: list[str] = Field(default_factory=list)
    badge: dict | None = Field(
        default=None, description="tier, tone, glyph (and image_url for an image badge)"
    )


class RoleUpdateRequest(BaseModel):
    """Update an existing custom instance role."""

    auth_token: str = Field(min_length=1)
    role_name: str = Field(min_length=1, max_length=64)
    privileges_ids: list[str] = Field(default_factory=list)
    badge: dict | None = Field(default=None, description="Left alone when omitted")
    remove_badge: bool = Field(default=False, description="Take the badge off the role")


class UserRolesUpdateRequest(BaseModel):
    """Replace a user's role assignments."""

    auth_token: str = Field(min_length=1)
    roles_ids: list[str] = Field(default_factory=list)


# ============================================================================
# Ping Schemas
# ============================================================================


class PingSendRequest(BaseModel):
    """Send a ping to a local or remote user."""

    auth_token: str = Field(min_length=1)
    target: str = Field(
        min_length=1,
        description=(
            "Recipient identifier: local user_id (UUID), local username, "
            "remote handle (user@domain), or remote actor URI."
        ),
    )
    message: str | None = Field(
        default=None,
        max_length=200,
        description="Optional short message body attached to the ping.",
    )


class PingInstanceRequest(BaseModel):
    """Probe a remote PufferBlow instance for reachability."""

    auth_token: str = Field(min_length=1)
    target_instance_url: str = Field(
        min_length=1,
        description="Base URL of the remote instance (e.g. https://other.example.com).",
    )


class PingAckRequest(BaseModel):
    """Acknowledge a received ping."""

    auth_token: str = Field(min_length=1)


class PingHistoryQuery(BaseModel):
    """Query parameters for paginated ping history."""

    auth_token: str = Field(min_length=1)
    direction: str = Field(
        default="both",
        pattern="^(sent|received|both)$",
        description="Filter pings by direction: sent, received, or both.",
    )
    page: int = Field(default=1, ge=1)
    per_page: int = Field(default=20, ge=1, le=50)


class PingData(BaseModel):
    """Serialized representation of a single ping record."""

    ping_id: str
    ping_type: str
    sender_id: str
    target_user_id: str | None = None
    target_actor_uri: str | None = None
    target_instance_url: str | None = None
    status: str
    latency_ms: int | None = None
    instance_http_status: int | None = None
    instance_latency_ms: int | None = None
    activity_uri: str | None = None
    is_sender: bool
    message: str | None = None
    sent_at: str
    acked_at: str | None = None
    expires_at: str
    metadata: dict = Field(default_factory=dict)


class PingHistoryResponse(BaseModel):
    """Paginated ping history response."""

    status_code: int
    direction: str
    page: int
    per_page: int
    pings: list[PingData]


class PingPendingResponse(BaseModel):
    """Response listing pending (unacknowledged) inbound pings."""

    status_code: int
    pending_count: int
    pings: list[PingData]


class PingStatsResponse(BaseModel):
    """Aggregated ping statistics for a user."""

    status_code: int
    user_id: str
    sent_total: int
    received_total: int
    acked_count: int
    timeout_count: int
    avg_latency_ms: float | None = None


class SetEmailRequest(BaseModel):
    """Set or change your address, or ask for the verification message again."""

    username: str = Field(min_length=1)
    password: str = Field(min_length=1)
    email: str | None = Field(default=None, max_length=254)


class VerifyEmailRequest(BaseModel):
    """Prove an address with the code sent to it."""

    username: str = Field(min_length=1)
    verification_code: str = Field(min_length=1, max_length=64)


class EmailResetRequest(BaseModel):
    """Ask for a password reset code by email."""

    username: str = Field(min_length=1)


class RecoverAccountRequest(BaseModel):
    """Set a new password with a recovery code or a reset code."""

    username: str = Field(min_length=1)
    recovery_code: str = Field(min_length=1, max_length=64)
    new_password: str = Field(min_length=1)


class NewRecoveryCodesRequest(BaseModel):
    """Replace your recovery codes."""

    auth_token: str = Field(min_length=1)
    password: str = Field(min_length=1)


class IssueResetCodeRequest(BaseModel):
    """The server owner's request for a reset code for someone."""

    auth_token: str = Field(min_length=1)
