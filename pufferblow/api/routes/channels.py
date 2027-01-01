"""
Channel routes module.

This module handles all channel-related operations including:
- Listing channels
- Creating channels
- Deleting channels
- Managing channel members (add/remove users)
- Voice channel operations
"""

from datetime import datetime

from fastapi import APIRouter, Query, exceptions
from fastapi.concurrency import run_in_threadpool
from loguru import logger

from pufferblow.api.dependencies import (
    check_channel_access,
    get_current_user,
    require_privilege,
)
from pufferblow.api.schemas import (
    AuthTokenQuery,
    CategoryOrderRequest,
    CategoryRequest,
    CreateChannelRequest,
    UpdateChannelRequest,
)
from pufferblow.core.bootstrap import api_initializer
from pufferblow.core.logger.msgs import info
from pufferblow.database.db_retry import read_with_retry
from pufferblow.database.mixins.channel_org_mixin import (
    MAX_PINS_PER_CHANNEL,
    CategoryNameTaken,
)
from pufferblow.realtime.protocol.events import (
    CHANNEL_CREATED,
    CHANNEL_UPDATED,
    DomainEvent,
)
from pufferblow.services.audit.recorder import change, changes_between, record
from pufferblow.services.channels.channel_rules import settings_not_for
from pufferblow.services.channels.shared_channels import shared_channels

#: What an edit to a channel can change, in the order the audit log shows it.
AUDITED_CHANNEL_FIELDS = (
    "channel_name",
    "is_private",
    "topic",
    "category",
    "slow_mode_seconds",
    "outside_stickers",
    "user_limit",
    "audio_quality",
)


def _channel_snapshot(channel) -> dict:
    """A channel's settings as the audit log compares them, its category by name."""
    values = channel.to_dict()
    names = {
        category["category_id"]: category["name"]
        for category in api_initializer.database_handler.list_categories()
    }
    values["category"] = names.get(values["category_id"])
    # A setting this instance does not have is the same before and after.
    return {field: values.get(field) for field in AUDITED_CHANNEL_FIELDS}


# Create router for channel-related endpoints
router = APIRouter(prefix="/api/v1/channels")


@router.get("", status_code=200)
def channels_route():
    """Channels routes start point"""
    return {"status_code": 200, "message": "Channels route"}


@router.post("/list/", status_code=200)
def list_channels_route(request: AuthTokenQuery):
    """Get list of all available channels.

    Excludes private channels unless user is admin/owner or has been invited.

    Args:
        request: Request with auth_token

    Returns:
        200 OK: List of channels
        404 NOT FOUND: Invalid auth_token
    """
    user_id = get_current_user(request.auth_token)

    try:
        # Wrap in read_with_retry so a transient DB connection drop mid-
        # query (Postgres restart, NAT idle-timeout dropping the TCP
        # connection between pool_pre_ping and this query, etc.) gets
        # one automatic retry on a freshly-checked-out connection.
        # Both list_channels and has_privilege are read-only, so retry
        # is safe — no risk of double-applied side effects.
        channels_list = read_with_retry(
            lambda: api_initializer.channels_manager.list_channels(
                user_id=user_id,
                include_private_channels=api_initializer.user_manager.has_privilege(
                    user_id=user_id, privilege_id="view_private_channels"
                ),
            ),
            label="list_channels",
        )

        logger.info(
            f"Successfully retrieved {len(channels_list) if channels_list else 0} channels for user {user_id}"
        )

        return {"status_code": 200, "channels": channels_list or []}
    except Exception as e:
        logger.error(f"Error retrieving channels for user {user_id}: {str(e)}")
        raise exceptions.HTTPException(
            status_code=500, detail="Internal server error while fetching channels"
        )


@router.get("/shared", status_code=200)
def list_shared_channels_route(
    auth_token: str, person: str = Query(min_length=3, max_length=320)
):
    """The caller's channels that ``person`` (``name@host``) can see too: what a direct message to them may tag."""
    return {
        "status_code": 200,
        "channels": shared_channels(
            user_id=get_current_user(auth_token),
            address=person,
            database_handler=api_initializer.database_handler,
            user_manager=api_initializer.user_manager,
            channels_manager=api_initializer.channels_manager,
        ),
    }


@router.get("/read-history", status_code=200)
def get_read_history_route(auth_token: str):
    """
    Return the current user's read-message history and unread counts per accessible channel.
    """
    user_id = get_current_user(auth_token)
    accessible_channels = api_initializer.channels_manager.list_channels(
        user_id=user_id,
        include_private_channels=api_initializer.user_manager.has_privilege(
            user_id=user_id, privilege_id="view_private_channels"
        ),
    )
    accessible_channel_ids = [
        channel.get("channel_id")
        for channel in accessible_channels or []
        if isinstance(channel, dict) and channel.get("channel_id")
    ]

    viewed_message_ids = api_initializer.database_handler.get_user_read_messages_ids(
        user_id
    )
    unread_counts = (
        api_initializer.database_handler.get_unread_message_counts_by_channel(
            user_id=user_id,
            channel_ids=accessible_channel_ids,
        )
    )

    return {
        "status_code": 200,
        "viewed_message_ids": viewed_message_ids,
        "unread_counts": unread_counts,
    }


@router.post("/{channel_id}/mark_all_read", status_code=200)
def mark_channel_read_route(channel_id: str, auth_token: str):
    """Mark every visible message in a channel as read for the viewer.

    Visibility window matches `get_unread_message_counts_by_channel`'s
    7-day floor, so the unread badge collapses to zero immediately after
    this call rather than waiting for a per-message read-confirmation
    walk. Backs the "Mark As Read" channel-context-menu item on the
    client.
    """
    user_id = get_current_user(auth_token)
    # Permission boundary: same as the read-history endpoint. A user
    # must have access to a channel before they can mark it read.
    check_channel_access(user_id=user_id, channel_id=channel_id)
    added = api_initializer.database_handler.mark_channel_read(
        user_id=user_id, channel_id=channel_id
    )
    return {
        "status_code": 200,
        "channel_id": channel_id,
        "newly_marked_read": int(added),
    }


@router.post("/mark_all_read", status_code=200)
def mark_server_read_route(auth_token: str):
    """Bulk-mark every accessible channel as read.

    Single DB transaction. Backs the server-dropdown "Mark All As Read"
    affordance — clicking it should collapse every channel's unread
    dot at once without N round-trips from the client.
    """
    user_id = get_current_user(auth_token)
    accessible = api_initializer.channels_manager.list_channels(
        user_id=user_id,
        include_private_channels=api_initializer.user_manager.has_privilege(
            user_id=user_id, privilege_id="view_private_channels"
        ),
    )
    channel_ids = [
        channel.get("channel_id")
        for channel in accessible or []
        if isinstance(channel, dict) and channel.get("channel_id")
    ]
    added = api_initializer.database_handler.mark_channels_read_bulk(
        user_id=user_id, channel_ids=channel_ids
    )
    return {
        "status_code": 200,
        "channels_touched": len(channel_ids),
        "newly_marked_read": int(added),
    }


@router.post("/create/", status_code=200)
async def create_new_channel_route(request: CreateChannelRequest):
    """Create a new channel (admin/owner only).

    Args:
        request: Request with channel details

    Returns:
        200 OK: Channel created successfully
        403 FORBIDDEN: User is not admin/owner
        409 CONFLICT: Channel name already exists
    """
    logger.debug(f"Channel creation request at {datetime.now()}")
    logger.debug(f"Channel name: {request.channel_name}")
    logger.debug(f"Is private: {request.is_private}")

    user_id = await run_in_threadpool(
        require_privilege, request.auth_token, "create_channels"
    )
    logger.debug(f"User {user_id} is authorized to create channels")

    # Check if channel name already exists
    channels_names = api_initializer.database_handler.get_channels_names()
    logger.debug(f"Existing channel names: {channels_names}")

    if request.channel_name in channels_names:
        logger.warning(
            f"Channel creation failed: Channel name '{request.channel_name}' already exists"
        )
        raise exceptions.HTTPException(
            status_code=409,
            detail="Channel name already exists, please change it and try again.",
        )

    logger.debug(f"Creating channel '{request.channel_name}' for user {user_id}")

    try:
        channel_data = api_initializer.channels_manager.create_channel(
            user_id=user_id,
            channel_name=request.channel_name,
            is_private=request.is_private,
            channel_type=request.channel_type,
        )
        logger.info(
            f"Channel '{request.channel_name}' created successfully by user {user_id}"
        )

        # Log channel creation activity
        record(
            api_initializer.database_handler,
            "channel_created",
            user_id,
            f"Channel #{request.channel_name} created",
            private=bool(request.is_private),
            channel_id=str(channel_data.channel_id),
            channel_name=request.channel_name,
            channel_type=channel_data.channel_type,
        )
    except Exception as e:
        logger.error(f"Channel creation failed: {str(e)}")
        raise

    # Open sessions only subscribe at connect time; bring everyone who can see it in now.
    await api_initializer.websockets_manager.grant_subscriptions(
        api_initializer.authorizer,
        str(channel_data.channel_id),
        name=CHANNEL_CREATED,
        data={
            "channel_id": str(channel_data.channel_id),
            "channel_name": channel_data.channel_name,
            "channel_type": channel_data.channel_type,
            "is_private": bool(channel_data.is_private),
        },
    )

    return {
        "status_code": 200,
        "message": "Channel created successfully",
        "channel_data": channel_data.to_dict(),
    }


@router.put("/{channel_id}/update", status_code=200)
async def update_channel_route(channel_id: str, request: UpdateChannelRequest):
    """
    Update an existing channel (admin/owner only).

    Mutable fields: ``channel_name`` (must not collide with another
    existing channel), ``is_private``, topic, category, position, and
    the rules its type has (slow mode for text; a people limit and
    sound quality for voice; 400 for one it does not have). The channel's ``channel_type``
    (text vs voice) is intentionally NOT mutable here — flipping the
    medium would orphan existing messages or participant rows
    depending on the direction. To change a channel's type, delete
    and recreate.

    Returns:
        200 OK: Channel updated
        403 FORBIDDEN: User lacks edit_channels
        404 NOT FOUND: Channel does not exist
        409 CONFLICT: New channel name collides with an existing one
    """
    user_id = await run_in_threadpool(
        require_privilege, request.auth_token, "edit_channels"
    )

    existing = api_initializer.database_handler.get_channel_data(channel_id=channel_id)
    if existing is None:
        raise exceptions.HTTPException(
            status_code=404, detail=f"Channel '{channel_id}' not found."
        )

    if (
        request.channel_name is not None
        and request.channel_name != existing.channel_name
    ):
        channels_names = api_initializer.database_handler.get_channels_names()
        if request.channel_name in channels_names:
            raise exceptions.HTTPException(
                status_code=409,
                detail="Channel name already exists, please choose a different name.",
            )

    # A setting the channel's type does not have would be stored and never do anything, so it is refused.
    misplaced = settings_not_for(
        existing.channel_type, request.model_dump(exclude_none=True)
    )
    if misplaced:
        raise exceptions.HTTPException(
            status_code=400,
            detail=f"A {existing.channel_type} channel has no {', '.join(misplaced)}.",
        )

    # `category_id` can be sent as null to take a channel out of its category, which a missing field cannot say.
    category_id = request.category_id
    if "category_id" in request.model_fields_set:
        category_id = category_id or ""
        if category_id and not api_initializer.database_handler.category_exists(
            category_id
        ):
            raise exceptions.HTTPException(
                status_code=404, detail=f"Category '{category_id}' not found."
            )

    before = _channel_snapshot(existing)
    updated = api_initializer.database_handler.update_channel_metadata(
        channel_id=channel_id,
        channel_name=request.channel_name,
        is_private=request.is_private,
        topic=None if request.topic is None else request.topic.strip(),
        category_id=category_id,
        position=request.position,
        slow_mode_seconds=request.slow_mode_seconds,
        outside_stickers=request.outside_stickers,
        user_limit=request.user_limit,
        audio_quality=request.audio_quality,
    )
    if updated is None:
        raise exceptions.HTTPException(
            status_code=404, detail=f"Channel '{channel_id}' not found."
        )

    logger.info(
        f"Channel {channel_id} updated by user {user_id} "
        f"(name={updated.channel_name!r}, is_private={updated.is_private})"
    )

    # Its place in the list is left out: dragging one channel moves many.
    changes = changes_between(
        before, _channel_snapshot(updated), AUDITED_CHANNEL_FIELDS
    )
    if changes:
        record(
            api_initializer.database_handler,
            "channel_updated",
            user_id,
            f"Channel #{updated.channel_name} updated",
            changes=changes,
            private=bool(before["is_private"] or updated.is_private),
            channel_id=channel_id,
            channel_name=updated.channel_name,
        )

    # Privacy may have changed: drop subscriptions that no longer qualify *before* announcing,
    # so people who just lost access do not receive the announcement, and subscribe people who
    # just gained it (the announcement below then reaches them too).
    await api_initializer.websockets_manager.revalidate_subscriptions(
        api_initializer.authorizer, channel_id
    )
    await api_initializer.websockets_manager.grant_subscriptions(
        api_initializer.authorizer,
        channel_id,
        name=CHANNEL_UPDATED,
        data={"channel_id": channel_id, "access": "granted"},
    )
    await api_initializer.event_publisher.publish_all(
        [
            DomainEvent(
                name=CHANNEL_UPDATED,
                data={
                    "channel_id": channel_id,
                    "channel_name": updated.channel_name,
                    "is_private": bool(updated.is_private),
                    "topic": updated.topic,
                    "category_id": updated.category_id,
                    "position": updated.position,
                    "slow_mode_seconds": updated.slow_mode_seconds,
                    "outside_stickers": updated.outside_stickers,
                    "user_limit": updated.user_limit,
                    "audio_quality": updated.audio_quality,
                },
                channel_id=channel_id,
            )
        ]
    )

    return {
        "status_code": 200,
        "message": "Channel updated successfully",
        "channel_data": updated.to_dict(),
    }


# ── categories ────────────────────────────────────────────────


def _category_name(category_id: str) -> str | None:
    for category in api_initializer.database_handler.list_categories():
        if category["category_id"] == category_id:
            return category["name"]
    return None


@router.get("/categories", status_code=200)
def list_categories_route(auth_token: str):
    """The channel categories, in order. Any signed-in member may read them; channels point at one with ``category_id``."""
    get_current_user(auth_token)
    return {
        "status_code": 200,
        "categories": api_initializer.database_handler.list_categories(),
    }


@router.post("/categories", status_code=201)
def create_category_route(request: CategoryRequest):
    """Add a category at the end (needs ``edit_channels``). 409 if the name is taken."""
    user_id = require_privilege(request.auth_token, "edit_channels")
    try:
        category = api_initializer.database_handler.create_category(
            request.name.strip()
        )
    except CategoryNameTaken:
        raise exceptions.HTTPException(
            status_code=409, detail="A category with that name already exists."
        )
    record(
        api_initializer.database_handler,
        "category_created",
        user_id,
        f"Category {category['name']} created",
        category_id=category["category_id"],
        category_name=category["name"],
    )
    return {"status_code": 201, "category": category}


@router.put("/categories/order", status_code=200)
def reorder_categories_route(request: CategoryOrderRequest):
    """Put the named categories first, in the given order (needs ``edit_channels``)."""
    user_id = require_privilege(request.auth_token, "edit_channels")
    database = api_initializer.database_handler
    before = [category["name"] for category in database.list_categories()]
    categories = database.reorder_categories(request.category_ids)
    after = [category["name"] for category in categories]
    if before != after:
        record(
            database,
            "categories_reordered",
            user_id,
            "Categories reordered",
            changes=[
                {
                    "field": "order",
                    "before": ", ".join(before),
                    "after": ", ".join(after),
                }
            ],
        )
    return {"status_code": 200, "categories": categories}


@router.put("/categories/{category_id}", status_code=200)
def rename_category_route(category_id: str, request: CategoryRequest):
    """Rename a category (needs ``edit_channels``)."""
    user_id = require_privilege(request.auth_token, "edit_channels")
    before = _category_name(category_id)
    try:
        category = api_initializer.database_handler.update_category(
            category_id, request.name.strip()
        )
    except CategoryNameTaken:
        raise exceptions.HTTPException(
            status_code=409, detail="A category with that name already exists."
        )
    if category is None:
        raise exceptions.HTTPException(
            status_code=404, detail=f"Category '{category_id}' not found."
        )
    renamed = change("name", before, category["name"])
    if renamed:
        record(
            api_initializer.database_handler,
            "category_updated",
            user_id,
            f"Category {category['name']} renamed",
            changes=[renamed],
            category_id=category_id,
            category_name=category["name"],
        )
    return {"status_code": 200, "category": category}


@router.delete("/categories/{category_id}", status_code=200)
def delete_category_route(category_id: str, auth_token: str):
    """Delete a category (needs ``edit_channels``). Its channels stay, uncategorised."""
    user_id = require_privilege(auth_token, "edit_channels")
    name = _category_name(category_id)
    if not api_initializer.database_handler.delete_category(category_id):
        raise exceptions.HTTPException(
            status_code=404, detail=f"Category '{category_id}' not found."
        )
    record(
        api_initializer.database_handler,
        "category_deleted",
        user_id,
        f"Category {name} deleted",
        category_id=category_id,
        category_name=name,
    )
    return {"status_code": 200, "message": "Category deleted"}


# ── pins ──────────────────────────────────────────────────────


async def _announce_pins(channel_id: str, message_id: str, pinned: bool) -> None:
    await api_initializer.event_publisher.publish_all(
        [
            DomainEvent(
                name=CHANNEL_UPDATED,
                data={
                    "channel_id": channel_id,
                    "pin": {"message_id": message_id, "pinned": pinned},
                },
                channel_id=channel_id,
            )
        ]
    )


def _record_pin(action: str, user_id: str, channel_id: str, message) -> None:
    channel = api_initializer.database_handler.get_channel_data(channel_id=channel_id)
    if channel is None:
        return
    record(
        api_initializer.database_handler,
        action,
        user_id,
        f"Message {action.removeprefix('message_')} in #{channel.channel_name}",
        private=bool(channel.is_private),
        target_user_id=str(message.sender_id) if message is not None else None,
        channel_id=channel_id,
        channel_name=channel.channel_name,
    )


@router.get("/{channel_id}/pins", status_code=200)
def list_pins_route(channel_id: str, auth_token: str):
    """The channel's pinned messages, newest pin first. Anyone who can read the channel can read its pins."""
    user_id = get_current_user(auth_token)
    check_channel_access(user_id=user_id, channel_id=channel_id)
    rows = api_initializer.database_handler.list_pinned(channel_id)
    hydrated = api_initializer.messages_manager._hydrate_messages(
        [(message, user) for message, user, _ in rows], viewer_user_id=user_id
    )
    pins = []
    for message, (_, _, pin) in zip(hydrated, rows):
        pins.append({**message, **pin})
    return {"status_code": 200, "pins": pins, "limit": MAX_PINS_PER_CHANNEL}


@router.put("/{channel_id}/messages/{message_id}/pin", status_code=200)
async def pin_message_route(channel_id: str, message_id: str, auth_token: str):
    """Pin a message (needs ``moderate_content``). Idempotent; a channel holds up to 50 pins."""
    user_id = await run_in_threadpool(require_privilege, auth_token, "moderate_content")
    check_channel_access(user_id=user_id, channel_id=channel_id)
    message = api_initializer.database_handler.get_message_by_id(message_id)
    if message is None or str(message.channel_id) != channel_id:
        raise exceptions.HTTPException(
            status_code=404, detail="That message is not in this channel."
        )
    outcome = api_initializer.database_handler.pin_message(
        channel_id, message_id, str(user_id)
    )
    if outcome == "full":
        raise exceptions.HTTPException(
            status_code=409,
            detail=f"A channel can have at most {MAX_PINS_PER_CHANNEL} pins. Unpin one first.",
        )
    if outcome == "pinned":
        _record_pin("message_pinned", user_id, channel_id, message)
        await _announce_pins(channel_id, message_id, True)
    return {"status_code": 200, "pinned": True, "already": outcome == "already"}


@router.delete("/{channel_id}/messages/{message_id}/pin", status_code=200)
async def unpin_message_route(channel_id: str, message_id: str, auth_token: str):
    """Unpin a message (needs ``moderate_content``). Idempotent."""
    user_id = await run_in_threadpool(require_privilege, auth_token, "moderate_content")
    check_channel_access(user_id=user_id, channel_id=channel_id)
    removed = api_initializer.database_handler.unpin_message(channel_id, message_id)
    if removed:
        message = api_initializer.database_handler.get_message_by_id(message_id)
        _record_pin("message_unpinned", user_id, channel_id, message)
        await _announce_pins(channel_id, message_id, False)
    return {"status_code": 200, "pinned": False, "removed": removed}


@router.delete("/{channel_id}/delete")
async def delete_channel_route(auth_token: str, channel_id: str):
    """
    Delete a channel (admin/owner only).

    Args:
        auth_token: User's authentication token
        channel_id: Channel ID to delete

    Returns:
        200 OK: Channel deleted
        403 FORBIDDEN: User is not admin/owner
        404 NOT FOUND: Channel not found
    """
    user_id = await run_in_threadpool(require_privilege, auth_token, "delete_channels")

    doomed = api_initializer.database_handler.get_channel_data(channel_id=channel_id)
    # Delete the channel
    api_initializer.channels_manager.delete_channel(channel_id=channel_id)
    if doomed is not None:
        record(
            api_initializer.database_handler,
            "channel_deleted",
            user_id,
            f"Channel #{doomed.channel_name} deleted",
            private=bool(doomed.is_private),
            channel_id=channel_id,
            channel_name=doomed.channel_name,
            channel_type=doomed.channel_type,
        )

    logger.info(info.INFO_CHANNEL_DELETED(user_id=user_id, channel_id=channel_id))

    await api_initializer.event_publisher.publish_all(
        [
            DomainEvent(
                name=CHANNEL_UPDATED,
                data={"channel_id": channel_id, "deleted": True},
                channel_id=channel_id,
            )
        ]
    )

    return {
        "status_code": 200,
        "message": f"Channel: '{channel_id}' deleted successfully",
    }


def _record_member(
    action: str, actor_id: str, channel_id: str, user_id: str, title: str
) -> None:
    channel = api_initializer.database_handler.get_channel_data(channel_id=channel_id)
    record(
        api_initializer.database_handler,
        action,
        actor_id,
        f"{title} #{channel.channel_name}",
        private=True,
        target_user_id=str(user_id),
        channel_id=channel_id,
        channel_name=channel.channel_name,
    )


@router.put("/{channel_id}/add_user", status_code=200)
async def add_user_to_private_channel_route(
    auth_token: str, channel_id: str, to_add_user_id: str
):
    """
    Add user to private channel (admin/owner only).

    Args:
        auth_token: User's authentication token
        channel_id: Channel ID
        to_add_user_id: User ID to add

    Returns:
        200 OK: User added to channel
        403 FORBIDDEN: User is not admin/owner
        404 NOT FOUND: Channel or user not found
    """
    user_id = await run_in_threadpool(
        require_privilege, auth_token, "manage_channel_users"
    )

    # Check if targeted user exists
    if not api_initializer.user_manager.check_user(user_id=to_add_user_id):
        raise exceptions.HTTPException(
            detail=f"To add User ID: '{to_add_user_id}' is invalid/not found. Please enter a valid 'user_id' and try again.",
            status_code=404,
        )

    # Skip if targeted user already has instance-wide private-channel access.
    if api_initializer.user_manager.has_privilege(
        user_id=to_add_user_id, privilege_id="view_private_channels"
    ):
        return {
            "status_code": 200,
            "message": "Skipping the operation, the targeted user already has private-channel access through their instance roles.",
        }

    # Check if channel is private
    if not api_initializer.channels_manager.is_private(channel_id=channel_id):
        logger.info(
            info.INFO_CHANNEL_IS_NOT_PRIVATE(
                user_id=user_id, to_add_user_id=to_add_user_id, channel_id=channel_id
            )
        )

        raise exceptions.HTTPException(
            detail=f"Channel with Channel ID: '{channel_id}' is not private. Only private channels are allowed.",
            status_code=400,
        )

    # Add user to channel
    api_initializer.channels_manager.add_user_to_channel(
        user_id=user_id, to_add_user_id=to_add_user_id, channel_id=channel_id
    )
    _record_member(
        "channel_member_added",
        user_id,
        channel_id,
        to_add_user_id,
        "Someone was added to",
    )
    await api_initializer.websockets_manager.grant_subscriptions(
        api_initializer.authorizer,
        channel_id,
        name=CHANNEL_UPDATED,
        data={"channel_id": channel_id, "access": "granted"},
    )

    return {
        "status_code": 200,
        "message": f"User ID: '{to_add_user_id}' added to Channel ID: '{channel_id}'",
    }


@router.delete("/{channel_id}/remove_user", status_code=200)
async def remove_user_from_channel_route(
    auth_token: str, channel_id: str, to_remove_user_id: str
):
    """
    Remove user from private channel (admin/owner only).

    Args:
        auth_token: User's authentication token
        channel_id: Channel ID
        to_remove_user_id: User ID to remove

    Returns:
        200 OK: User removed from channel
        403 FORBIDDEN: User is not admin/owner or trying to remove admin/owner
        404 NOT FOUND: Channel or user not found
    """
    user_id = await run_in_threadpool(
        require_privilege, auth_token, "manage_channel_users"
    )

    if api_initializer.user_manager.has_privilege(
        user_id=to_remove_user_id, privilege_id="view_private_channels"
    ):
        logger.warning(
            f"User ID: '{user_id}' tried to remove User ID: '{to_remove_user_id}' from channel "
            f"'{channel_id}', but the target has instance-wide private-channel access."
        )

        raise exceptions.HTTPException(
            detail=f"Error removing User ID: '{to_remove_user_id}'. This user already has instance-wide private-channel access.",
            status_code=403,
        )

    # Check if channel is private
    if not api_initializer.channels_manager.is_private(channel_id=channel_id):
        logger.info(
            info.INFO_CHANNEL_IS_NOT_PRIVATE(
                user_id=user_id, to_add_user_id=to_remove_user_id, channel_id=channel_id
            )
        )

        raise exceptions.HTTPException(
            detail=f"Channel with Channel ID: '{channel_id}' is not private. Only private channels are allowed.",
            status_code=400,
        )

    # Remove user from channel
    api_initializer.channels_manager.remove_user_from_channel(
        user_id=user_id, channel_id=channel_id, to_remove_user_id=to_remove_user_id
    )
    _record_member(
        "channel_member_removed",
        user_id,
        channel_id,
        to_remove_user_id,
        "Someone was taken out of",
    )
    await api_initializer.websockets_manager.revalidate_subscriptions(
        api_initializer.authorizer, channel_id
    )

    return {
        "status_code": 200,
        "message": f"User ID: '{to_remove_user_id}' was successfully removed from Channel ID: '{channel_id}'",
    }
