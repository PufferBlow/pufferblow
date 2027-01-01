"""Bot management: create, list, change and revoke bots. Instance owner only.

A bot is an automated account that acts on behalf of its owner and can never do more than the owner
can (see ``Principal``). It authenticates with a token that is shown **once**, when it is made, and is
stored only as a hash. A bot says itself which slash commands it has, over its socket; the owner can switch
each one off here. Routes:

    POST   /api/v1/bots               create a bot, returns its token once
    GET    /api/v1/bots               list the bots and their commands (never the tokens)
    PATCH  /api/v1/bots/{bot_id}      change its name or scopes, or switch its commands on or off
    POST   /api/v1/bots/{bot_id}/token  give it a new token; the old one stops working at once
    DELETE /api/v1/bots/{bot_id}      revoke a bot; its token stops working at once

Why owner only: a bot borrows its owner's standing, so who may mint one is a decision about who may
put automated actors on the instance. Bots are limited to the scopes in ``ALLOWED_BOT_SCOPES``;
administrative privileges can never be granted to one.
"""

from __future__ import annotations

import asyncio

from fastapi import APIRouter
from pydantic import BaseModel, Field

from pufferblow.api.dependencies import require_server_owner
from pufferblow.core.bootstrap import api_initializer
from pufferblow.core.errors import ApiError, ErrorCode
from pufferblow.services.audit.recorder import changes_between, record
from pufferblow.services.bots.bot_manager import ALLOWED_BOT_SCOPES
from pufferblow.services.bots.slash_commands import SlashCommands

router = APIRouter(prefix="/api/v1/bots")


class CreateBotRequest(BaseModel):
    auth_token: str = Field(min_length=1)
    name: str = Field(min_length=1, max_length=64)
    #: Subset of ``send_messages`` and ``view_private_channels``. Empty means the bot can read public
    #: channels and do nothing else.
    scopes: list[str] = Field(default_factory=list)


class UpdateBotRequest(BaseModel):
    """What to change; anything left out stays as it is."""

    auth_token: str = Field(min_length=1)
    name: str | None = Field(default=None, min_length=1, max_length=64)
    scopes: list[str] | None = None
    #: Command name to whether people can use it. The commands not named stay as they are.
    commands: dict[str, bool] | None = Field(default=None, max_length=50)


class BotTokenRequest(BaseModel):
    auth_token: str = Field(min_length=1)


def _invalid(exc: ValueError) -> ApiError:
    return ApiError(
        ErrorCode.VALIDATION_FIELD_TYPE,
        user_message=str(exc),
        details={"allowed_scopes": sorted(ALLOWED_BOT_SCOPES)},
    )


def _bot_or_404(bot_id: str):
    bot = api_initializer.database_handler.get_bot(bot_id)
    if bot is None:
        raise ApiError(
            ErrorCode.RESOURCE_NOT_FOUND,
            details={"resource": "bot", "bot_id": bot_id[:64]},
        )
    return bot


def _working_bot(bot_id: str):
    bot = _bot_or_404(bot_id)
    if bot.revoked_at is not None:
        raise ApiError(
            ErrorCode.RESOURCE_CONFLICT,
            user_message="This bot was revoked. Make a new one instead.",
        )
    return bot


def _commands_of_bots() -> dict[str, list]:
    commands: dict[str, list] = {}
    for bot, command in api_initializer.database_handler.list_bot_commands():
        commands.setdefault(bot.bot_id, []).append(command)
    return commands


def _public(bot, commands: list) -> dict:
    return {
        "bot_id": bot.bot_id,
        "name": bot.name,
        "owner_user_id": bot.owner_user_id,
        "scopes": list(bot.scopes or []),
        "enabled": bool(bot.enabled),
        "revoked": bot.revoked_at is not None,
        "online": SlashCommands.is_online(bot),
        "commands": [
            {
                "name": command.name,
                "description": command.description,
                "options": command.options,
                "enabled": command.name not in bot.disabled_commands,
            }
            for command in commands
        ],
        "created_at": bot.created_at.isoformat() if bot.created_at else None,
    }


@router.post("", status_code=201)
def create_bot(request: CreateBotRequest) -> dict:
    """Create a bot. The token in the response is shown once and cannot be recovered."""
    owner_id = require_server_owner(request.auth_token)
    try:
        created = api_initializer.bot_manager.create_bot(
            owner_id, request.name, request.scopes
        )
    except ValueError as exc:
        raise _invalid(exc) from exc
    record(
        api_initializer.database_handler,
        "bot_created",
        owner_id,
        f"Bot {created.identity.name} created",
        bot_id=created.identity.bot_id,
        bot_name=created.identity.name,
        scopes=list(created.identity.scopes),
    )
    return {
        "status_code": 201,
        "message": "Bot created. Copy the token now; it is not shown again.",
        "bot": {
            "bot_id": created.identity.bot_id,
            "name": created.identity.name,
            "owner_user_id": created.identity.owner_user_id,
            "scopes": list(created.identity.scopes),
        },
        "token": created.token,
    }


@router.get("", status_code=200)
def list_bots(auth_token: str) -> dict:
    """The instance's bots, newest first. Tokens are never returned."""
    require_server_owner(auth_token)
    commands = _commands_of_bots()
    return {
        "status_code": 200,
        "bots": [
            _public(bot, commands.get(bot.bot_id, []))
            for bot in api_initializer.database_handler.list_bots()
        ],
    }


def _apply_update(bot_id: str, request: UpdateBotRequest) -> tuple[dict, bool]:
    """The bot as it is now, and whether what its connection may do has changed."""
    owner_id = require_server_owner(request.auth_token)
    manager = api_initializer.bot_manager
    database = api_initializer.database_handler
    bot = _working_bot(bot_id)
    commands = _commands_of_bots().get(bot_id, [])

    before = {
        "name": bot.name,
        "scopes": list(bot.scopes),
        "disabled_commands": list(bot.disabled_commands),
    }
    after = dict(before)
    try:
        if request.name is not None:
            after["name"] = manager.checked_name(request.name)
        if request.scopes is not None:
            after["scopes"] = manager.checked_scopes(request.scopes)
        if request.commands is not None:
            unknown = set(request.commands) - {command.name for command in commands}
            if unknown:
                raise ValueError(f"This bot has no command /{sorted(unknown)[0][:32]}.")
            off = set(bot.disabled_commands)
            for name, enabled in request.commands.items():
                (off.discard if enabled else off.add)(name)
            after["disabled_commands"] = sorted(off)
    except ValueError as exc:
        raise _invalid(exc) from exc

    changes = changes_between(before, after, before)
    if changes:
        database.update_bot(bot_id, **after)
        record(
            database,
            "bot_updated",
            owner_id,
            f"Bot {after['name']} changed",
            changes=changes,
            bot_id=bot_id,
            bot_name=after["name"],
        )
    return (
        _public(_bot_or_404(bot_id), commands),
        after["scopes"] != before["scopes"],
    )


@router.patch("/{bot_id}", status_code=200)
async def update_bot(bot_id: str, request: UpdateBotRequest) -> dict:
    """Change a bot's name or scopes, or switch its commands on or off. A connected bot need not reconnect."""
    bot, access_changed = await asyncio.to_thread(_apply_update, bot_id, request)
    if access_changed:
        await api_initializer.event_publisher.bot_changed(bot_id)
    return {"status_code": 200, "bot": bot}


def _replace_token(bot_id: str, auth_token: str) -> str:
    owner_id = require_server_owner(auth_token)
    bot = _working_bot(bot_id)
    token = api_initializer.bot_manager.replace_token(bot_id)
    record(
        api_initializer.database_handler,
        "bot_token_replaced",
        owner_id,
        f"Bot {bot.name} given a new token",
        bot_id=bot_id,
        bot_name=bot.name,
    )
    return token


@router.post("/{bot_id}/token", status_code=200)
async def replace_bot_token(bot_id: str, request: BotTokenRequest) -> dict:
    """Give a bot a new token, shown once. The old one stops working and a bot connected with it is cut off."""
    token = await asyncio.to_thread(_replace_token, bot_id, request.auth_token)
    await api_initializer.event_publisher.bot_changed(bot_id)
    return {
        "status_code": 200,
        "message": "Copy the token now; it is not shown again.",
        "token": token,
    }


def _revoke(bot_id: str, auth_token: str) -> bool:
    owner_id = require_server_owner(auth_token)
    bot = _bot_or_404(bot_id)
    revoked = api_initializer.bot_manager.revoke(bot_id)
    if revoked:
        record(
            api_initializer.database_handler,
            "bot_revoked",
            owner_id,
            f"Bot {bot.name} revoked",
            bot_id=bot_id,
            bot_name=bot.name,
        )
    return revoked


@router.delete("/{bot_id}", status_code=200)
async def revoke_bot(bot_id: str, auth_token: str) -> dict:
    """Revoke a bot. Its token stops working at once and its open connections are closed."""
    revoked = await asyncio.to_thread(_revoke, bot_id, auth_token)
    if revoked:
        await api_initializer.event_publisher.bot_changed(bot_id)
    return {
        "status_code": 200,
        "message": "Bot revoked." if revoked else "Bot was already revoked.",
        "revoked": revoked,
    }
