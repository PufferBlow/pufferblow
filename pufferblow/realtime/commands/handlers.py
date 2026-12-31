"""Command handlers for protocol v1.

Each handler is a thin translation layer: it unpacks an already-validated
payload, calls the shared service, and returns a result plus domain events.
Business rules live in :mod:`pufferblow.services.messages`, not here.

The services and the authorizer are synchronous and talk to the database, so a handler hands
them to a worker thread (``asyncio.to_thread``) instead of calling them on the event loop, where
one slow query would stall every connection. Each database call opens its own session, so this is
safe. Anything that touches loop-owned state (``ctx.subscriptions``, the publisher's sequence
counters) stays on the loop, after the call returns.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from pufferblow.core.errors import ApiError, ErrorCode
from pufferblow.realtime.commands.dispatcher import (
    CommandSpec,
    ConnectionContext,
    HandlerOutput,
)
from pufferblow.realtime.protocol import commands as schema
from pufferblow.realtime.protocol.events import (
    TYPING_EXPIRES_MS,
    TYPING_STARTED,
    DomainEvent,
)
from pufferblow.services.bots.slash_commands import SlashCommands
from pufferblow.services.messages.service import MessageService
from pufferblow.services.principals.authorizer import Authorizer
from pufferblow.storage.staging import CHUNK_BYTES, UploadStaging


@dataclass(frozen=True)
class _Handlers:
    """One method per command, with the services they share."""

    messages: MessageService
    authorizer: Authorizer
    publisher: Any
    dm_peer: Callable[[str, str], str | None] | None
    staging: UploadStaging | None
    store_attachments: Callable | None
    slash_commands: SlashCommands | None

    async def commands_register(
        self, ctx: ConnectionContext, data: schema.CommandsRegister
    ) -> HandlerOutput:
        await asyncio.to_thread(
            self.slash_commands.register,
            ctx.principal,
            [command.model_dump() for command in data.commands],
            data.channels,
        )
        return HandlerOutput(result={"registered": len(data.commands)})

    async def commands_list(
        self, ctx: ConnectionContext, data: schema.ChannelRef
    ) -> HandlerOutput:
        commands = await asyncio.to_thread(
            self.slash_commands.list_for_channel, ctx.principal, data.channel_id
        )
        return HandlerOutput(
            result={"channel_id": data.channel_id, "commands": commands}
        )

    async def command_invoke(
        self, ctx: ConnectionContext, data: schema.CommandInvoke
    ) -> HandlerOutput:
        interaction_id, event = await asyncio.to_thread(
            self.slash_commands.invoke,
            ctx.principal,
            data.channel_id,
            data.bot_id,
            data.name,
            data.options,
        )
        return HandlerOutput(result={"interaction_id": interaction_id}, events=[event])

    async def interaction_reply(
        self, ctx: ConnectionContext, data: schema.InteractionReply
    ) -> HandlerOutput:
        event = await asyncio.to_thread(
            self.slash_commands.reply,
            ctx.principal,
            data.interaction_id,
            data.content,
        )
        return HandlerOutput(
            result={"interaction_id": data.interaction_id}, events=[event]
        )

    async def interaction_replies(
        self, ctx: ConnectionContext, data: schema.InteractionReplies
    ) -> HandlerOutput:
        replies = await asyncio.to_thread(
            self.slash_commands.replies_for,
            ctx.principal,
            data.channel_id,
            data.limit,
        )
        return HandlerOutput(result={"channel_id": data.channel_id, "replies": replies})

    async def message_create(
        self, ctx: ConnectionContext, data: schema.MessageCreate
    ) -> HandlerOutput:
        attachments: list[dict] = []
        if data.upload_ids:
            if self.staging is None or self.store_attachments is None:
                raise ApiError(
                    ErrorCode.VALIDATION_FIELD_TYPE,
                    user_message="Sending files over the socket is not available here.",
                )
            # Refuse before any storage work if the sender could not post here anyway.
            await ctx.in_thread_unless_access_changed(
                self.authorizer.require_send, ctx.principal, data.channel_id
            )
            files = self.staging.collect(ctx.principal.id, data.upload_ids)
            attachments = await self.store_attachments(
                ctx.principal, data.channel_id, files
            )
        outcome = await asyncio.to_thread(
            self.messages.create,
            ctx.principal,
            data.channel_id,
            data.content,
            sticker_ids=data.sticker_ids,
            attachments=attachments,
            reply_to_message_id=data.reply_to_message_id,
        )
        if data.upload_ids and self.staging is not None:
            self.staging.discard(
                ctx.principal.id, data.upload_ids
            )  # kept until here so a failed send can be retried
        return HandlerOutput(
            result={"message": outcome.value["message"]}, events=outcome.events
        )

    async def upload_begin(
        self, ctx: ConnectionContext, data: schema.UploadBegin
    ) -> HandlerOutput:
        upload = self.staging.begin(
            ctx.principal.id, data.name, data.content_type, data.size
        )
        return HandlerOutput(
            result={
                "upload_id": upload.upload_id,
                "chunk_size": CHUNK_BYTES,
                "size": upload.size,
            }
        )

    async def upload_chunk(
        self, ctx: ConnectionContext, data: schema.UploadChunk
    ) -> HandlerOutput:
        try:
            raw = base64.b64decode(data.data, validate=True)
        except (binascii.Error, ValueError):
            raise ApiError(
                ErrorCode.VALIDATION_FIELD_TYPE,
                user_message="`data` is not valid base64.",
                details={"field": "data"},
            ) from None
        upload, duplicate = self.staging.append(
            ctx.principal.id, data.upload_id, data.index, raw
        )
        return HandlerOutput(
            result={
                "upload_id": upload.upload_id,
                "received": upload.received,
                "size": upload.size,
                "complete": upload.complete,
                "duplicate": duplicate,
            }
        )

    async def upload_abort(
        self, ctx: ConnectionContext, data: schema.UploadAbort
    ) -> HandlerOutput:
        self.staging.abort(ctx.principal.id, data.upload_id)
        return HandlerOutput(result={"upload_id": data.upload_id, "aborted": True})

    async def message_edit(
        self, ctx: ConnectionContext, data: schema.MessageEdit
    ) -> HandlerOutput:
        outcome = await asyncio.to_thread(
            self.messages.edit,
            ctx.principal,
            data.channel_id,
            data.message_id,
            data.content,
        )
        return HandlerOutput(result=outcome.value, events=outcome.events)

    async def message_delete(
        self, ctx: ConnectionContext, data: schema.MessageDelete
    ) -> HandlerOutput:
        outcome = await asyncio.to_thread(
            self.messages.delete, ctx.principal, data.channel_id, data.message_id
        )
        return HandlerOutput(result=outcome.value, events=outcome.events)

    async def reaction_add(
        self, ctx: ConnectionContext, data: schema.ReactionChange
    ) -> HandlerOutput:
        outcome = await asyncio.to_thread(
            self.messages.add_reaction,
            ctx.principal,
            data.channel_id,
            data.message_id,
            data.emoji,
        )
        return HandlerOutput(result=outcome.value, events=outcome.events)

    async def reaction_remove(
        self, ctx: ConnectionContext, data: schema.ReactionChange
    ) -> HandlerOutput:
        outcome = await asyncio.to_thread(
            self.messages.remove_reaction,
            ctx.principal,
            data.channel_id,
            data.message_id,
            data.emoji,
        )
        return HandlerOutput(result=outcome.value, events=outcome.events)

    async def channel_subscribe(
        self, ctx: ConnectionContext, data: schema.ChannelRef
    ) -> HandlerOutput:
        if not await ctx.in_thread_unless_access_changed(
            self.authorizer.can_subscribe, ctx.principal, data.channel_id
        ):
            # Same answer for "does not exist" and "not yours": existence is not disclosed.
            raise ApiError(
                ErrorCode.CHANNELS_NOT_FOUND, details={"channel_id": data.channel_id}
            )
        ctx.subscriptions.add(data.channel_id)
        await self.publisher.ensure_loaded(
            data.channel_id
        )  # so `seq` is the channel's real position after a restart
        return HandlerOutput(
            result={
                "channel_id": data.channel_id,
                "subscribed": True,
                "seq": self.publisher.current_seq(data.channel_id),
                "epoch": self.publisher.epoch,
            }
        )

    async def channel_unsubscribe(
        self, ctx: ConnectionContext, data: schema.ChannelRef
    ) -> HandlerOutput:
        ctx.subscriptions.discard(data.channel_id)
        return HandlerOutput(
            result={"channel_id": data.channel_id, "subscribed": False}
        )

    async def events_resync(
        self, ctx: ConnectionContext, data: schema.EventsResync
    ) -> HandlerOutput:
        recent = await asyncio.to_thread(
            self.messages.recent, ctx.principal, data.channel_id, data.limit
        )
        await self.publisher.ensure_loaded(data.channel_id)
        return HandlerOutput(
            result={
                "channel_id": data.channel_id,
                "messages": recent,
                "seq": self.publisher.current_seq(data.channel_id),
                "epoch": self.publisher.epoch,
            }
        )

    async def typing_start(
        self, ctx: ConnectionContext, data: schema.TypingStart
    ) -> HandlerOutput:
        user_id = ctx.principal.accountable_user_id
        typing = {"user_id": ctx.principal.id, "expires_in_ms": TYPING_EXPIRES_MS}

        if data.channel_id is not None:
            # Only someone who could send here may announce they are about to.
            await asyncio.to_thread(
                self.authorizer.require_send, ctx.principal, data.channel_id
            )
            await asyncio.to_thread(
                self.authorizer.require_not_timed_out,
                ctx.principal,
                "send messages",
            )
            event = DomainEvent(
                name=TYPING_STARTED,
                data={"channel_id": data.channel_id, **typing},
                channel_id=data.channel_id,
                sequenced=False,
            )
            return HandlerOutput(result={"delivered": True}, events=[event])

        # A DM: the same answer whether the conversation is unknown, not yours, or with a
        # remote peer (typing is not federated), so nothing about it is disclosed.
        peer = (
            None
            if ctx.principal.is_bot or self.dm_peer is None
            else await asyncio.to_thread(self.dm_peer, data.conversation_id, user_id)
        )
        if peer is None:
            return HandlerOutput(result={"delivered": False})
        await asyncio.to_thread(
            self.authorizer.require_not_timed_out, ctx.principal, "send messages"
        )
        event = DomainEvent(
            name=TYPING_STARTED,
            data={"conversation_id": data.conversation_id, **typing},
            target_user_id=peer,
        )
        return HandlerOutput(result={"delivered": True}, events=[event])


def build_registry(
    *,
    messages: MessageService,
    authorizer: Authorizer,
    publisher,
    dm_peer: Callable[[str, str], str | None] | None = None,
    staging: UploadStaging | None = None,
    store_attachments: Callable | None = None,
    slash_commands: SlashCommands | None = None,
) -> dict[str, CommandSpec]:
    """``dm_peer(conversation_id, user_id)`` returns the other, local participant of a DM the
    user is part of, or ``None``; without it, typing in DMs is accepted but not delivered.

    ``staging`` and ``store_attachments`` (``async (principal, channel_id, files) -> [attachment dicts]``)
    switch on sending files over the socket: ``upload.begin`` / ``upload.chunk`` / ``upload.abort`` and
    ``upload_ids`` on ``message.create``. Without them those commands are not registered.
    """
    handlers = _Handlers(
        messages,
        authorizer,
        publisher,
        dm_peer,
        staging,
        store_attachments,
        slash_commands,
    )
    specs = [
        CommandSpec(
            "message.create",
            schema.MessageCreate,
            handlers.message_create,
            idempotency_key=lambda data: data.nonce,
        ),
        CommandSpec("message.edit", schema.MessageEdit, handlers.message_edit),
        CommandSpec("message.delete", schema.MessageDelete, handlers.message_delete),
        CommandSpec("reaction.add", schema.ReactionChange, handlers.reaction_add),
        CommandSpec("reaction.remove", schema.ReactionChange, handlers.reaction_remove),
        CommandSpec("channel.subscribe", schema.ChannelRef, handlers.channel_subscribe),
        CommandSpec(
            "channel.unsubscribe", schema.ChannelRef, handlers.channel_unsubscribe
        ),
        CommandSpec("events.resync", schema.EventsResync, handlers.events_resync),
        CommandSpec("typing.start", schema.TypingStart, handlers.typing_start),
    ]
    if staging is not None:
        specs += [
            CommandSpec("upload.begin", schema.UploadBegin, handlers.upload_begin),
            CommandSpec("upload.chunk", schema.UploadChunk, handlers.upload_chunk),
            CommandSpec("upload.abort", schema.UploadAbort, handlers.upload_abort),
        ]
    if slash_commands is not None:
        specs += [
            CommandSpec(
                "commands.register",
                schema.CommandsRegister,
                handlers.commands_register,
            ),
            CommandSpec("commands.list", schema.ChannelRef, handlers.commands_list),
            CommandSpec(
                "command.invoke", schema.CommandInvoke, handlers.command_invoke
            ),
            CommandSpec(
                "interaction.reply",
                schema.InteractionReply,
                handlers.interaction_reply,
            ),
            CommandSpec(
                "interaction.replies",
                schema.InteractionReplies,
                handlers.interaction_replies,
            ),
        ]
    return {spec.name: spec for spec in specs}
