"""Slash commands: bots register them, people use them, and only the bot concerned hears about it.

    commands.register   a bot says which commands it has (replacing what it had)
    commands.list       which commands can be used in a channel
    command.invoke      a person uses one; the bot gets ``interaction.created``
    interaction.reply   the bot answers that person alone, who gets ``interaction.replied``
    interaction.replies the private answers a person has had in a channel

A bot answers for everyone with an ordinary ``message.create``. An interaction itself is not stored: its id is
signed by the server and carries who asked, where, and until when it can be answered. Private answers are stored,
encrypted, so that someone who was not connected still finds them.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
import uuid
from datetime import UTC, datetime, timedelta

from pufferblow.core.errors import ApiError, ErrorCode
from pufferblow.database.tables.interaction_replies import InteractionReplies
from pufferblow.realtime.protocol.events import (
    INTERACTION_CREATED,
    INTERACTION_REPLIED,
    DomainEvent,
)
from pufferblow.services.principals.principal import Principal

#: How long a bot has to answer.
INTERACTION_SECONDS = 15 * 60
#: A connected bot is heard from every 30 seconds (its pings); after this long without, it is taken to be gone.
OFFLINE_AFTER = timedelta(seconds=90)


def _refused(message: str, code: str = ErrorCode.VALIDATION_FIELD_TYPE) -> ApiError:
    return ApiError(code, user_message=message)


class SlashCommands:
    def __init__(
        self, database_handler, authorizer, bot_principals, user_manager, secret: str
    ) -> None:
        self._db = database_handler
        self._authz = authorizer
        self._bot_principals = bot_principals
        self._users = user_manager
        self._secret = secret.encode()

    # ── the bot's side ─────────────────────────────────────────

    def register(
        self, principal: Principal, commands: list[dict], channels: list[str] | None
    ) -> None:
        bot_id = self._bot_id(principal)
        if commands:
            self._authz.require_privilege(principal, "send_messages")
        names = [command["name"] for command in commands]
        if len(set(names)) != len(names):
            raise _refused("Two commands have the same name.")
        for command in commands:
            options = [option["name"] for option in command["options"]]
            if len(set(options)) != len(options):
                raise _refused(
                    f"/{command['name']} has two options with the same name."
                )
        self._db.replace_bot_commands(bot_id, commands, channels)

    def reply(
        self, principal: Principal, interaction_id: str, content: str
    ) -> DomainEvent:
        interaction = self._open(interaction_id)
        if interaction["bot"] != self._bot_id(principal):
            raise _refused(
                "That interaction is not yours.", ErrorCode.RESOURCE_NOT_FOUND
            )
        self._authz.require_send(principal, interaction["channel"])
        reply = InteractionReplies(
            reply_id=str(uuid.uuid4()),
            user_id=uuid.UUID(interaction["user"]),
            channel_id=interaction["channel"],
            bot_id=interaction["bot"],
            command=interaction["command"],
            content=content,
            created_at=datetime.now(UTC),
        )
        view = self._view(reply, self._db.get_bot(interaction["bot"]).name)
        self._db.add_interaction_reply(reply)
        return DomainEvent(
            name=INTERACTION_REPLIED,
            target_user_id=interaction["user"],
            data={"interaction_id": interaction_id, **view},
        )

    @staticmethod
    def _view(reply: InteractionReplies, bot_name: str) -> dict:
        return {
            "id": reply.reply_id,
            "channel_id": reply.channel_id,
            "bot_id": f"bot:{reply.bot_id}",
            "bot_name": bot_name,
            "command": reply.command,
            "content": reply.content,
            "created_at": reply.created_at.isoformat(),
        }

    # ── a person's side ────────────────────────────────────────

    def list_for_channel(self, principal: Principal, channel_id: str) -> list[dict]:
        self._authz.require_channel_access(principal, channel_id)
        usable: dict[str, bool] = {}
        listed = []
        for bot, command in self._db.list_bot_commands():
            if bot.bot_id not in usable:
                usable[bot.bot_id] = self._works_in(bot, channel_id)
            if usable[bot.bot_id] and command.name not in bot.disabled_commands:
                listed.append(
                    {
                        "bot_id": f"bot:{bot.bot_id}",
                        "bot_name": bot.name,
                        "online": self.is_online(bot),
                        "name": command.name,
                        "description": command.description,
                        "options": command.options,
                    }
                )
        return listed

    def replies_for(
        self, principal: Principal, channel_id: str, limit: int
    ) -> list[dict]:
        """The private answers this person has had here, oldest first."""
        if principal.is_bot:
            raise _refused(
                "Bots are not sent private answers.", ErrorCode.AUTH_PRIVILEGE_DENIED
            )
        self._authz.require_channel_access(principal, channel_id)
        rows = self._db.list_interaction_replies(principal.id, channel_id, limit)
        return [self._view(reply, bot_name) for reply, bot_name in rows]

    def invoke(
        self,
        principal: Principal,
        channel_id: str,
        bot_id: str,
        name: str,
        values: dict,
    ) -> tuple[str, DomainEvent]:
        """The interaction's id, and the event that tells the bot."""
        if principal.is_bot:
            raise _refused("Bots cannot use commands.", ErrorCode.AUTH_PRIVILEGE_DENIED)
        self._authz.require_send(principal, channel_id, "use commands")

        bot_id = bot_id.removeprefix("bot:")
        bot = self._db.get_bot(bot_id)
        command = self._db.get_bot_command(bot_id, name)
        if (
            bot is None
            or command is None
            or name in bot.disabled_commands
            or not self._works_in(bot, channel_id)
        ):
            raise _refused(
                "That command is not available here.", ErrorCode.RESOURCE_NOT_FOUND
            )
        if not self.is_online(bot):
            raise _refused(
                f"{bot.name} is offline right now.", ErrorCode.RESOURCE_CONFLICT
            )
        options = self._checked(principal, command.options, values)

        interaction_id = self._seal(
            {
                "bot": bot_id,
                "user": principal.id,
                "channel": channel_id,
                "command": name,
                "until": int(time.time()) + INTERACTION_SECONDS,
                "nonce": secrets.token_urlsafe(6),
            }
        )
        user = self._db.get_user(user_id=principal.id)
        return interaction_id, DomainEvent(
            name=INTERACTION_CREATED,
            target_user_id=f"bot:{bot_id}",
            data={
                "interaction_id": interaction_id,
                "channel_id": channel_id,
                "command": name,
                "options": options,
                "user_id": principal.id,
                "username": user.username,
            },
        )

    # ── checks ─────────────────────────────────────────────────

    @staticmethod
    def _bot_id(principal: Principal) -> str:
        if not principal.is_bot:
            raise _refused("Only a bot can do that.", ErrorCode.AUTH_PRIVILEGE_DENIED)
        return principal.id.split(":", 1)[1]

    def _works_in(self, bot, channel_id: str) -> bool:
        """Whether the bot takes commands in this channel: it asked to, and it may post there."""
        if not bot.enabled or bot.revoked_at is not None:
            return False
        if bot.command_channels is not None and channel_id not in bot.command_channels:
            return False
        try:
            self._authz.require_send(self._bot_principals.principal_of(bot), channel_id)
        except ApiError:
            return False
        return True

    @staticmethod
    def is_online(bot) -> bool:
        return (
            bot.seen_at is not None and bot.seen_at > datetime.now(UTC) - OFFLINE_AFTER
        )

    def _checked(self, principal: Principal, options: list[dict], values: dict) -> dict:
        """The values, once each is known to be an option of the command and of its type."""
        unknown = set(values) - {option["name"] for option in options}
        if unknown:
            raise _refused(f"No such option: {', '.join(sorted(unknown))[:100]}")
        for option in options:
            name, kind = option["name"], option["type"]
            if name not in values:
                if option["required"]:
                    raise _refused(f"'{name}' is needed.")
                continue
            if not self._is_a(principal, kind, values[name]):
                raise _refused(f"'{name}' must be a {kind}.")
        return values

    def _is_a(self, principal: Principal, kind: str, value) -> bool:
        if kind == "boolean":
            return isinstance(value, bool)
        if kind == "integer":
            return isinstance(value, int) and not isinstance(value, bool)
        if kind == "number":
            return isinstance(value, int | float) and not isinstance(value, bool)
        if not isinstance(value, str) or len(value) > 4000:
            return False
        if kind == "user":
            return self._users.check_user(user_id=value)
        if kind == "channel":
            return self._authz.can_read_channel(principal, value)
        return True

    # ── interaction ids ────────────────────────────────────────

    def _signature(self, body: str) -> str:
        message = f"interaction:{body}".encode()
        return hmac.new(self._secret, message, hashlib.sha256).hexdigest()

    def _seal(self, interaction: dict) -> str:
        body = base64.urlsafe_b64encode(json.dumps(interaction).encode()).decode()
        return f"{body}.{self._signature(body)}"

    def _open(self, interaction_id: str) -> dict:
        body, _, signature = interaction_id.partition(".")
        if hmac.compare_digest(signature.encode(), self._signature(body).encode()):
            interaction = json.loads(base64.urlsafe_b64decode(body))
            if interaction["until"] > time.time():
                return interaction
        raise _refused(
            "That interaction is over or does not exist.", ErrorCode.RESOURCE_NOT_FOUND
        )
