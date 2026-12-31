"""Slash commands: a bot registers them, a person uses one, and only the two of them hear about it."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from pufferblow.core.bootstrap import api_initializer
from pufferblow.core.utils.extract_user_id import extract_user_id
from pufferblow.realtime.commands.dispatcher import ConnectionContext
from pufferblow.services.bots import slash_commands
from pufferblow.services.principals.principal import Principal
from pufferblow.tests.realtime.test_command_protocol import (
    _attach,
    _command,
    _context,
    _error_code,
    _new_channel,
    _run,
    _signup,
)

ROLL = {
    "name": "roll",
    "description": "Roll dice",
    "options": [{"name": "sides", "type": "integer", "required": False}],
}


@pytest.fixture
def world(client: TestClient):
    return World(client)


class World:
    """The owner, a person, a bot with a registered command, and a channel. Everyone is connected."""

    def __init__(self, client: TestClient) -> None:
        self.owner = _signup(client)
        api_initializer.database_handler.update_user_roles(
            extract_user_id(self.owner), ["owner"]
        )
        self.person = _context(_signup(client))
        self.channel = _new_channel(self.owner)
        self.person.subscriptions.add(self.channel)
        self.person_socket = _attach(self.person)
        self.bot, self.bot_socket = self.connect_bot()

    def connect_bot(self, scopes=("send_messages",), name="dice"):
        created = api_initializer.bot_manager.create_bot(
            extract_user_id(self.owner), name, list(scopes)
        )
        resolver = api_initializer.bot_principal_resolver
        context = ConnectionContext(
            principal=resolver.resolve(created.token),
            session_id=f"ses_{created.identity.bot_id[:8]}",
            connection_key=created.identity.bot_id,
            subscriptions={self.channel},
            revalidate=lambda: resolver.resolve(created.token),
        )
        self.seen(context.principal, datetime.now(UTC))
        return context, _attach(context)

    @staticmethod
    def seen(principal: Principal, when: datetime | None) -> None:
        api_initializer.database_handler.set_bot_seen(
            principal.id.removeprefix("bot:"), when
        )

    async def register(self, *commands, context=None, channels=None):
        data = {"commands": list(commands), "channels": channels}
        return await _run(context or self.bot, _command("commands.register", data))

    async def listed(self) -> list[dict]:
        reply = await _run(
            self.person, _command("commands.list", {"channel_id": self.channel})
        )
        return reply["data"]["result"]["commands"]

    async def invoke(self, options=None, *, name="roll", context=None, channel=None):
        data = {
            "channel_id": channel or self.channel,
            "bot_id": self.bot.principal.id,
            "name": name,
            "options": options or {},
        }
        return await _run(context or self.person, _command("command.invoke", data))

    async def reply(self, interaction_id, content="4", context=None):
        data = {"interaction_id": interaction_id, "content": content}
        return await _run(context or self.bot, _command("interaction.reply", data))


async def test_a_command_reaches_the_bot_and_its_answer_only_the_person(world):
    await world.register(ROLL)
    bystander = _context(world.owner, world.channel)
    bystander_socket = _attach(bystander)

    used = await world.invoke({"sides": 20})

    [asked] = world.bot_socket.events("interaction.created")
    assert asked["data"]["command"] == "roll"
    assert asked["data"]["options"] == {"sides": 20}
    assert asked["data"]["user_id"] == world.person.principal.id
    interaction = used["data"]["result"]["interaction_id"]
    assert asked["data"]["interaction_id"] == interaction

    await world.reply(interaction, "you rolled 17")

    [answer] = world.person_socket.events("interaction.replied")
    assert answer["data"]["content"] == "you rolled 17"
    assert answer["data"]["bot_name"] == "dice"
    assert not bystander_socket.events("interaction.created")
    assert not bystander_socket.events("interaction.replied")
    assert not world.bot_socket.events("interaction.replied")


async def test_the_list_says_what_can_be_used(world):
    assert await world.listed() == []
    await world.register(ROLL, {"name": "about"})

    assert [c["name"] for c in await world.listed()] == ["about", "roll"]
    roll = (await world.listed())[1]
    assert roll["bot_id"] == world.bot.principal.id and roll["online"]
    assert roll["options"][0]["type"] == "integer"

    await world.register({"name": "about"})  # the whole set is replaced
    assert [c["name"] for c in await world.listed()] == ["about"]


async def test_a_bot_takes_commands_only_in_the_channels_it_named(world):
    other = _new_channel(world.owner)
    await world.register(ROLL, channels=[other])

    assert await world.listed() == []
    assert _error_code(await world.invoke()) == "NOT_FOUND"


@pytest.mark.parametrize(
    "options",
    [
        {"sides": "many"},
        {"sides": True},
        {"sides": 2.5},
        {"faces": 6},
    ],
)
async def test_values_of_the_wrong_kind_are_refused(world, options):
    await world.register(ROLL)

    assert _error_code(await world.invoke(options)) == "VALIDATION_FAILED"
    assert not world.bot_socket.events("interaction.created")


async def test_a_needed_value_must_be_given_and_users_must_exist(world):
    await world.register(
        {"name": "greet", "options": [{"name": "who", "type": "user"}]}
    )

    assert _error_code(await world.invoke(name="greet")) == "VALIDATION_FAILED"
    nobody = await world.invoke({"who": "nobody"}, name="greet")
    assert _error_code(nobody) == "VALIDATION_FAILED"
    known = await world.invoke({"who": world.person.principal.id}, name="greet")
    assert known["type"] == "ack", known


@pytest.mark.parametrize("seen", [None, "long ago"])
async def test_an_offline_bot_is_said_to_be_offline(world, seen):
    await world.register(ROLL)
    world.seen(
        world.bot.principal,
        datetime.now(UTC) - timedelta(minutes=5) if seen else None,
    )

    reply = await world.invoke()

    assert "offline" in reply["error"]["message"]
    assert not (await world.listed())[0]["online"]


async def test_who_may_do_what(world):
    await world.register(ROLL)
    silent, _ = world.connect_bot(scopes=(), name="silent")

    by_a_person = await world.register(ROLL, context=world.person)
    without_the_scope = await world.register(ROLL, context=silent)
    by_a_bot = await world.invoke(context=silent)

    for refused in (by_a_person, without_the_scope, by_a_bot):
        assert _error_code(refused) == "PERMISSION_DENIED"
    assert (await world.register(context=silent))["type"] == "ack"  # nothing to add


async def test_only_the_bot_that_was_asked_can_answer(world, monkeypatch):
    await world.register(ROLL)
    interaction = (await world.invoke())["data"]["result"]["interaction_id"]
    other, _ = world.connect_bot(name="other")

    forged = interaction[:-1] + ("0" if interaction[-1] != "0" else "1")
    for refused in (
        await world.reply(interaction, context=other),
        await world.reply(forged),
        await world.reply("nonsense"),
    ):
        assert _error_code(refused) == "NOT_FOUND"

    now = slash_commands.time.time()
    monkeypatch.setattr(
        slash_commands.time,
        "time",
        lambda: now + slash_commands.INTERACTION_SECONDS + 1,
    )
    assert _error_code(await world.reply(interaction)) == "NOT_FOUND"
    assert not world.person_socket.events("interaction.replied")


async def test_a_revoked_bot_has_no_commands(world):
    await world.register(ROLL)
    api_initializer.bot_manager.revoke(world.bot.principal.id.removeprefix("bot:"))

    assert await world.listed() == []
    assert _error_code(await world.invoke()) == "NOT_FOUND"


def test_a_connected_bot_is_marked_and_unmarked(client: TestClient):
    owner = _signup(client)
    created = api_initializer.bot_manager.create_bot(
        extract_user_id(owner), "presence", ["send_messages"]
    )
    bot = lambda: api_initializer.database_handler.get_bot(created.identity.bot_id)

    with client.websocket_connect(
        f"/ws?protocol=1&auth_token={created.token}"
    ) as socket:
        socket.receive_json()
        assert bot().seen_at is not None

    # The server notices the closed socket in its own time.
    deadline = time.monotonic() + 5
    while bot().seen_at is not None and time.monotonic() < deadline:
        time.sleep(0.02)
    assert bot().seen_at is None
