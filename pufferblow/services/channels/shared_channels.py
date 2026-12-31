"""Which channels of this server two people can both see.

A direct message can point at a channel of a server both people are in (``<#channel_id@host>`` in its text, never the
channel's name). The app asks here what it may offer, so nobody is offered a channel the other person cannot open.
Whoever reads the tag looks its name up in their own channel list, so a tag tells nobody the name of a channel they
cannot see.
"""

from __future__ import annotations


def shared_channels(
    *, user_id: str, address: str, database_handler, user_manager, channels_manager
) -> list[dict]:
    """The channels ``user_id`` can read that the person at ``address`` (``name@host``) can read too.

    Empty for someone who is not a member here, which is not told apart from a member who shares no channel.
    """
    name, _, host = address.strip().lstrip("@").rpartition("@")
    if not name or not host:
        return []
    person = database_handler.get_user_by_address(name, host)
    if person is None:
        return []
    their_id = str(person.user_id)
    if (
        user_manager.membership_error(their_id)
        or user_manager.get_user_moderation_state(user_id=their_id)["is_banned"]
    ):
        return []

    def readable_by(who: str) -> list[dict]:
        return channels_manager.list_channels(
            user_id=who,
            include_private_channels=user_manager.has_privilege(
                user_id=who, privilege_id="view_private_channels"
            ),
        )

    theirs = {channel["channel_id"] for channel in readable_by(their_id)}
    return [
        {
            key: channel[key]
            for key in ("channel_id", "channel_name", "channel_type", "is_private")
        }
        for channel in readable_by(str(user_id))
        if channel["channel_id"] in theirs
    ]
