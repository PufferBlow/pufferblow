"""Outside addresses stored by an earlier release are rewritten to ones on this instance."""

from __future__ import annotations

from pufferblow.core.bootstrap import api_initializer
from pufferblow.federation.rehome import rehome_outside_files

OUTSIDE = "https://there.example/cat.png"


def _rehome() -> int:
    return rehome_outside_files(
        api_initializer.database_handler,
        base_url="https://here.example",
        secret=api_initializer.config.JWT_SECRET,
    )


def test_old_messages_and_pictures_move_here_once(client):
    database = api_initializer.database_handler
    user_id = str(
        api_initializer.user_manager.sign_up(
            username="stranger", password="pw-123456789", membership_status="remote"
        ).user_id
    )
    database.update_remote_profile(user_id, about=None, avatar_url=OUTSIDE)
    message = api_initializer.messages_manager.send_direct_message(
        user_id=user_id,
        conversation_id="c1",
        message="old",
        attachments=[OUTSIDE, {"url": OUTSIDE, "type": "image/png"}, "/storage/kept"],
    )

    assert _rehome() == 2

    first, second, own = database.get_message_by_id(
        message_id=message.message_id
    ).attachments
    assert first["url"].startswith("/api/v1/remote-file?url=https%3A%2F%2Fthere")
    assert (first["type"], first["filename"]) == ("image/png", "cat.png")
    assert second["url"] == first["url"]
    assert own == "/storage/kept"
    assert database.get_user(user_id=user_id).avatar_url == first["url"]
    assert _rehome() == 0
