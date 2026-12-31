"""Giving outside addresses stored by earlier releases an address on this instance.

Attachments and pictures that arrived before ``remote_files`` kept the address on their own server, so reading
them still told that server who was reading. This runs at every start and finds nothing once they are rewritten.
"""

from __future__ import annotations

from sqlalchemy import String, cast, or_, select

from pufferblow.database.tables.messages import Messages
from pufferblow.database.tables.users import Users
from pufferblow.federation.activitypub.events import File
from pufferblow.federation.remote_files import local_address, local_attachment


def rehome_outside_files(database_handler, *, base_url: str, secret: str) -> int:
    """Rewrite stored outside addresses. Returns how many messages and accounts changed."""
    storage_base = database_handler.config.STORAGE_BASE_URL.rstrip("/")

    def outside(url) -> bool:
        # A storage base that is itself a web address (a CDN) holds our own files.
        return (
            isinstance(url, str)
            and url.startswith(("http://", "https://"))
            and not url.startswith(f"{storage_base}/")
        )

    def rehomed(item):
        if isinstance(item, str) and outside(item):
            file = File(url=item, media_type="")
            return local_attachment(file, base_url=base_url, secret=secret) or item
        if isinstance(item, dict) and outside(item.get("url")):
            url = local_address(item["url"], base_url=base_url, secret=secret)
            return {**item, "url": url or item["url"], "lqip_url": None}
        return item

    changed = 0
    with database_handler.database_session() as session:
        messages = select(Messages).where(
            cast(Messages.attachments, String).like("%http%")
        )
        for message in session.execute(messages).scalars():
            attachments = [rehomed(item) for item in message.attachments or []]
            if attachments != message.attachments:
                message.attachments = attachments
                changed += 1

        users = select(Users).where(
            or_(Users.avatar_url.like("http%"), Users.banner_url.like("http%"))
        )
        changed_users = []
        for user in session.execute(users).scalars():
            for column in ("avatar_url", "banner_url"):
                url = getattr(user, column)
                if outside(url):
                    address = local_address(url, base_url=base_url, secret=secret)
                    setattr(user, column, address or url)
                    changed_users.append(str(user.user_id))
        session.commit()

    for user_id in set(changed_users):
        database_handler._invalidate_user_cache(user_id)
    return changed + len(set(changed_users))
