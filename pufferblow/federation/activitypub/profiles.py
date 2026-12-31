"""Keeping each other's idea of a person current: profiles that change and accounts that are deleted."""

from __future__ import annotations

import asyncio

from loguru import logger

from pufferblow.federation.activitypub.content import html_to_text
from pufferblow.federation.activitypub.delivery import post_activity
from pufferblow.federation.activitypub.events import (
    DeleteActor,
    ProfileChanged,
    ProfileRemoved,
    UpdateProfile,
)
from pufferblow.federation.nodeinfo import private_federation_allowed
from pufferblow.federation.remote_files import local_address
from pufferblow.services.appearance.default_art import default_avatar_url
from pufferblow.services.appearance.profile_settings import ABOUT_MAX


def _picture(document: dict) -> str:
    """The address of their picture, if it is one a client should be sent to."""
    icon = document.get("icon")
    if isinstance(icon, list):
        icon = icon[0] if icon else None
    url = str(icon.get("url") or "") if isinstance(icon, dict) else ""
    schemes = ("https://", "http://") if private_federation_allowed() else "https://"
    return url if url.startswith(schemes) and len(url) <= 1024 else ""


class ProfileMixin:
    """Part of ``ActivityPubManager``."""

    # ── theirs ────────────────────────────────────────────────

    def copy_profile(self, user_id: str, document: dict) -> bool:
        """Put what their server says on the account that stands for them here."""
        about = html_to_text(str(document.get("summary") or ""))[:ABOUT_MAX]
        # Their picture is fetched by this instance, so their server never sees who looks at it.
        picture = local_address(
            _picture(document),
            base_url=self.canonical_base_url(),
            secret=self.database_handler.config.JWT_SECRET,
        )
        return self.database_handler.update_remote_profile(
            user_id,
            about=about or None,
            avatar_url=picture or default_avatar_url(str(user_id)),
        )

    def _handle_profile_update(self, request: UpdateProfile) -> dict:
        actor = self.database_handler.get_activitypub_actor_by_uri(request.author)
        copied = bool(
            actor
            and not actor.is_local
            and actor.user_id
            and self.copy_profile(str(actor.user_id), request.document)
        )
        return {
            "processed": True,
            "activity_type": "Update",
            "action": "profile_updated" if copied else "stored_only",
        }

    def _handle_actor_delete(self, request: DeleteActor) -> dict:
        def result(action: str) -> dict:
            return {"processed": True, "activity_type": "Delete", "action": action}

        actor = self.database_handler.get_activitypub_actor_by_uri(request.author)
        if actor is None or actor.is_local or not actor.user_id:
            return result("stored_only")
        user_id = str(actor.user_id)
        user = self.database_handler.get_user(user_id=user_id)
        # A member who signs in here has an account of their own here, which is not their old server's to erase.
        if user is None or user.membership_status in ("active", "deleted"):
            return result("stored_only")
        self.database_handler.delete_follows_with(request.author)
        self.database_handler.delete_community_follower(request.author)
        self.user_manager.delete_account(user_id)
        return result("account_erased")

    # ── ours ──────────────────────────────────────────────────

    def _who_knows(self, actor_uri: str) -> list[object]:
        """Actors elsewhere who follow this one or are followed by it, plus those they talked to."""
        uris = self.database_handler.actors_who_know(actor_uri)
        found = (self.database_handler.get_activitypub_actor_by_uri(u) for u in uris)
        return [actor for actor in found if actor is not None and not actor.is_local]

    def _our_actor(self, user_id: str):
        """Their actor if they have one: nobody elsewhere knows a person who does not."""
        actor = self.database_handler.get_activitypub_actor_by_user_id(user_id=user_id)
        return actor if actor is not None and actor.is_local else None

    def announce_profile(self, user_id: str) -> None:
        """Tell the servers that know this person that their profile changed. Never fails the change itself."""
        try:
            actor = self._our_actor(str(user_id))
            if actor is None:
                return
            actor = self.ensure_local_actor(str(user_id), self.canonical_base_url())
            document = self.build_actor_document(actor)
            sent: set[str] = set()
            for other in self._who_knows(actor.actor_uri):
                inbox = other.shared_inbox_uri or other.inbox_uri
                if inbox in sent:
                    continue
                sent.add(inbox)
                self.send(
                    self.compose(
                        ProfileChanged(
                            actor=actor.actor_uri,
                            to=other.actor_uri,
                            base_url=self.canonical_base_url(),
                            document=document,
                        )
                    ),
                    inbox,
                    actor.actor_uri,
                )
        except Exception:
            logger.exception("Could not announce a changed profile")

    def farewell(self, user_id: str):
        """What to send once an account is gone. Call before erasing it, then await what is returned.

        Sent at once and not queued: the queue signs with the key on record, and erasing removes it.
        """
        messages: list[tuple[str, dict]] = []
        actor = None
        try:
            actor = self._our_actor(str(user_id))
            for other in self._who_knows(actor.actor_uri) if actor else []:
                inbox = other.shared_inbox_uri or other.inbox_uri
                if not self.peer_policy.decide_outbound(
                    other.actor_uri.split("/")[2]
                ).allowed:
                    continue
                if all(inbox != url for url, _ in messages):
                    event = ProfileRemoved(
                        actor=actor.actor_uri,
                        to=other.actor_uri,
                        base_url=self.canonical_base_url(),
                    )
                    messages += [(inbox, item) for item in self.compose(event)]
        except Exception:
            logger.exception("Could not prepare the notice of a deleted account")

        async def deliver() -> None:
            outcomes = await asyncio.gather(
                *(post_activity(url, item, actor) for url, item in messages),
                return_exceptions=True,
            )
            for (url, _), outcome in zip(messages, outcomes, strict=True):
                if isinstance(outcome, Exception):
                    logger.warning(
                        "Could not tell {url} of a deleted account: {error}",
                        url=url,
                        error=outcome,
                    )

        return deliver()
