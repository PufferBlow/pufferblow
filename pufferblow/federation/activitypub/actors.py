"""This server's actors: its users', its own, and the documents that describe them."""

from __future__ import annotations

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from pufferblow.federation.activitypub.content import text_to_html


class ActorMixin:
    """Part of ``ActivityPubManager``."""

    @staticmethod
    def _generate_keypair() -> tuple[str, str]:
        """
        Generate RSA public/private keypair in PEM format.
        """
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("utf-8")
        public_pem = (
            private_key.public_key()
            .public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode("utf-8")
        )
        return public_pem, private_pem

    def ensure_local_actor(self, user_id: str, base_url: str) -> object:
        """
        Ensure an ActivityPub actor row exists for a local user.
        """
        existing = self.database_handler.get_activitypub_actor_by_user_id(
            user_id=user_id
        )
        user = self.database_handler.get_user(user_id=user_id)
        if user is None or self._stands_for_someone_elsewhere(user):
            raise ValueError("User not found")

        actor_uri = self._actor_uri_for_user(
            user_id=str(user.user_id), base_url=base_url
        )
        inbox_uri = self._inbox_uri_for_user(
            user_id=str(user.user_id), base_url=base_url
        )
        outbox_uri = self._outbox_uri_for_user(
            user_id=str(user.user_id), base_url=base_url
        )
        shared_inbox_uri = f"{base_url}/ap/inbox"

        if existing is None:
            public_key_pem, private_key_pem = self._generate_keypair()
            return self.database_handler.upsert_activitypub_actor(
                actor_uri=actor_uri,
                preferred_username=user.username,
                inbox_uri=inbox_uri,
                outbox_uri=outbox_uri,
                shared_inbox_uri=shared_inbox_uri,
                public_key_pem=public_key_pem,
                private_key_pem=private_key_pem,
                is_local=True,
                user_id=str(user.user_id),
            )

        return self.database_handler.upsert_activitypub_actor(
            actor_uri=existing.actor_uri,
            preferred_username=user.username,
            inbox_uri=inbox_uri,
            outbox_uri=outbox_uri,
            shared_inbox_uri=shared_inbox_uri,
            public_key_pem=existing.public_key_pem,
            private_key_pem=existing.private_key_pem,
            is_local=True,
            user_id=str(user.user_id),
        )

    def _stands_for_someone_elsewhere(self, user) -> bool:
        """Whether this account is only our record of a person on another server.

        Such a person has no actor of ours: giving them one would present them to the world as one of our users.
        Someone from elsewhere who has joined this server is a member, and does, because what they send from here
        is signed with it.
        """
        actor = self.database_handler.get_dm_actor(str(user.user_id))
        if actor is None or actor.is_local:
            return False
        return (getattr(user, "membership_status", None) or "active") != "active"

    def ensure_local_actor_by_username(
        self, username: str, base_url: str
    ) -> object | None:
        """
        Ensure local actor exists and resolve by local username.
        """
        user = self.database_handler.get_user(username=username)
        if user is None or self._stands_for_someone_elsewhere(user):
            return None
        return self.ensure_local_actor(user_id=str(user.user_id), base_url=base_url)

    def instance_actor(self) -> object:
        """The actor this server speaks as when no particular person does: it signs what the server fetches."""
        base_url = self.canonical_base_url()
        actor_uri = f"{base_url}/ap/actor"
        existing = self.database_handler.get_activitypub_actor_by_uri(actor_uri)
        if existing is not None:
            return existing
        public_key_pem, private_key_pem = self._generate_keypair()
        return self.database_handler.upsert_activitypub_actor(
            actor_uri=actor_uri,
            # Mastodon's convention: the server's actor is named after its host.
            preferred_username=base_url.split("://", 1)[-1],
            inbox_uri=f"{base_url}/ap/inbox",
            outbox_uri=f"{actor_uri}/outbox",
            shared_inbox_uri=f"{base_url}/ap/inbox",
            public_key_pem=public_key_pem,
            private_key_pem=private_key_pem,
            is_local=True,
        )

    def build_instance_actor_document(self) -> dict:
        document = self.build_actor_document(self.instance_actor())
        del document["followers"], document["following"]
        return {**document, "type": "Application"}

    def build_actor_document(self, actor: object) -> dict:
        """
        Build an ActivityPub actor document.
        """
        key_id = f"{actor.actor_uri}#main-key"
        document = {
            "@context": [self.ACTIVITYSTREAMS_CONTEXT, "https://w3id.org/security/v1"],
            "id": actor.actor_uri,
            "type": "Person",
            "preferredUsername": actor.preferred_username,
            "inbox": actor.inbox_uri,
            "outbox": actor.outbox_uri,
            "followers": f"{actor.actor_uri}/followers",
            "following": f"{actor.actor_uri}/following",
            "publicKey": {
                "id": key_id,
                "owner": actor.actor_uri,
                "publicKeyPem": actor.public_key_pem,
            },
            "endpoints": {
                "sharedInbox": actor.shared_inbox_uri,
            },
        }
        if actor.user_id:
            document.update(self._profile_fields(str(actor.user_id)))
        return document

    def _profile_fields(self, user_id: str) -> dict:
        """What other software shows about a person. Only what anyone on this server can already see."""
        user = self.database_handler.get_user(user_id=user_id)
        if user is None:
            return {}
        fields: dict = {
            "name": user.username,
            # Follows are accepted as they arrive.
            "manuallyApprovesFollowers": False,
        }
        if user.about:
            fields["summary"] = text_to_html(user.about)
        if user.created_at:
            fields["published"] = user.created_at.strftime("%Y-%m-%dT%H:%M:%SZ")
        picture = self._attachment_document(
            user.avatar_url or "", self.canonical_base_url()
        )
        if picture:
            fields["icon"] = {
                "type": "Image",
                "mediaType": picture["mediaType"],
                "url": picture["url"],
            }
        return fields

    def build_webfinger_response(
        self, username: str, domain: str, actor_uri: str
    ) -> dict:
        """
        Build a WebFinger response.
        """
        subject = f"acct:{username}@{domain}"
        return {
            "subject": subject,
            "aliases": [actor_uri],
            "links": [
                {
                    "rel": "self",
                    "type": "application/activity+json",
                    "href": actor_uri,
                }
            ],
        }
