"""Sign-in tokens, sessions and message keys. Part of ``DatabaseHandler``."""

from __future__ import annotations

import datetime
import uuid

from loguru import logger
from sqlalchemy import and_, delete, select, update

from pufferblow.core.logger.msgs import debug, info
from pufferblow.database.tables.auth_tokens import AuthTokens
from pufferblow.database.tables.decentralized_sessions import (
    DecentralizedAuthChallenge,
    DecentralizedNodeSession,
)
from pufferblow.database.tables.keys import Keys
from pufferblow.database.tables.users import Users


class DatabaseTokensAndKeysMixin:
    """Sign-in tokens, sessions and message keys."""

    def delete_expired_auth_tokens(self, now=None, grace=None) -> int:
        """Delete auth-token rows that expired more than ``grace`` ago (a day by default).

        Lookups already ignore expired rows, so this only stops the table growing. Returns the
        number of rows removed.
        """
        if now is None:
            now = datetime.datetime.now(datetime.UTC)
        if grace is None:
            grace = datetime.timedelta(days=1)
        with self.database_session() as session:
            result = session.execute(
                delete(AuthTokens).where(
                    AuthTokens.auth_token_expire_time.is_not(None),
                    AuthTokens.auth_token_expire_time < now - grace,
                )
            )
            session.commit()
            return result.rowcount or 0

    def delete_auth_token(self, user_id: str, auth_token: str) -> None:
        """Delete the given encrypted `auth_token`
        that belongs to the `user_id`

        Args:
            user_id: The user's `user_id`.
            auth_token: The encrypted version of the `auth_token` to delete.
        """
        with self.database_session() as session:
            stmt = delete(AuthTokens).where(
                and_(AuthTokens.user_id == user_id, AuthTokens.auth_token == auth_token)
            )

            session.execute(stmt)
            session.commit()

    def save_auth_token(self, auth_token: AuthTokens) -> None:
        """Save the `auth_token` to the `auth_tokens` table
        in the database

        Args:
            auth_token: An `AuthTokens` table object.
        """
        hashed_auth_token_value = auth_token.auth_token

        with self.database_session() as session:
            session.add(auth_token)

            session.commit()

        logger.info(
            debug.DEBUG_NEW_AUTH_TOKEN_SAVED(auth_token=hashed_auth_token_value)
        )

    def save_refresh_token(
        self, user_id: str, token_hash: str, expires_at: datetime.datetime
    ) -> None:
        """
        Persist a refresh token hash for a user.
        """

        row = AuthTokens(
            auth_token=f"refresh:{token_hash}",
            auth_token_expire_time=expires_at,
            user_id=uuid.UUID(str(user_id)),
            updated_at=datetime.datetime.now(datetime.UTC),
        )

        with self.database_session() as session:
            session.add(row)
            session.commit()

    def get_refresh_token(self, token_hash: str) -> AuthTokens | None:
        """
        Fetch a non-expired refresh token row by hash.
        """

        now = datetime.datetime.now(datetime.UTC)
        with self.database_session() as session:
            stmt = select(AuthTokens).where(
                and_(
                    AuthTokens.auth_token == f"refresh:{token_hash}",
                    AuthTokens.auth_token_expire_time > now,
                )
            )
            result = session.execute(stmt).fetchone()
            return result[0] if result else None

    def delete_refresh_token(self, token_hash: str) -> None:
        """
        Revoke a refresh token by deleting its row.
        """

        with self.database_session() as session:
            stmt = delete(AuthTokens).where(
                AuthTokens.auth_token == f"refresh:{token_hash}"
            )
            session.execute(stmt)
            session.commit()

    def delete_user_refresh_tokens(self, user_id: str) -> None:
        """Revoke every refresh token a user has (they stopped being a member, say)."""

        with self.database_session() as session:
            stmt = delete(AuthTokens).where(
                AuthTokens.user_id == uuid.UUID(str(user_id)),
                AuthTokens.auth_token.like("refresh:%"),
            )
            session.execute(stmt)
            session.commit()

    def update_auth_token(
        self, user_id: str, new_auth_token: str, new_auth_token_expire_time: str
    ) -> None:
        """Update the user's `auth_token`

        Args:
            user_id: The user's `user_id`.
            new_auth_token: The new encrypted generated `auth_token`.
            new_auth_token_expire_time: The new expire time for the generated `auth_token`.
        """
        updated_at = datetime.datetime.now(datetime.UTC)

        with self.database_session() as session:
            stmts = [
                update(AuthTokens)
                .values(
                    auth_token=new_auth_token,
                    auth_token_expire_time=new_auth_token_expire_time,
                    updated_at=updated_at,
                )
                .where(AuthTokens.user_id == user_id),
                update(Users)
                .values(
                    auth_token=new_auth_token,
                    auth_token_expire_time=new_auth_token_expire_time,
                    updated_at=updated_at,
                )
                .where(Users.user_id == user_id),
            ]
            for stmt in stmts:
                session.execute(stmt)

            session.commit()

        logger.info(
            info.INFO_RESET_USER_AUTH_TOKEN(
                user_id=user_id, new_hashed_auth_token=new_auth_token
            )
        )
        self._invalidate_user_cache(user_id)

    def get_auth_tokens_updated_at(self, user_id: str) -> str:
        """Fetch the value of the column `updated_at`
        for the `auth_token`

        Args:
            user_id: The user's `user_id`.
        Returns:
            str: The `updated_at` value in GMT.
        """
        updated_at = None

        with self.database_session() as session:
            stmt = select(AuthTokens.updated_at).where(AuthTokens.user_id == user_id)

            updated_at = session.execute(stmt).fetchone()[0]

        return updated_at

    def delete_encryption_key(self, key: Keys) -> None:
        """Delete the given encryption `key` from the database

        Args:
            key: A `Keys` object.
        """
        with self.database_session() as session:
            session.delete(key)

            session.commit()

        logger.info(debug.DEBUG_DERIVED_KEY_DELETED(key=key))

    def save_keys(self, key: Keys) -> None:
        """Save the encryption `key` in the `keys` table
        in the database

        Args:
            key: A `Keys` object.
        """
        with self.database_session() as session:
            session.add(key)

            session.commit()

        logger.debug(debug.DEBUG_NEW_DERIVED_KEY_SAVED(key=key))

    def replace_message_key(self, key: Keys) -> None:
        """Replace the encryption key row for a message id.

        Used by the edit path — a re-encrypted body needs a fresh
        key, and the old one stops being useful. Delete-then-insert
        rather than UPDATE because the Keys table uses a composite
        identity that gets messy to update piecemeal across
        SQLAlchemy backends.
        """
        from sqlalchemy import and_, delete

        with self.database_session() as session:
            session.execute(
                delete(Keys).where(
                    and_(
                        Keys.message_id == key.message_id,
                        Keys.associated_to == "message",
                    )
                )
            )
            session.add(key)
            session.commit()

    def get_keys(
        self,
        associated_to: str,
        user_id: str | None = None,
        message_id: str | None = None,
        conversation_id: str | None = None,
    ) -> Keys:
        """Fetch a key from the keys table
        in the database

        Args:
            user_id: The user's `user_id`.
            associated_to: What data was this `key` used to encrypt.
            message_id: The message's `message_id` (In case the encryption `key` was used to encrypt a message).
            conversation_id: The conversation's `conversation_id`.

        Returns:
            Keys: A Keys table row.
        """
        key = None

        with self.database_session() as session:
            conditions = [Keys.user_id == user_id, Keys.associated_to == associated_to]
            condition = None

            if message_id is not None:
                condition = Keys.message_id == message_id
            if conversation_id is not None:
                condition = Keys.message_id == conversation_id

            if condition is not None:
                conditions.append(condition)

            stmt = select(Keys).where(and_(*conditions))

            key = session.execute(stmt).fetchone()

        return key[0]

    def get_keys_if_any(self, *, user_id: str, associated_to: str) -> Keys | None:
        """Like ``get_keys``, but None where there is no such key."""
        with self.database_session() as session:
            return (
                session.execute(
                    select(Keys).where(
                        Keys.user_id == user_id, Keys.associated_to == associated_to
                    )
                )
                .scalars()
                .first()
            )

    def get_message_keys(self, message_ids: list[str]) -> dict[str, Keys]:
        """The encryption key of each of these messages, by message id, in one query (a page of history needs all of them)."""
        ids = [str(m) for m in message_ids if m]
        if not ids:
            return {}
        with self.database_session() as session:
            rows = (
                session.execute(
                    select(Keys).where(
                        Keys.associated_to == "message", Keys.message_id.in_(ids)
                    )
                )
                .scalars()
                .all()
            )
        return {str(row.message_id): row for row in rows}

    def get_auth_token_expire_time(self, user_id: str, auth_token: str) -> str:
        """Fetch the expire time for the given `auth_token`
        from the `auth_token_expire_time` column in the
        database

        Args:
            auth_token: Encrypted version of the `auth_token`.

        Returns:
            str: The `auth_token`'s expire time value.
        """
        expire_time = None

        with self.database_session() as session:
            stmt = select(AuthTokens.auth_token_expire_time).where(
                and_(AuthTokens.user_id == user_id, AuthTokens.auth_token == auth_token)
            )

            expire_time = session.execute(stmt).fetchone()[0]

        return expire_time

    def check_auth_token(self, hashed_auth_token: bytes, user_id: str) -> bool:
        """Check the validity of the `auth_token`

        Args:
            user_id: The user's `user_id`.
            hashed_auth_token: The hash value of the user's `auth_token`.

        Returns:
            bool: True if the `auth_token` exists, otherwise False.
        """
        is_valid = True

        with self.database_session() as session:
            stmt = select(AuthTokens).where(
                and_(
                    AuthTokens.user_id == user_id,
                    AuthTokens.auth_token == hashed_auth_token,
                )
            )

            reponse = session.execute(stmt).fetchall()

            if len(reponse) == 0:
                is_valid = not is_valid

        logger.debug(
            debug.DEBUG_VALIDATE_AUTH_TOKEN(
                hashed_auth_token=hashed_auth_token, is_valid=is_valid
            )
        )

        return is_valid

    def create_decentralized_auth_challenge(
        self,
        user_id: str,
        node_id: str,
        challenge_nonce: str,
        expires_at: datetime.datetime,
    ) -> DecentralizedAuthChallenge:
        """
        Create a one-time decentralized auth challenge.
        """
        challenge = DecentralizedAuthChallenge(
            user_id=uuid.UUID(str(user_id)),
            node_id=node_id,
            challenge_nonce=challenge_nonce,
            expires_at=expires_at,
        )

        with self.database_session() as session:
            session.add(challenge)
            session.commit()
            session.refresh(challenge)

        return challenge

    def get_decentralized_auth_challenge(
        self, challenge_id: str
    ) -> DecentralizedAuthChallenge | None:
        """
        Fetch a decentralized auth challenge by ID.
        """
        with self.database_session() as session:
            stmt = select(DecentralizedAuthChallenge).where(
                DecentralizedAuthChallenge.challenge_id == uuid.UUID(str(challenge_id))
            )
            result = session.execute(stmt).fetchone()
            return result[0] if result else None

    def consume_decentralized_auth_challenge(self, challenge_id: str) -> bool:
        """
        Mark a decentralized auth challenge as consumed.
        """
        with self.database_session() as session:
            stmt = (
                update(DecentralizedAuthChallenge)
                .values(consumed=True)
                .where(
                    DecentralizedAuthChallenge.challenge_id
                    == uuid.UUID(str(challenge_id))
                )
            )
            result = session.execute(stmt)
            session.commit()
            return (result.rowcount or 0) > 0

    def create_decentralized_node_session(
        self,
        user_id: str,
        node_id: str,
        node_public_key: str,
        session_token_hash: str,
        session_token_hint: str,
        expires_at: datetime.datetime,
        scopes: str = "chat:read,chat:write",
    ) -> DecentralizedNodeSession:
        """
        Create a decentralized node-bound session.
        """
        session_obj = DecentralizedNodeSession(
            user_id=uuid.UUID(str(user_id)),
            node_id=node_id,
            node_public_key=node_public_key,
            session_token_hash=session_token_hash,
            session_token_hint=session_token_hint,
            scopes=scopes,
            expires_at=expires_at,
        )

        with self.database_session() as session:
            session.add(session_obj)
            session.commit()
            session.refresh(session_obj)

        return session_obj

    def get_decentralized_node_session_by_hash(
        self, session_token_hash: str
    ) -> DecentralizedNodeSession | None:
        """
        Fetch an active decentralized node session by token hash.
        """
        now = datetime.datetime.now(datetime.UTC)
        with self.database_session() as session:
            stmt = select(DecentralizedNodeSession).where(
                and_(
                    DecentralizedNodeSession.session_token_hash == session_token_hash,
                    DecentralizedNodeSession.revoked.is_(False),
                    DecentralizedNodeSession.expires_at > now,
                )
            )
            result = session.execute(stmt).fetchone()
            return result[0] if result else None

    def revoke_decentralized_node_session(self, session_id: str) -> bool:
        """
        Revoke a decentralized node session.
        """
        with self.database_session() as session:
            stmt = (
                update(DecentralizedNodeSession)
                .values(revoked=True)
                .where(
                    DecentralizedNodeSession.session_id == uuid.UUID(str(session_id))
                )
            )
            result = session.execute(stmt)
            session.commit()
            return (result.rowcount or 0) > 0

    def list_active_decentralized_node_sessions(
        self, user_id: str
    ) -> list[DecentralizedNodeSession]:
        """
        List active decentralized sessions for a user.
        """
        now = datetime.datetime.now(datetime.UTC)
        with self.database_session() as session:
            stmt = select(DecentralizedNodeSession).where(
                and_(
                    DecentralizedNodeSession.user_id == uuid.UUID(str(user_id)),
                    DecentralizedNodeSession.revoked.is_(False),
                    DecentralizedNodeSession.expires_at > now,
                )
            )
            result = session.execute(stmt).fetchall()
            return [row[0] for row in result]
