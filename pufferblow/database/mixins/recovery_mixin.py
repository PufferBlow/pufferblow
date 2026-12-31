"""Storing account recovery codes."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import delete, func, or_, select, update

from pufferblow.database.tables.account_email import (
    AccountEmails,
    AccountsAwaitingEmail,
)
from pufferblow.database.tables.account_recovery import AccountRecoveryCodes as Codes


class DatabaseRecoveryMixin:
    def replace_recovery_codes(
        self,
        user_id: str,
        code_hashes: list[str],
        *,
        kind: str,
        expires_at: datetime | None = None,
    ) -> None:
        """Make ``code_hashes`` the only codes of this ``kind`` a person has."""
        uid = uuid.UUID(str(user_id))
        with self.database_session() as session:
            session.execute(
                delete(Codes).where(Codes.user_id == uid, Codes.kind == kind)
            )
            session.add_all(
                Codes(code_hash=h, user_id=uid, kind=kind, expires_at=expires_at)
                for h in code_hashes
            )
            session.commit()

    def consume_recovery_code(
        self, user_id: str, code_hash: str, *, kinds: tuple[str, ...]
    ) -> str | None:
        """Mark a code used and return its kind, or ``None``. One statement, so a code works once."""
        now = datetime.now(UTC)
        with self.database_session() as session:
            kind = session.execute(
                update(Codes)
                .where(
                    Codes.code_hash == code_hash,
                    Codes.user_id == uuid.UUID(str(user_id)),
                    Codes.used_at.is_(None),
                    Codes.kind.in_(kinds),
                    or_(Codes.expires_at.is_(None), Codes.expires_at > now),
                )
                .values(used_at=now)
                .returning(Codes.kind)
            ).scalar_one_or_none()
            session.commit()
        return kind

    def delete_recovery_codes(
        self, user_id: str, *, kinds: tuple[str, ...] | None = None
    ) -> None:
        stmt = delete(Codes).where(Codes.user_id == uuid.UUID(str(user_id)))
        if kinds:
            stmt = stmt.where(Codes.kind.in_(kinds))
        with self.database_session() as session:
            session.execute(stmt)
            session.commit()

    def latest_recovery_code_time(self, user_id: str, kind: str) -> datetime | None:
        with self.database_session() as session:
            return session.execute(
                select(func.max(Codes.created_at)).where(
                    Codes.user_id == uuid.UUID(str(user_id)), Codes.kind == kind
                )
            ).scalar_one()

    def list_account_emails(self, user_id: str) -> list[AccountEmails]:
        with self.database_session() as session:
            rows = session.scalars(
                select(AccountEmails).where(
                    AccountEmails.user_id == uuid.UUID(str(user_id))
                )
            ).all()
            session.expunge_all()
        return list(rows)

    def set_pending_email(
        self, user_id: str, *, nonce: bytes, address: bytes, lookup: str
    ) -> None:
        """Replace the person's waiting address. ``IntegrityError`` if someone else has just taken it.

        Unverified claims on the address by others are dropped: the caller has checked that they are stale.
        """
        uid = uuid.UUID(str(user_id))
        with self.database_session() as session:
            since = session.scalar(
                select(AccountEmails.created_at).where(
                    AccountEmails.user_id == uid, AccountEmails.lookup == lookup
                )
            )
            session.execute(
                delete(AccountEmails).where(
                    AccountEmails.verified.is_(False),
                    or_(AccountEmails.user_id == uid, AccountEmails.lookup == lookup),
                )
            )
            session.add(
                AccountEmails(
                    user_id=uid,
                    verified=False,
                    nonce=nonce,
                    address=address,
                    lookup=lookup,
                    # Setting the same address again does not make the claim any newer.
                    created_at=since or datetime.now(UTC),
                )
            )
            session.commit()

    def verify_pending_email(self, user_id: str) -> None:
        """The waiting address becomes the verified one, and any wait on it for signing in ends."""
        uid = uuid.UUID(str(user_id))
        with self.database_session() as session:
            waiting = session.get(AccountEmails, (uid, False))
            if waiting is None:
                return
            session.execute(
                delete(AccountEmails).where(
                    AccountEmails.user_id == uid, AccountEmails.verified.is_(True)
                )
            )
            session.execute(
                update(AccountEmails)
                .where(AccountEmails.user_id == uid)
                .values(verified=True)
            )
            session.execute(
                delete(AccountsAwaitingEmail).where(
                    AccountsAwaitingEmail.user_id == uid
                )
            )
            session.commit()

    def find_account_email(self, lookup: str) -> AccountEmails | None:
        with self.database_session() as session:
            row = session.scalar(
                select(AccountEmails).where(AccountEmails.lookup == lookup)
            )
            session.expunge_all()
        return row

    def await_email_verification(self, user_id: str) -> None:
        with self.database_session() as session:
            session.merge(AccountsAwaitingEmail(user_id=uuid.UUID(str(user_id))))
            session.commit()

    def is_awaiting_email(self, user_id: str) -> bool:
        with self.database_session() as session:
            return (
                session.get(AccountsAwaitingEmail, uuid.UUID(str(user_id))) is not None
            )

    def count_recovery_codes(self, user_id: str) -> tuple[int, datetime | None]:
        """How many of a person's recovery codes are unused, and when the set was made."""
        with self.database_session() as session:
            left, made = session.execute(
                select(
                    func.count().filter(Codes.used_at.is_(None)),
                    func.min(Codes.created_at),
                ).where(
                    Codes.user_id == uuid.UUID(str(user_id)), Codes.kind == "recovery"
                )
            ).one()
        return int(left), made
