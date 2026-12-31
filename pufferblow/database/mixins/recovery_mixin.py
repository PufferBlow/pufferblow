"""Storing account recovery codes."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import delete, func, or_, select, update

from pufferblow.database.tables.account_email import AccountEmails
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
        uid = uuid.UUID(str(user_id))
        with self.database_session() as session:
            session.execute(
                delete(AccountEmails).where(
                    AccountEmails.user_id == uid, AccountEmails.verified.is_(False)
                )
            )
            session.add(
                AccountEmails(
                    user_id=uid,
                    verified=False,
                    nonce=nonce,
                    address=address,
                    lookup=lookup,
                )
            )
            session.commit()

    def verify_pending_email(self, user_id: str) -> None:
        """The waiting address becomes the verified one. ``IntegrityError`` if another account holds it."""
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
            session.commit()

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
