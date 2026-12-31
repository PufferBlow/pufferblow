"""Getting back into an account whose password is lost.

Accounts have no email address, so there are two ways. A person keeps **recovery codes**, given when they sign up.
If those are lost too, the server owner issues a **reset code** and hands it over (the operator can do the same from
the server's command line, which is how an owner gets back in). Either kind sets a new password once; only hashes of
codes are stored.
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from pufferblow.core.config.config_model import instance_id_of
from pufferblow.database.tables.notifications import Notifications

#: No I, L, O or U, which are misread. 16 characters are 80 bits: too many to guess, so a fast hash is enough.
_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_MISREAD = str.maketrans("OIL", "011")
CODE_COUNT = 10
RESET_CODE_LIFETIME = timedelta(hours=24)

#: Notification types, so a person sees that a reset code was made or used for them.
RESET_ISSUED = "password_reset_issued"
RESET_USED = "password_reset_used"


def _new_code() -> str:
    text = "".join(secrets.choice(_ALPHABET) for _ in range(16))
    return "-".join(text[i : i + 4] for i in range(0, 16, 4))


def _hash(code: str) -> str:
    """Hash of a code as typed: case, spaces, dashes and look-alike letters do not matter."""
    plain = "".join(c for c in code.upper() if c.isalnum()).translate(_MISREAD)
    return hashlib.sha256(plain.encode()).hexdigest()


def can_recover(user, config) -> bool:
    """Whether this is an account that signs in here with a password."""
    return bool(
        user is not None
        and user.password
        and user.membership_status not in ("deleted", "federated", "remote")
        and str(user.origin_server) == instance_id_of(config)
    )


def new_recovery_codes(database_handler, user_id: str) -> list[str]:
    """A fresh set of recovery codes. Any earlier set stops working."""
    codes = [_new_code() for _ in range(CODE_COUNT)]
    database_handler.replace_recovery_codes(
        str(user_id), [_hash(c) for c in codes], kind="recovery"
    )
    return codes


def _notify(database_handler, user_id: str, kind: str, actor_id: str | None) -> None:
    database_handler.create_notifications_bulk(
        [
            Notifications(
                notification_id=str(uuid.uuid4()),
                user_id=uuid.UUID(str(user_id)),
                type=kind,
                actor_user_id=uuid.UUID(str(actor_id)) if actor_id else None,
                created_at=datetime.now(UTC),
            )
        ]
    )


def issue_code(
    database_handler, user_id: str, *, kind: str, lifetime: timedelta
) -> tuple[str, datetime]:
    """A single code of this kind that runs out. It replaces any earlier one of the kind."""
    code = _new_code()
    expires_at = datetime.now(UTC) + lifetime
    database_handler.replace_recovery_codes(
        str(user_id), [_hash(code)], kind=kind, expires_at=expires_at
    )
    return code, expires_at


def consume(
    database_handler, user_id: str, code: str, kinds: tuple[str, ...]
) -> str | None:
    """Use up a code of one of ``kinds`` and return which it was, or ``None``."""
    return database_handler.consume_recovery_code(
        str(user_id), _hash(code), kinds=kinds
    )


def issue_reset_code(
    database_handler, user_id: str, *, issued_by: str | None = None
) -> tuple[str, datetime]:
    """A one-time code that lets this person set a new password within a day. It replaces any earlier one."""
    code, expires_at = issue_code(
        database_handler, user_id, kind="reset", lifetime=RESET_CODE_LIFETIME
    )
    _notify(database_handler, user_id, RESET_ISSUED, issued_by)
    return code, expires_at


@dataclass
class Recovered:
    kind: str
    #: Set after a reset code: the old recovery codes were lost, so a new set replaces them.
    recovery_codes: list[str] | None
    codes_left: int


def recover(
    user_manager, user_id: str, code: str, new_password: str
) -> Recovered | None:
    """Set a new password with a code and sign every device out. ``None`` if the code is not good."""
    database = user_manager.database_handler
    # Kept by the person, issued by the owner, or sent to their address.
    kind = consume(database, user_id, code, ("recovery", "reset", "mail"))
    if kind is None:
        return None
    user_manager.update_user_password(user_id=str(user_id), new_password=new_password)
    database.delete_user_refresh_tokens(str(user_id))
    for session in database.list_active_decentralized_node_sessions(str(user_id)):
        database.revoke_decentralized_node_session(str(session.session_id))
    codes = None
    if kind == "reset":
        codes = new_recovery_codes(database, user_id)
        _notify(database, user_id, RESET_USED, None)
    left, _ = database.count_recovery_codes(str(user_id))
    return Recovered(kind=kind, recovery_codes=codes, codes_left=left)
