"""Email addresses on accounts: proving one, and getting back in with it.

An address is optional unless the operator sets ``require_verification``, in which case a new account cannot sign in
until its address is verified. Accounts made before that have no address and are left as they are. Addresses are
encrypted with a key derived from the server's secret key file (see ``core/security/search_index.py``).
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import uuid
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy.exc import IntegrityError

from pufferblow.core.security.search_index import secret_key
from pufferblow.services.auth import account_recovery
from pufferblow.services.email import mailer
from pufferblow.services.email.mailer import Mail

_ADDRESS = re.compile(
    r"[^@\s<>,;:\"()\[\]\\]+@[^@\s<>,;:\"()\[\]\\]+\.[^@\s<>,;:\"()\[\]\\]+"
)
VERIFY_LIFETIME = timedelta(hours=24)
RESET_LIFETIME = timedelta(hours=1)
#: How soon another message of the same kind can be asked for.
RESEND_AFTER = timedelta(seconds=60)


def normalize(address: str | None) -> str | None:
    """The address as it is stored and compared, or ``None`` if it is not one."""
    text = (address or "").strip().casefold()
    return text if len(text) <= 254 and _ADDRESS.fullmatch(text) else None


def _subkey(purpose: str) -> bytes:
    return hmac.new(secret_key(), f"email {purpose}".encode(), hashlib.sha256).digest()


def _lookup(address: str) -> str:
    return hmac.new(_subkey("lookup"), address.encode(), hashlib.sha256).hexdigest()[
        :32
    ]


def addresses(database_handler, user_id: str) -> tuple[str | None, str | None]:
    """``(verified, pending)`` for a person."""
    found: dict[bool, str] = {}
    for row in database_handler.list_account_emails(str(user_id)):
        plain = AESGCM(_subkey("encryption")).decrypt(row.nonce, row.address, None)
        found[row.verified] = plain.decode()
    return found.get(True), found.get(False)


def _sent_recently(database_handler, user_id: str, kind: str) -> bool:
    made = database_handler.latest_recovery_code_time(str(user_id), kind)
    return made is not None and datetime.now(UTC) - made < RESEND_AFTER


def _code(database_handler, user_id: str, kind: str, lifetime: timedelta) -> str:
    return account_recovery.issue_code(
        database_handler, user_id, kind=kind, lifetime=lifetime
    )[0]


def _verification_mail(database_handler, user_id: str, username: str, to: str) -> Mail:
    code = _code(database_handler, user_id, "verify", VERIFY_LIFETIME)
    return Mail(
        to=to,
        subject="Verify your email address",
        body=f"Your verification code for the account {username!r} is:\n\n    {code}\n\n"
        "It works once, for 24 hours. If you did not ask for this, ignore this message.\n",
    )


def set_address(database_handler, user_id: str, username: str, address: str) -> Mail:
    """Record ``address`` (already normalized) as waiting, and return the message that proves it."""
    nonce = os.urandom(12)
    database_handler.set_pending_email(
        str(user_id),
        nonce=nonce,
        address=AESGCM(_subkey("encryption")).encrypt(nonce, address.encode(), None),
        lookup=_lookup(address),
    )
    return _verification_mail(database_handler, user_id, username, address)


def resend(database_handler, user_id: str, username: str) -> Mail | None:
    """The verification message again, unless nothing is waiting or one just went."""
    pending = addresses(database_handler, user_id)[1]
    if pending is None or _sent_recently(database_handler, user_id, "verify"):
        return None
    return _verification_mail(database_handler, user_id, username, pending)


def verify(database_handler, user_id: str, code: str) -> str:
    """``"verified"``, ``"bad_code"``, or ``"taken"`` when another account holds the address."""
    if not account_recovery.consume(database_handler, user_id, code, ("verify",)):
        return "bad_code"
    try:
        database_handler.verify_pending_email(str(uuid.UUID(str(user_id))))
    except IntegrityError:
        return "taken"
    # A reset code sent to the old address must not outlive it.
    database_handler.delete_recovery_codes(str(user_id), kinds=("mail",))
    return "verified"


def needs_verification(database_handler, config, user_id: str) -> bool:
    """Whether sign-in waits for the address to be verified. Never when no mail can be sent."""
    if not (config.EMAIL_REQUIRE_VERIFICATION and mailer.configured(config)):
        return False
    verified, pending = addresses(database_handler, user_id)
    return verified is None and pending is not None


def reset_mail(database_handler, user_id: str, username: str) -> Mail | None:
    """A password reset code for the verified address, if there is one."""
    verified = addresses(database_handler, user_id)[0]
    if verified is None or _sent_recently(database_handler, user_id, "mail"):
        return None
    code = _code(database_handler, user_id, "mail", RESET_LIFETIME)
    return Mail(
        to=verified,
        subject="Reset your password",
        body=f"Your password reset code for the account {username!r} is:\n\n    {code}\n\n"
        "It works once, for one hour. If you did not ask for this, ignore this message; your password is unchanged.\n",
    )


def recovered_mail(database_handler, user_id: str, username: str) -> Mail | None:
    """Tells the owner of the address that the password was just replaced."""
    verified = addresses(database_handler, user_id)[0]
    if verified is None:
        return None
    return Mail(
        to=verified,
        subject="Your password was changed",
        body=f"The password of the account {username!r} was just replaced with a recovery or reset code.\n\n"
        "If this was not you, tell the owner of the server.\n",
    )
