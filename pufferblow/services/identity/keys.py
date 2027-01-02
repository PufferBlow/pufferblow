"""Identity keys: the P-256 signing keys a person's devices use to sign calls and direct messages.

The instance only keeps public keys and hands them to whoever asks. It cannot sign for anyone, but it
*can* hand out a key that is not the person's (that is what a hostile instance would do), so the client
pins the first key it sees for each person and asks them to compare safety numbers; the key id here is
what both sides compute the same way.
"""

from __future__ import annotations

import base64
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

#: A person can have this many devices' keys at once.
MAX_KEYS_PER_USER = 10

_COORDINATE_BYTES = 32  # P-256


class InvalidIdentityKey(ValueError):
    """The key is not a usable P-256 public key. The message says what is wrong with it."""


def _b64url_decode(value: str) -> bytes:
    if not isinstance(value, str) or not value or len(value) > 64:
        raise InvalidIdentityKey("The key coordinates must be base64url text.")
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except Exception as exc:  # noqa: BLE001 - any decoding failure is the same problem
        raise InvalidIdentityKey("The key coordinates must be base64url text.") from exc


def validate_public_key(jwk: object) -> tuple[dict, str]:
    """Check a public key and return ``(canonical_jwk, key_id)``.

    The canonical form keeps only ``kty``, ``crv``, ``x`` and ``y`` (so two copies of one key always
    compare equal); the point must be on the curve.
    """
    if not isinstance(jwk, dict):
        raise InvalidIdentityKey("The public key must be a JWK object.")
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise InvalidIdentityKey("Only P-256 (EC) keys are supported.")
    if "d" in jwk:
        raise InvalidIdentityKey("That is a private key. Send only the public key.")
    x, y = _b64url_decode(jwk.get("x")), _b64url_decode(jwk.get("y"))
    if len(x) != _COORDINATE_BYTES or len(y) != _COORDINATE_BYTES:
        raise InvalidIdentityKey("The key coordinates are the wrong size for P-256.")
    try:
        ec.EllipticCurvePublicNumbers(
            int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()
        ).public_key()
    except ValueError as exc:
        raise InvalidIdentityKey("That point is not on the P-256 curve.") from exc
    canonical = {
        "kty": "EC",
        "crv": "P-256",
        "x": base64.urlsafe_b64encode(x).rstrip(b"=").decode(),
        "y": base64.urlsafe_b64encode(y).rstrip(b"=").decode(),
    }
    return canonical, key_id_of(x, y)


def key_id_of(x: bytes, y: bytes) -> str:
    """The first 32 hex characters of SHA-256 over ``x || y``. Clients compute the same."""
    return hashlib.sha256(x + y).hexdigest()[:32]


def _public_key(jwk: dict) -> ec.EllipticCurvePublicKey:
    return ec.EllipticCurvePublicNumbers(
        int.from_bytes(_b64url_decode(jwk["x"]), "big"),
        int.from_bytes(_b64url_decode(jwk["y"]), "big"),
        ec.SECP256R1(),
    ).public_key()


def validate_encryption_key(
    identity: dict, key_id: str, jwk: object, signature: object
) -> dict:
    """Check the key direct messages to a device are encrypted with: a P-256 key its identity key has signed.

    The apps check the signature themselves. Checking it here too keeps a broken one from being handed out.
    """
    canonical, _ = validate_public_key(jwk)
    statement = "\n".join(
        ["pufferblow-dm-device-v1", key_id, canonical["x"], canonical["y"]]
    )
    try:
        raw = base64.urlsafe_b64decode(
            str(signature) + "=" * (-len(str(signature)) % 4)
        )
        if len(raw) != 2 * _COORDINATE_BYTES:
            raise ValueError("wrong length")
        der = encode_dss_signature(
            int.from_bytes(raw[:_COORDINATE_BYTES], "big"),
            int.from_bytes(raw[_COORDINATE_BYTES:], "big"),
        )
        _public_key(identity).verify(der, statement.encode(), ec.ECDSA(hashes.SHA256()))
    except (ValueError, InvalidSignature) as exc:
        raise InvalidIdentityKey(
            "The encryption key is not signed by the identity key."
        ) from exc
    return canonical


def to_json(canonical: dict) -> str:
    return json.dumps(canonical, separators=(",", ":"), sort_keys=True)
