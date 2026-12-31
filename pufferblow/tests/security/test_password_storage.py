"""Passwords are stored as digests, including those that were stored encrypted before."""

from __future__ import annotations

import base64

import sqlalchemy as sa

from pufferblow.core.bootstrap import api_initializer
from pufferblow.core.security import password_digest
from pufferblow.core.security.encrypt import Encrypt
from pufferblow.database.schema import password_hashing

PASSWORD = "Pw-123456789"


def _db():
    return api_initializer.database_handler


def _user(name: str = "alice") -> str:
    user = api_initializer.user_manager.sign_up(username=name, password=PASSWORD)
    return str(user.user_id)


def _stored(user_id: str) -> str:
    return _db().get_user(user_id=user_id).password


def _store_encrypted(user_id: str) -> None:
    """Put the password back the way it used to be kept."""
    ciphertext, key = Encrypt().encrypt(PASSWORD)
    key.user_id, key.associated_to = user_id, "password"
    _db().save_keys(key)
    _db().update_user_password(user_id, base64.b64encode(ciphertext).decode("ascii"))


def _password_keys(user_id: str):
    return _db().get_keys_if_any(user_id=user_id, associated_to="password")


def test_a_new_password_is_stored_as_a_digest(client):
    user_id = _user()
    assert password_digest.is_digest(_stored(user_id))
    assert PASSWORD not in _stored(user_id)
    assert _password_keys(user_id) is None
    api_initializer.user_manager.update_user_password(user_id, "Other-123456789")
    assert api_initializer.user_manager.check_user_password(user_id, "Other-123456789")
    assert not api_initializer.user_manager.check_user_password(user_id, PASSWORD)


def test_the_migration_hashes_encrypted_passwords_and_drops_their_keys(client):
    user_id = _user()
    _store_encrypted(user_id)
    with _db().database_engine.begin() as connection:
        password_hashing.apply(connection)
        password_hashing.apply(connection)
    with _db().database_engine.connect() as connection:
        stored, keys = connection.execute(
            sa.text(
                "SELECT password, (SELECT COUNT(*) FROM keys WHERE associated_to = 'password') FROM users"
            )
        ).one()
    assert password_digest.verify_password(stored, PASSWORD) and keys == 0


def test_one_the_migration_missed_still_signs_in_and_is_hashed(client):
    user_id = _user()
    _store_encrypted(user_id)
    manager = api_initializer.user_manager
    assert not manager.check_user_password(user_id, "wrong-password-1")
    assert manager.check_user_password(user_id, PASSWORD)
    assert password_digest.is_digest(_stored(user_id))


def test_digests_from_before_the_cost_was_recorded_still_verify():
    salt = b"0123456789abcdef"
    digest = password_digest._derive(PASSWORD, salt, 2**13, 8, 1)
    old = (
        "scrypt$"
        + base64.b64encode(salt).decode()
        + "$"
        + base64.b64encode(digest).decode()
    )
    assert password_digest.verify_password(old, PASSWORD)
    assert not password_digest.verify_password(old, "wrong-password-1")


def test_someone_known_only_from_elsewhere_has_no_password(client):
    user = api_initializer.user_manager.sign_up(
        username="fedi_bob", password=PASSWORD, membership_status="remote"
    )
    assert _stored(str(user.user_id)) == ""
    assert not api_initializer.user_manager.check_user_password(
        str(user.user_id), PASSWORD
    )
