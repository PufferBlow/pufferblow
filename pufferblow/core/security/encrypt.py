"""Encryption of what the database keeps: AES-256-GCM, with a random key for each value.

This protects data at rest; the server holds the keys, so it is not end-to-end encryption.

Values written before GCM were AES-256-CBC and are still read. The two are told apart by the length of what is
stored as ``iv``: 12 bytes for a GCM nonce, 16 for a CBC initialisation vector.
"""

from __future__ import annotations

import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pufferblow.database.tables.keys import Keys

_NONCE_BYTES = 12


class Encrypt:
    """Encrypts and decrypts the values that have a row in ``keys``.

    Example:
        >>> ciphertext, key = Encrypt().encrypt("hello")
        >>> Encrypt().decrypt(ciphertext, key.key_value, key.iv)
        'hello'
    """

    def encrypt(self, data: str) -> tuple[bytes, Keys]:
        """Encrypt ``data`` under a new random key.

        Args:
            data (str): The text to encrypt.

        Returns:
            tuple[bytes, Keys]: The ciphertext, and an unsaved ``Keys`` row holding the key and nonce. The caller
            says what the row belongs to and saves it.
        """
        key = AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(_NONCE_BYTES)
        ciphertext = AESGCM(key).encrypt(nonce, data.encode("utf-8"), None)
        row = Keys(
            key_value=base64.b64encode(key).decode("ascii"),
            iv=base64.b64encode(nonce).decode("ascii"),
        )
        return ciphertext, row

    def decrypt(self, ciphertext: bytes, key: str, iv: str) -> str:
        """Decrypt a stored value, written by this code or by the CBC code before it.

        Args:
            ciphertext (bytes): The stored value.
            key (str): ``key_value`` of its ``Keys`` row (base64).
            iv (str): ``iv`` of its ``Keys`` row (base64).

        Returns:
            str: The text.

        Raises:
            ValueError: The key is not the one for this value, or the value was altered.
        """
        secret, nonce = base64.b64decode(key), base64.b64decode(iv)
        if len(nonce) != _NONCE_BYTES:
            return self._decrypt_cbc(ciphertext, secret, nonce)
        try:
            return AESGCM(secret).decrypt(nonce, ciphertext, None).decode("utf-8")
        except InvalidTag:
            raise ValueError("The stored value does not match its key") from None

    @staticmethod
    def _decrypt_cbc(ciphertext: bytes, key: bytes, iv: bytes) -> str:
        """Decrypt a value from before GCM.

        CBC cannot tell an altered value from a real one; only the padding is checked.

        Args:
            ciphertext (bytes): The stored value.
            key (bytes): The AES key.
            iv (bytes): The initialisation vector.

        Returns:
            str: The text.

        Raises:
            ValueError: The padding is wrong.
        """
        decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        unpadder = padding.PKCS7(128).unpadder()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
        return (unpadder.update(padded) + unpadder.finalize()).decode("utf-8")
