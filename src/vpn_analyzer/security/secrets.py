"""Authenticated encryption for subscription URLs and node credentials."""
from __future__ import annotations

import base64
import os

from cryptography.fernet import Fernet, InvalidToken


class SecretEncryptionError(ValueError):
    """Raised when ciphertext cannot be authenticated or decrypted."""


class SecretCipher:
    """Fernet-based authenticated encryption.

    Keep the key outside SQLite and source control. A Fernet key is a URL-safe
    base64 encoding of 32 random bytes. Losing it makes stored secrets unrecoverable.
    """

    def __init__(self, key: str | bytes) -> None:
        raw = key.encode("ascii") if isinstance(key, str) else key
        try:
            decoded = base64.urlsafe_b64decode(raw)
            if len(decoded) != 32:
                raise ValueError
            self._fernet = Fernet(raw)
        except (ValueError, TypeError):
            raise ValueError("invalid encryption key; generate one with vpn-analyzer keygen") from None

    @staticmethod
    def generate_key() -> str:
        return Fernet.generate_key().decode("ascii")

    @classmethod
    def from_environment(cls, variable: str = "VPN_ANALYZER_ENCRYPTION_KEY") -> "SecretCipher":
        key = os.environ.get(variable)
        if not key:
            raise RuntimeError(f"{variable} is required; generate it with vpn-analyzer keygen")
        return cls(key)

    def encrypt(self, plaintext: str | bytes) -> bytes:
        value = plaintext.encode("utf-8") if isinstance(plaintext, str) else plaintext
        if not value:
            raise ValueError("refusing to encrypt an empty secret")
        return self._fernet.encrypt(value)

    def decrypt(self, ciphertext: bytes) -> bytes:
        try:
            return self._fernet.decrypt(ciphertext)
        except (InvalidToken, TypeError):
            raise SecretEncryptionError("secret authentication failed") from None

    def decrypt_text(self, ciphertext: bytes) -> str:
        try:
            return self.decrypt(ciphertext).decode("utf-8")
        except UnicodeDecodeError:
            raise SecretEncryptionError("decrypted secret is not valid UTF-8") from None
