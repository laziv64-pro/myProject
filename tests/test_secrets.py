import pytest

from vpn_analyzer.security.secrets import SecretCipher, SecretEncryptionError


def test_secret_round_trip_and_randomized_ciphertext():
    cipher = SecretCipher(SecretCipher.generate_key())
    first = cipher.encrypt("trojan-password")
    second = cipher.encrypt("trojan-password")
    assert first != second
    assert cipher.decrypt_text(first) == "trojan-password"


def test_wrong_key_and_tampering_are_rejected():
    first = SecretCipher(SecretCipher.generate_key())
    second = SecretCipher(SecretCipher.generate_key())
    token = first.encrypt(b"api-token")
    with pytest.raises(SecretEncryptionError):
        second.decrypt(token)
    with pytest.raises(SecretEncryptionError):
        first.decrypt(token[:-2] + b"xx")


def test_empty_secret_is_rejected():
    cipher = SecretCipher(SecretCipher.generate_key())
    with pytest.raises(ValueError):
        cipher.encrypt("")
