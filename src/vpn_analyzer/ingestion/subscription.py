"""Decode plain-text or base64 subscription payloads with strict size limits."""

import base64
import binascii

MAX_SUBSCRIPTION_BYTES = 2 * 1024 * 1024


def decode_subscription(payload: bytes) -> str:
    if len(payload) > MAX_SUBSCRIPTION_BYTES:
        raise ValueError("subscription exceeds maximum size")
    try:
        text = payload.decode("utf-8-sig").strip()
        if "://" in text:
            return text
    except UnicodeDecodeError:
        pass
    compact = b"".join(payload.split())
    try:
        decoded = base64.b64decode(compact, validate=True)
        if len(decoded) > MAX_SUBSCRIPTION_BYTES:
            raise ValueError("decoded subscription exceeds maximum size")
        return decoded.decode("utf-8-sig")
    except (binascii.Error, UnicodeDecodeError):
        raise ValueError("subscription is neither UTF-8 text nor valid base64") from None


def parse_subscription(text: str) -> tuple[list[str], int]:
    accepted: list[str] = []
    skipped = 0
    for line in text.splitlines():
        candidate = line.strip()
        if not candidate:
            continue
        scheme = candidate.partition(":")[0].lower()
        if scheme in {"vless", "trojan", "hysteria2", "hy2"}:
            accepted.append(candidate)
        else:
            skipped += 1
    return accepted, skipped
