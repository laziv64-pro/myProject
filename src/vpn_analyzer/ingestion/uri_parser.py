"""Strict parser for supported subscription URI schemes.

Credentials are kept only in the in-memory domain object and must never be logged.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import parse_qsl, unquote, urlsplit

from vpn_analyzer.domain.models import Node, Protocol

SUPPORTED = {
    "vless": Protocol.VLESS,
    "trojan": Protocol.TROJAN,
    "hysteria2": Protocol.HYSTERIA2,
    "hy2": Protocol.HYSTERIA2,
}
_INVALID_HOST = re.compile(r"[\x00-\x20\x7f]")


class NodeParseError(ValueError):
    """Raised when a supported URI is malformed."""


def _normalize_host(host: str) -> str:
    if not host or _INVALID_HOST.search(host) or "%" in host:
        raise NodeParseError("invalid host")
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        try:
            normalized = host.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise NodeParseError("invalid host") from None
        if not normalized or len(normalized) > 253:
            raise NodeParseError("invalid host")
        labels = normalized.split(".")
        if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
               or not re.fullmatch(r"[a-z0-9-]+", label) for label in labels):
            raise NodeParseError("invalid host")
        return normalized


def parse_node_uri(value: str) -> Node:
    if not isinstance(value, str) or not value or _INVALID_HOST.search(value):
        raise NodeParseError("malformed node URI")
    try:
        parts = urlsplit(value.strip())
        protocol = SUPPORTED.get(parts.scheme.lower())
        if protocol is None:
            raise NodeParseError("unsupported scheme")
        if parts.password is not None:
            raise NodeParseError("password field is not supported")
        if parts.hostname is None or parts.port is None:
            raise NodeParseError("host and port are required")
        if not 1 <= parts.port <= 65535:
            raise NodeParseError("port out of range")
        host = _normalize_host(parts.hostname)
        credential = unquote(parts.username or "", errors="strict")
        if not credential or any(ord(ch) < 32 for ch in credential):
            raise NodeParseError("credential is required")
        pairs = parse_qsl(parts.query, keep_blank_values=True, strict_parsing=False)
        keys = [key for key, _ in pairs]
        if len(keys) != len(set(keys)):
            raise NodeParseError("duplicate query parameter")
        params = dict(pairs)
        name = unquote(parts.fragment, errors="strict") if parts.fragment else ""
        if any(ord(ch) < 32 for ch in name):
            raise NodeParseError("invalid node name")
        return Node(protocol, host, parts.port, credential, name, params)
    except NodeParseError:
        raise
    except (ValueError, UnicodeError):
        raise NodeParseError("malformed node URI") from None
