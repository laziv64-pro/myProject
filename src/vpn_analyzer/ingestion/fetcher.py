"""SSRF-resistant subscription downloader with DNS pinning and bounded reads."""
from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

import aiohttp

from vpn_analyzer.ingestion.subscription import MAX_SUBSCRIPTION_BYTES, decode_subscription

_HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class SubscriptionFetchError(ValueError):
    """Safe, non-secret-bearing subscription download failure."""


@dataclass(frozen=True, slots=True)
class FetchPolicy:
    allow_http: bool = False
    max_bytes: int = MAX_SUBSCRIPTION_BYTES
    total_timeout_seconds: float = 20.0
    connect_timeout_seconds: float = 5.0
    read_timeout_seconds: float = 10.0
    allowed_https_ports: tuple[int, ...] = (443,)
    allowed_http_ports: tuple[int, ...] = (80,)

    def __post_init__(self) -> None:
        if not 1 <= self.max_bytes <= MAX_SUBSCRIPTION_BYTES:
            raise ValueError("max_bytes must be between 1 and the global subscription limit")
        if min(self.total_timeout_seconds, self.connect_timeout_seconds, self.read_timeout_seconds) <= 0:
            raise ValueError("timeouts must be positive")


def validate_subscription_url(url: str, policy: FetchPolicy) -> tuple[str, int, str]:
    """Validate URL syntax and destination port before any network operation."""
    if not isinstance(url, str) or len(url) > 4096 or any(ord(c) < 33 for c in url):
        raise SubscriptionFetchError("invalid subscription URL")
    try:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        if scheme != "https" and not (scheme == "http" and policy.allow_http):
            raise SubscriptionFetchError("only HTTPS subscription URLs are allowed")
        if parts.username is not None or parts.password is not None or parts.fragment:
            raise SubscriptionFetchError("URL userinfo and fragments are not allowed")
        host = parts.hostname
        if not host or "%" in host or "\\" in host:
            raise SubscriptionFetchError("invalid URL host")
        port = parts.port or (443 if scheme == "https" else 80)
        allowed = policy.allowed_https_ports if scheme == "https" else policy.allowed_http_ports
        if port not in allowed:
            raise SubscriptionFetchError("subscription URL port is not allowed")
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            normalized = host.rstrip(".").encode("idna").decode("ascii").lower()
            if not normalized or len(normalized) > 253:
                raise SubscriptionFetchError("invalid URL hostname")
            labels = normalized.split(".")
            if any(not _HOST_LABEL.fullmatch(label) for label in labels):
                raise SubscriptionFetchError("invalid URL hostname")
            host = normalized
        else:
            if not _is_public_ip(address):
                raise SubscriptionFetchError("subscription URL resolves to a non-public address")
            host = address.compressed
        return scheme, port, host
    except SubscriptionFetchError:
        raise
    except (ValueError, UnicodeError):
        raise SubscriptionFetchError("malformed subscription URL") from None


def _is_public_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return bool(address.is_global and not (
        address.is_private or address.is_loopback or address.is_link_local
        or address.is_multicast or address.is_reserved or address.is_unspecified
    ))


class PublicOnlyResolver(aiohttp.abc.AbstractResolver):
    """Resolve once per connection and pin only globally routable addresses."""

    async def resolve(self, host: str, port: int = 0, family: int = socket.AF_UNSPEC):
        try:
            literal = ipaddress.ip_address(host)
        except ValueError:
            loop = asyncio.get_running_loop()
            records = await loop.getaddrinfo(
                host, port, family=family, type=socket.SOCK_STREAM,
                proto=socket.IPPROTO_TCP,
            )
            addresses = []
            seen = set()
            for record in records:
                ip = ipaddress.ip_address(record[4][0])
                if not _is_public_ip(ip):
                    raise SubscriptionFetchError("DNS returned a non-public address")
                value = ip.compressed
                if value not in seen:
                    seen.add(value)
                    addresses.append((value, socket.AF_INET6 if ip.version == 6 else socket.AF_INET))
            if not addresses:
                raise SubscriptionFetchError("subscription hostname has no usable address")
        else:
            if not _is_public_ip(literal):
                raise SubscriptionFetchError("subscription URL resolves to a non-public address")
            addresses = [(literal.compressed, socket.AF_INET6 if literal.version == 6 else socket.AF_INET)]

        return [
            {
                "hostname": host, "host": address, "port": port,
                "family": address_family, "proto": socket.IPPROTO_TCP,
                "flags": socket.AI_NUMERICHOST,
            }
            for address, address_family in addresses
        ]

    async def close(self) -> None:
        return None


async def fetch_subscription(url: str, policy: FetchPolicy | None = None) -> str:
    """Fetch and decode a subscription. Redirects and environment proxies are disabled."""
    policy = policy or FetchPolicy()
    scheme, port, host = validate_subscription_url(url, policy)
    parts = urlsplit(url)
    authority_host = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    authority = authority_host if port == default_port else f"{authority_host}:{port}"
    safe_url = f"{scheme}://{authority}{parts.path or '/'}"
    if parts.query:
        safe_url += f"?{parts.query}"

    timeout = aiohttp.ClientTimeout(
        total=policy.total_timeout_seconds,
        connect=policy.connect_timeout_seconds,
        sock_read=policy.read_timeout_seconds,
    )
    connector = aiohttp.TCPConnector(
        resolver=PublicOnlyResolver(), use_dns_cache=False, limit=1, ssl=True,
    )
    try:
        async with aiohttp.ClientSession(
            connector=connector, timeout=timeout, trust_env=False,
            auto_decompress=False,
            headers={"Accept-Encoding": "identity", "User-Agent": "vpn-analyzer/0.1"},
        ) as session:
            async with session.get(safe_url, allow_redirects=False) as response:
                if response.status != 200:
                    raise SubscriptionFetchError(f"subscription server returned HTTP {response.status}")
                if response.headers.get("Content-Encoding", "identity").lower() not in {"", "identity"}:
                    raise SubscriptionFetchError("compressed subscription responses are not accepted")
                if response.content_length is not None and response.content_length > policy.max_bytes:
                    raise SubscriptionFetchError("subscription exceeds maximum size")
                chunks = bytearray()
                async for chunk in response.content.iter_chunked(65536):
                    chunks.extend(chunk)
                    if len(chunks) > policy.max_bytes:
                        raise SubscriptionFetchError("subscription exceeds maximum size")
                try:
                    return decode_subscription(bytes(chunks))
                except ValueError as exc:
                    raise SubscriptionFetchError(str(exc)) from None
    except SubscriptionFetchError:
        raise
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
        raise SubscriptionFetchError("subscription download failed") from None
