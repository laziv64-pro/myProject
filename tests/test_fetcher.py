import asyncio
import socket

import pytest

from vpn_analyzer.ingestion.fetcher import (
    FetchPolicy, PublicOnlyResolver, SubscriptionFetchError, _is_public_ip,
    validate_subscription_url,
)


def test_https_url_is_accepted_and_hostname_normalized():
    assert validate_subscription_url("https://EXAMPLE.COM./feed?token=abc", FetchPolicy()) == (
        "https", 443, "example.com"
    )


@pytest.mark.parametrize("url", [
    "http://example.com/feed",
    "https://127.0.0.1/feed",
    "https://10.0.0.1/feed",
    "https://169.254.169.254/latest/meta-data/",
    "https://[::1]/feed",
    "https://user:pass@example.com/feed",
    "https://example.com:8443/feed",
    "https://example.com\\@127.0.0.1/feed",
    "https://bad_host.example/feed",
    "file:///etc/passwd",
    "https://example.com/feed#fragment",
])
def test_unsafe_url_is_rejected(url):
    with pytest.raises(SubscriptionFetchError):
        validate_subscription_url(url, FetchPolicy())


def test_http_requires_explicit_opt_in():
    assert validate_subscription_url(
        "http://example.com/feed", FetchPolicy(allow_http=True)
    ) == ("http", 80, "example.com")


def test_public_ip_policy():
    import ipaddress
    assert _is_public_ip(ipaddress.ip_address("1.1.1.1"))
    assert not _is_public_ip(ipaddress.ip_address("192.168.1.1"))
    assert not _is_public_ip(ipaddress.ip_address("::ffff:127.0.0.1"))


def test_resolver_rejects_private_dns_answer(monkeypatch):
    async def fake_getaddrinfo(*args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", 443))]

    class FakeLoop:
        async def getaddrinfo(self, *args, **kwargs):
            return await fake_getaddrinfo(*args, **kwargs)

    monkeypatch.setattr(asyncio, "get_running_loop", lambda: FakeLoop())

    async def run():
        with pytest.raises(SubscriptionFetchError):
            await PublicOnlyResolver().resolve("rebind.example", 443)

    asyncio.run(run())
