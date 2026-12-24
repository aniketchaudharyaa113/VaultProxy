"""Regression tests for Issue 9: IPv6 upstream URL handling in build_upstream_url."""

from __future__ import annotations

import pytest

from vaultproxy.config import build_upstream_url


@pytest.mark.parametrize(
    "base_url,endpoint,expected",
    [
        ("http://[::1]:8001/v1", "chat/completions", "http://[::1]:8001/v1/chat/completions"),
        ("http://[::1]:8001", "models", "http://[::1]:8001/v1/models"),
        ("http://[::1]/v1", "chat/completions", "http://[::1]/v1/chat/completions"),
        ("https://[2001:db8::1]", "responses", "https://[2001:db8::1]/v1/responses"),
        ("https://[2001:db8::1]:8443/custom", "messages", "https://[2001:db8::1]:8443/custom/messages"),
        ("http://127.0.0.1:8001", "chat/completions", "http://127.0.0.1:8001/v1/chat/completions"),
        ("http://127.0.0.1", "models", "http://127.0.0.1/v1/models"),
        ("https://api.openai.com:443/v1", "chat/completions", "https://api.openai.com:443/v1/chat/completions"),
        ("https://api.openai.com", "chat/completions", "https://api.openai.com/v1/chat/completions"),
    ],
)
def test_build_upstream_url_ipv6_ipv4_and_hostnames(
    base_url: str, endpoint: str, expected: str
) -> None:
    assert build_upstream_url(base_url, endpoint) == expected
