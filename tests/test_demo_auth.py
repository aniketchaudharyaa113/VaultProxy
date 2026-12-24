"""Hardening tests for Issue 11: demo API routes require VAULT_AUTH_TOKEN when configured."""

from __future__ import annotations

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from vaultproxy.config import settings
from vaultproxy.server import app

DEMO_TOKEN = "demo_secret_token_for_testing_1234567890"


@pytest.mark.parametrize(
    "method,path,body",
    [
        ("GET", "/demo/status", None),
        ("GET", "/demo/last", None),
        ("GET", "/demo/benchmark", None),
        ("GET", "/demo/vision-samples", None),
        ("GET", "/demo/vision-samples/01_sample_bank_statement.png", None),
        ("POST", "/demo/simulate", {"mode": "reset"}),
        ("POST", "/demo/analyze", {"text": "hello", "use_gemma": False}),
        ("POST", "/demo/run", {"text": "hello", "use_gemma": False, "proxy": True}),
        ("POST", "/demo/stream-trace", {"text": "hello"}),
        ("POST", "/demo/vision-run", {"image_data_uri": "data:image/png;base64,aGVsbG8="}),
    ],
)
def test_demo_data_routes_require_auth_when_token_configured(
    method: str, path: str, body: dict[str, object] | None
) -> None:
    client = TestClient(app)
    with (
        patch.object(settings, "DEMO_MODE", True),
        patch.object(settings, "VAULT_PROFILE", "development"),
        patch.object(settings, "VAULT_AUTH_TOKEN", DEMO_TOKEN),
    ):
        resp_no_auth = client.request(method, path, json=body)
        assert resp_no_auth.status_code == 401, (
            f"{method} {path} returned {resp_no_auth.status_code} without auth token"
        )
        resp_wrong = client.request(
            method, path, json=body, headers={"Authorization": "Bearer wrong"}
        )
        assert resp_wrong.status_code == 401


def test_demo_html_and_authorized_api_work_with_token_configured() -> None:
    client = TestClient(app)
    headers = {"Authorization": f"Bearer {DEMO_TOKEN}"}
    with (
        patch.object(settings, "DEMO_MODE", True),
        patch.object(settings, "VAULT_PROFILE", "development"),
        patch.object(settings, "VAULT_AUTH_TOKEN", DEMO_TOKEN),
    ):
        # HTML shell loads without header so browser UI can prompt for token
        assert client.get("/demo").status_code == 200
        assert client.get("/demo/vision").status_code == 200
        # Authorized API calls succeed
        assert client.get("/demo/status", headers=headers).status_code == 200
        assert client.get("/demo/last", headers=headers).status_code == 200
        assert client.get("/demo/vision-samples", headers=headers).status_code == 200
        assert (
            client.post(
                "/demo/analyze",
                json={"text": "PAN ABCPB1234F", "use_gemma": False},
                headers=headers,
            ).status_code
            == 200
        )
