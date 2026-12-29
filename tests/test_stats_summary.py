"""Tests for Task 3.4: local counts-only masked stats view and export (zero raw values)."""

from __future__ import annotations

import json
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from vaultproxy.cli import main
from vaultproxy.config import settings
from vaultproxy.server import app
from vaultproxy.stats import reset as reset_stats


def test_stats_endpoint_tracks_counts_only_and_enforces_auth() -> None:
    reset_stats()
    fake_pan = "ABCPB1234F"
    fake_email = "alice@example.com"
    client = TestClient(app)

    async def _mock_send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(
                {"choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}}]}
            ).encode("utf-8"),
        )

    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_AUTH_TOKEN", ""),
        patch("httpx.AsyncClient.send", side_effect=_mock_send),
    ):
        resp = client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "messages": [{"role": "user", "content": f"PAN {fake_pan}, email {fake_email}"}],
            },
        )
        assert resp.status_code == 200
        stats_resp = client.get("/stats")
        assert stats_resp.status_code == 200
        body = stats_resp.text
        assert fake_pan not in body
        assert fake_email not in body
        data = stats_resp.json()
        assert data["total_requests"] == 1
        assert data["counts_by_type"]["PAN"] == 1
        assert data["counts_by_type"]["EMAIL"] == 1
        assert data["total_masked"] == 2

    with patch.object(settings, "VAULT_AUTH_TOKEN", "prod_tok_" + "12345678901234567890"):
        assert client.get("/stats").status_code == 401


def test_cli_stats_summary_and_export_contain_no_raw_values(tmp_path, capsys) -> None:
    reset_stats()
    fake_pan = "ABCPB1234F"
    fake_key = "sk-" + "proj-" + "a1b2c3d4e5f6g7h8i9j0k1l2m3"
    sample = tmp_path / "sample.txt"
    sample.write_text(f"PAN {fake_pan} and key {fake_key}\n", encoding="utf-8")
    export_path = tmp_path / "summary.json"

    rc = main(["stats", "--file", str(sample), "--export", str(export_path), "--json"])
    out = capsys.readouterr().out
    assert rc == 0
    assert fake_pan not in out
    assert fake_key not in out
    data = json.loads(out)
    assert data["counts_by_type"]["PAN"] == 1
    assert data["counts_by_type"]["SECRET"] == 1

    exported = export_path.read_text(encoding="utf-8")
    assert fake_pan not in exported
    assert fake_key not in exported
    assert json.loads(exported)["total_masked"] == 2
