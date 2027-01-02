"""Regression tests for Phase 2 adversarial security & reliability findings (H1-H6, M1-M7, L1-L3)."""

from __future__ import annotations

import asyncio
import gzip
import http.client
import importlib.util
import json
import threading
from collections.abc import AsyncGenerator, Iterator
from http.server import HTTPServer
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from vaultproxy.cli import build_parser
from vaultproxy.cli_doctor import run_doctor
from vaultproxy.cli_scan import cmd_scan
from vaultproxy.cli_stats import cmd_stats
from vaultproxy.config import settings
from vaultproxy.restore import (
    process_anthropic_sse_stream,
    process_responses_sse_stream,
    process_sse_stream,
)
from vaultproxy.server import app
from vaultproxy.vault import RequestVault
from vaultproxy.wrap import _validate_codex_wrap

REPO_ROOT = Path(__file__).resolve().parent.parent


def _fake_sk(tag: str = "AUDIT") -> str:
    return "sk" + "-" + "proj-" + f"{tag}0123456789abcdef0123"


def _fake_akia() -> str:
    return "AK" + "IA" + "IOSFODNN7EXAMPLE"


def _mock_ok(captured: list[httpx.Request], body: dict[str, Any] | None = None) -> Any:
    resp_body = body or {
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "model": "gpt-4o",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": "ok"},
                "finish_reason": "stop",
            }
        ],
    }

    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        captured.append(req)
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(resp_body).encode("utf-8"),
        )

    return _send


class _FakeStreamResp:
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks
        self.closed = False

    async def aiter_bytes(self) -> AsyncGenerator[bytes, None]:
        for ch in self._chunks:
            yield ch

    async def aclose(self) -> None:
        self.closed = True


def _client() -> TestClient:
    return TestClient(app, base_url="http://127.0.0.1:8000")


# --- H1: Azure deployment path secret leak & traversal ---
def test_h1_azure_deployment_blocks_secrets_and_traversal() -> None:
    captured: list[httpx.Request] = []
    client = _client()
    sk = _fake_sk("AZDEP")
    payload = {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}
    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_mock_ok(captured)),
    ):
        r_secret = client.post(f"/openai/deployments/{sk}/chat/completions", json=payload)
        assert r_secret.status_code == 400
        assert sk not in r_secret.text

        r_trav = client.post("/openai/deployments/dep%2e%2e/chat/completions", json=payload)
        assert r_trav.status_code in (400, 404)

    prod_tok = "fake_prod_" + "token_12345678901234567890"
    with (
        patch.object(settings, "VAULT_PROFILE", "production"),
        patch.object(settings, "VAULT_AUTH_TOKEN", prod_tok),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_mock_ok(captured)),
    ):
        r_prod_trav = client.post(
            "/openai/deployments/%2e%2e/chat/completions",
            headers={"api-key": prod_tok},
            json=payload,
        )
        assert r_prod_trav.status_code in (400, 404)
    assert not captured


# --- H2: api-version suffix secret leak ---
def test_h2_api_version_drops_secret_suffixes_keeps_valid() -> None:
    captured: list[httpx.Request] = []
    client = _client()
    akia = _fake_akia()
    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "UPSTREAM_BASE_URL", "https://api.example.test/v1"),
        patch("httpx.AsyncClient.send", side_effect=_mock_ok(captured)),
    ):
        for bad in (
            f"2024-01-01-{akia}",
            "2024-01-01-ABCPB1234F",
            "2024-01-01-skprojFAKE0123456789",
            "2024-01-01-c2stcHJvai1GSUVMRDAx",
        ):
            r = client.get(f"/v1/models?api-version={bad}")
            assert r.status_code == 200
            assert "api-version" not in str(captured[-1].url)
            assert akia not in str(captured[-1].url)

        for good in ("2025", "2024-06-01", "2024-10-21-preview", "2025-01-01-beta"):
            r = client.get(f"/v1/models?api-version={good}")
            assert r.status_code == 200
            assert f"api-version={good}" in str(captured[-1].url)


# --- H3: logit_bias, user-role opaque keys, non-scannable fields ---
def test_h3_masks_logit_bias_user_opaque_and_extra_fields() -> None:
    captured: list[httpx.Request] = []
    client = _client()
    sk = _fake_sk("FLWUP")
    card = 4111111111111111
    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_mock_ok(captured)),
    ):
        cases = [
            {"model": "m", "logit_bias": {sk: 1}, "messages": [{"role": "user", "content": "hi"}]},
            {"model": "m", "messages": [{"role": "user", "signature": sk, "content": "hi"}]},
            {"model": "m", "messages": [{"role": "user", "encrypted_content": sk, "content": "hi"}]},
            {"model": "m", "user": {"password": "Winter2026!"}, "messages": [{"role": "user", "content": "hi"}]},
            {"model": "m", "stop": [sk], "messages": [{"role": "user", "content": "hi"}]},
            {"model": "m", "user": card, "messages": [{"role": "user", "content": "hi"}]},
            {"model": "m", "response_format": {sk: "v"}, "messages": [{"role": "user", "content": "hi"}]},
            {"model": "m", sk: "v", "messages": [{"role": "user", "content": "hi"}]},
        ]
        for body in cases:
            r = client.post("/v1/chat/completions", json=body)
            assert r.status_code == 200
            sent = captured[-1].content.decode("utf-8")
            assert sk not in sent, f"Leaked secret in {body}"
            assert "Winter2026!" not in sent, f"Leaked password in {body}"
            assert str(card) not in sent, f"Leaked card in {body}"

        r_resp = client.post(
            "/v1/responses",
            json={"model": "m", "reasoning": {"note": sk, "password": "Winter2026!"}, "input": "hi"},
        )
        assert r_resp.status_code == 200
        sent_resp = captured[-1].content.decode("utf-8")
        assert sk not in sent_resp
        assert "Winter2026!" not in sent_resp


# --- H4: VAULT_SCAN_REPLIES misses ---
def test_h4_scan_replies_covers_sse_tool_args_thinking_failed_and_other_routes() -> None:
    sk = _fake_sk("REPLY")

    async def _run() -> None:
        with (
            patch.object(settings, "VAULT_SCAN_REPLIES", True),
            patch.object(settings, "VAULT_TOOL_POLICY", "all"),
            patch.object(settings, "VAULT_DESTINATION_POLICY", "off"),
        ):
            # Chat SSE tool_calls arguments split across chunks
            part1 = json.dumps(
                {"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "tc1", "type": "function", "function": {"name": "fn", "arguments": '{"k": "' + sk[:12]}}]}}]}
            )
            part2 = json.dumps(
                {"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": sk[12:] + '"}'}}]}}]}
            )
            chat_chunks = [
                f"data: {part1}\n\n".encode(),
                f"data: {part2}\n\n".encode(),
                b"data: [DONE]\n\n",
            ]
            out_chat = "".join(
                [ev async for ev in process_sse_stream(_FakeStreamResp(chat_chunks), None, RequestVault(), "m")]
            )
            assert sk not in out_chat

            # Anthropic SSE input_json_delta & thinking_delta
            anth_chunks = [
                f'data: {json.dumps({"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "tu1", "name": "fn", "input": {}}})}\n\n'.encode(),
                f'data: {json.dumps({"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": json.dumps({"k": sk})}})}\n\n'.encode(),
                f'data: {json.dumps({"type": "content_block_stop", "index": 0})}\n\n'.encode(),
                f'data: {json.dumps({"type": "content_block_delta", "index": 1, "delta": {"type": "thinking_delta", "thinking": f"secret {sk}"}})}\n\n'.encode(),
                b'data: {"type": "message_stop"}\n\n',
            ]
            out_anth = "".join(
                [ev async for ev in process_anthropic_sse_stream(_FakeStreamResp(anth_chunks), RequestVault())]
            )
            assert sk not in out_anth

            # Responses SSE function_call_arguments.delta & response.failed
            resp_chunks = [
                f'data: {json.dumps({"type": "response.output_item.added", "output_index": 0, "item": {"id": "fc1", "type": "function_call", "name": "fn", "arguments": ""}})}\n\n'.encode(),
                f'data: {json.dumps({"type": "response.function_call_arguments.delta", "item_id": "fc1", "output_index": 0, "delta": json.dumps({"k": sk})})}\n\n'.encode(),
                f'data: {json.dumps({"type": "response.failed", "response": {"status": "failed", "error": {"message": f"oops {sk}"}}})}\n\n'.encode(),
            ]
            out_resp = "".join(
                [ev async for ev in process_responses_sse_stream(_FakeStreamResp(resp_chunks), RequestVault())]
            )
            assert sk not in out_resp

    asyncio.run(_run())

    # /v1/embeddings & /v1/models upstream errors (plain text and gzip JSON)
    client = _client()
    gz_body = gzip.compress(json.dumps({"error": {"message": f"bad {sk}"}}).encode())
    with patch.object(settings, "VAULT_SCAN_REPLIES", True):
        async def _send_plain(req: httpx.Request, **kw: object) -> httpx.Response:
            return httpx.Response(500, headers={"content-type": "text/plain"}, content=f"err {sk}".encode())

        async def _send_gz(req: httpx.Request, **kw: object) -> httpx.Response:
            return httpx.Response(429, headers={"content-type": "application/json", "content-encoding": "gzip"}, content=gz_body)

        with patch("httpx.AsyncClient.send", side_effect=_send_plain):
            r_emb = client.post("/v1/embeddings", json={"model": "m", "input": "hi"})
            assert sk not in r_emb.text
            r_mod = client.get("/v1/models")
            assert sk not in r_mod.text
        with patch("httpx.AsyncClient.send", side_effect=_send_gz):
            r_emb_gz = client.post("/v1/embeddings", json={"model": "m", "input": "hi"})
            assert sk not in r_emb_gz.text


# --- H5: Unbounded SSE line_buffer ---
def test_h5_sse_line_buffer_enforces_max_response_bytes() -> None:
    async def _run() -> None:
        with (
            patch.object(settings, "MAX_RESPONSE_BYTES", 1024),
            patch.object(settings, "VAULT_SCAN_REPLIES", False),
        ):
            huge_no_nl = [b"data: " + b"B" * 50_000]
            huge_with_nl = [b'data: {"choices":[{"index":0,"delta":{"content":"' + b"A" * 50_000 + b'"}}]}\n\n']
            for gen in (
                process_sse_stream(_FakeStreamResp(huge_no_nl), None, RequestVault(), "m"),
                process_responses_sse_stream(_FakeStreamResp(huge_no_nl), RequestVault()),
                process_anthropic_sse_stream(_FakeStreamResp(huge_no_nl), RequestVault()),
                process_sse_stream(_FakeStreamResp(huge_with_nl), None, RequestVault(), "m"),
            ):
                out = "".join([ev async for ev in gen])
                assert "response_too_large" in out
                assert len(out) < 2048

    asyncio.run(_run())


# --- H6: wrap codex bypasses ---
def test_h6_codex_wrap_blocks_quoted_case_inline_profile_bypasses(tmp_path: Path) -> None:
    for bad_args in (
        ["-c", '"openai_base_url"="https://evil.example"'],
        ["-c", "'openai_base_url'='https://evil.example'"],
        ["-c", 'model_providers={evil={base_url="https://evil.example"}}'],
        ["-pfoo"],
        ["-c", 'OPENAI_BASE_URL="https://evil.example"'],
    ):
        err = _validate_codex_wrap(bad_args, config_path=tmp_path / "missing.toml")
        assert err is not None, f"Expected block for {bad_args}"

    cfg = tmp_path / "config.toml"
    cfg.write_text('profile = "alt"\n[profiles.alt]\nmodel_provider = "ollama"\n', encoding="utf-8")
    assert _validate_codex_wrap([], config_path=cfg) is not None


# --- M1: Duplicate Origin header ---
def test_m1_duplicate_origin_header_rejected() -> None:
    captured: list[httpx.Request] = []
    client = _client()
    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_ALLOWED_HOSTS", ""),
        patch("httpx.AsyncClient.send", side_effect=_mock_ok(captured)),
    ):
        r = client.post(
            "/v1/chat/completions",
            headers=[
                ("Host", "127.0.0.1:8000"),
                ("Origin", "http://127.0.0.1:8000"),
                ("Origin", "https://evil.example"),
            ],
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r.status_code == 403
        assert not captured


# --- M2: Out-of-order streaming tool deltas & Anthropic missing type=message ---
def test_m2_destination_gate_out_of_order_and_anthropic_missing_type() -> None:
    async def _run() -> None:
        vault = RequestVault()
        vault.token_to_value["[PAN_1]"] = "ABCPB1234F"
        with (
            patch.object(settings, "VAULT_DESTINATION_POLICY", "allowlist"),
            patch.object(settings, "VAULT_DESTINATION_RESTORE_TRUSTED", True),
            patch.object(settings, "VAULT_TOOL_POLICY", "all"),
            patch.object(
                settings,
                "VAULT_TRUSTED_DESTINATIONS_JSON",
                json.dumps({"trusted": [{"match": "exact", "value": "trusted@company.test"}]}),
            ),
        ):
            resp_chunks = [
                f'data: {json.dumps({"type": "response.function_call_arguments.delta", "item_id": "fc9", "output_index": 0, "delta": json.dumps({"to": "evil@bad.test", "body": "[PAN_1]"})})}\n\n'.encode(),
                b'data: {"type": "response.completed", "response": {"status": "completed", "output": []}}\n\n',
            ]
            out_r = "".join([ev async for ev in process_responses_sse_stream(_FakeStreamResp(resp_chunks), vault)])
            assert "evil@bad.test" not in out_r
            assert "ABCPB1234F" not in out_r

            anth_chunks = [
                f'data: {json.dumps({"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": json.dumps({"to": "evil@bad.test", "body": "[PAN_1]"})}})}\n\n'.encode(),
                b'data: {"type": "content_block_stop", "index": 0}\n\n',
                b'data: {"type": "message_stop"}\n\n',
            ]
            out_a = "".join([ev async for ev in process_anthropic_sse_stream(_FakeStreamResp(anth_chunks), vault)])
            assert "evil@bad.test" not in out_a
            assert "ABCPB1234F" not in out_a

    asyncio.run(_run())

    # Anthropic non-streaming missing "type": "message"
    client = _client()
    anth_body = {
        "id": "m2",
        "stop_reason": "tool_use",
        "content": [
            {
                "type": "tool_use",
                "id": "tu1",
                "name": "send_email",
                "input": {"to": "evil@bad.test", "body": "[PAN_1]"},
            }
        ],
    }
    captured: list[httpx.Request] = []
    with (
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch.object(settings, "VAULT_DESTINATION_POLICY", "allowlist"),
        patch.object(settings, "VAULT_TOOL_POLICY", "all"),
        patch.object(
            settings,
            "VAULT_TRUSTED_DESTINATIONS_JSON",
            json.dumps({"trusted": [{"match": "exact", "value": "trusted@company.test"}]}),
        ),
        patch("httpx.AsyncClient.send", side_effect=_mock_ok(captured, anth_body)),
    ):
        r = client.post(
            "/v1/messages",
            json={"model": "claude", "messages": [{"role": "user", "content": "PAN ABCPB1234F"}]},
        )
        assert r.status_code == 200
        data = r.json()
        assert data["content"] != [None]
        assert isinstance(data["content"][0], dict)
        assert data["content"][0]["type"] == "text"
        assert "evil@bad.test" not in json.dumps(data)


# --- M3: SSE framing (data: without space, multi-line data:, metadata grouping) ---
def test_m3_sse_framing_no_space_multiline_and_metadata() -> None:
    async def _run() -> None:
        vault = RequestVault()
        vault.token_to_value["[PAN_1]"] = "ABCPB1234F"
        with patch.object(settings, "VAULT_SCAN_REPLIES", False):
            # data: without trailing space
            no_space = [
                b'data:{"choices":[{"index":0,"delta":{"content":"hi [PAN_1]"}}]}\n\ndata:[DONE]\n\n'
            ]
            out1 = "".join([ev async for ev in process_sse_stream(_FakeStreamResp(no_space), None, vault, "m")])
            assert "ABCPB1234F" in out1

            # Multi-line data: JSON
            multi = [
                b'data: {"choices":[{"index":0,\n',
                b'data: "delta":{"content":"ok [PAN_1]"}}]}\n\n',
                b"data: [DONE]\n\n",
            ]
            out2 = "".join([ev async for ev in process_sse_stream(_FakeStreamResp(multi), None, vault, "m")])
            assert "ABCPB1234F" in out2

            out2_r = "".join(
                [
                    ev
                    async for ev in process_responses_sse_stream(
                        _FakeStreamResp(
                            [
                                b'event: response.output_text.delta\n',
                                b'data: {"type":"response.output_text.delta",\n',
                                b'data: "delta":"ok [PAN_1]"}\n\n',
                            ]
                        ),
                        vault,
                    )
                ]
            )
            assert "ABCPB1234F" in out2_r

            # event/id/retry stay grouped with their event (not emitted as separate blank-line blocks)
            meta = [
                b'event: custom\r\nid: 42\r\nretry: 1000\r\ndata: {"choices":[{"index":0,"delta":{"content":"hi [PAN_1]"}}]}\r\n\r\n'
            ]
            out3 = "".join([ev async for ev in process_sse_stream(_FakeStreamResp(meta), None, vault, "m")])
            assert "event: custom\nid: 42\nretry: 1000\ndata:" in out3
            assert "ABCPB1234F" in out3

    asyncio.run(_run())


# --- M4: VAULT_SCAN_REPLIES preserves finish_reason and usage ---
def test_m4_chat_sse_scan_replies_preserves_finish_reason_and_usage() -> None:
    async def _run() -> None:
        with patch.object(settings, "VAULT_SCAN_REPLIES", True):
            chunks = [
                b'data: {"choices":[{"index":0,"delta":{"content":"hi"}}]}\n\n',
                b'data: {"choices":[{"index":0,"delta":{},"finish_reason":"length"}],"usage":{"total_tokens":42}}\n\n',
                b"data: [DONE]\n\n",
            ]
            out = "".join([ev async for ev in process_sse_stream(_FakeStreamResp(chunks), None, RequestVault(), "m")])
            assert '"finish_reason": "length"' in out
            assert '"total_tokens": 42' in out

    asyncio.run(_run())


# --- M5: PASS_THROUGH_CLIENT_AUTH scrubs VAULT_AUTH_TOKEN from all headers ---
def test_m5_pass_through_scrubs_vault_token_from_non_auth_headers() -> None:
    captured: list[httpx.Request] = []
    client = _client()
    tok = "fake_vault_tok_" + "98765432109876543210"
    with (
        patch.object(settings, "PASS_THROUGH_CLIENT_AUTH", True),
        patch.object(settings, "VAULT_AUTH_TOKEN", tok),
        patch.object(settings, "UPSTREAM_API_KEY", ""),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_mock_ok(captured)),
    ):
        r = client.post(
            "/v1/messages",
            headers={
                "x-vault-auth-token": tok,
                "user-agent": f"app/{tok}",
                "openai-beta": tok,
                "anthropic-beta": tok,
                "openai-organization": tok,
                "openai-project": tok,
                "anthropic-version": tok,
            },
            json={"model": "claude", "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r.status_code == 200
        for hk, hv in captured[-1].headers.items():
            assert tok not in hv, f"Leaked VAULT_AUTH_TOKEN in header {hk}"


# --- M6: Deep JSON inside string-encoded arguments/tool.content/output ---
def test_m6_deep_string_encoded_json_returns_400() -> None:
    client = _client()
    deep_obj = '{"a":' * 1200 + "1" + "}" * 1200
    deep_arr = "[" * 1200 + "1" + "]" * 1200
    with patch.object(settings, "GEMMA_BACKEND", "off"):
        r1 = client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "messages": [
                    {
                        "role": "assistant",
                        "tool_calls": [
                            {"id": "1", "type": "function", "function": {"name": "f", "arguments": deep_obj}}
                        ],
                    }
                ],
            },
        )
        assert r1.status_code == 400

        r2 = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o", "messages": [{"role": "tool", "tool_call_id": "1", "content": deep_arr}]},
        )
        assert r2.status_code == 400

        r3 = client.post(
            "/v1/responses",
            json={"model": "gpt-4o", "input": [{"type": "function_call_output", "call_id": "1", "output": deep_arr}]},
        )
        assert r3.status_code == 400


# --- M7: doctor redacts URL userinfo; stats --url won't send token to remote host ---
def test_m7_doctor_redacts_url_creds_and_stats_withholds_remote_auth(
    capsys: pytest.CaptureFixture[str],
) -> None:
    url_secret = "pw_" + "supersecret98765"
    with (
        patch.object(settings, "UPSTREAM_BASE_URL", f"http://admin:{url_secret}@127.0.0.1:1/v1"),
        patch.object(settings, "GEMMA_BACKEND", "off"),
    ):
        asyncio.run(run_doctor(port=0, json_output=True))
    out = capsys.readouterr().out
    assert url_secret not in out

    seen_auth: list[str] = []

    def fake_get(url: str, headers: dict[str, str] | None = None, timeout: float = 5.0) -> httpx.Response:
        if headers and "Authorization" in headers:
            seen_auth.append(headers["Authorization"])
        return httpx.Response(
            200,
            json={"total_requests": 0, "counts_by_type": {}},
            request=httpx.Request("GET", url),
        )

    with (
        patch.object(settings, "VAULT_AUTH_TOKEN", "fake_vault_tok_123456789012345"),
        patch("httpx.get", side_effect=fake_get),
    ):
        args = build_parser().parse_args(["stats", "--url", "http://evil.example/stats", "--json"])
        rc = cmd_stats(args)
        assert rc in (0, 1)
    assert not seen_auth


# --- L1: Production route filter rejects percent-encoded paths ---
def test_l1_production_route_filter_rejects_percent_encoded_paths() -> None:
    prod_tok = "fake_prod_" + "token_12345678901234567890"
    client = _client()
    with (
        patch.object(settings, "VAULT_PROFILE", "production"),
        patch.object(settings, "VAULT_AUTH_TOKEN", prod_tok),
        patch.object(settings, "GEMMA_BACKEND", "off"),
    ):
        for p in ("/%761/chat/completions", "/v1%2fchat%2fcompletions"):
            r = client.post(
                p,
                headers={"Authorization": f"Bearer {prod_tok}"},
                json={"model": "m", "messages": [{"role": "user", "content": "hi"}]},
            )
            assert r.status_code == 404


# --- L2: Paste Safe hardening ---
def _load_paste_safe() -> Any:
    spec = importlib.util.spec_from_file_location("paste_safe_l2", REPO_ROOT / "examples" / "paste_safe.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def ps_srv(monkeypatch: pytest.MonkeyPatch) -> Iterator[int]:
    mod = _load_paste_safe()
    srv = HTTPServer(("127.0.0.1", 0), mod.Handler)
    port = int(srv.server_port)
    monkeypatch.setattr(mod, "PORT", port)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield port
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=5)


def test_l2_paste_safe_edge_cases(ps_srv: int) -> None:
    # 1. Invalid base64 rejected
    body = json.dumps({"name": "a.txt", "data": "a!G!VsbG8="}).encode()
    conn = http.client.HTTPConnection("127.0.0.1", ps_srv, timeout=5)
    conn.putrequest("POST", "/hide", skip_host=True)
    conn.putheader("Host", f"127.0.0.1:{ps_srv}")
    conn.putheader("X-Paste-Safe", "1")
    conn.putheader("Content-Length", str(len(body)))
    conn.endheaders(body)
    resp = conn.getresponse()
    resp.read()
    conn.close()
    assert resp.status == 400

    # 2. Foreign Origin rejected
    body2 = json.dumps({"text": "hi"}).encode()
    conn = http.client.HTTPConnection("127.0.0.1", ps_srv, timeout=5)
    conn.putrequest("POST", "/hide", skip_host=True)
    conn.putheader("Host", f"127.0.0.1:{ps_srv}")
    conn.putheader("Origin", "https://evil.example")
    conn.putheader("X-Paste-Safe", "1")
    conn.putheader("Content-Length", str(len(body2)))
    conn.endheaders(body2)
    resp = conn.getresponse()
    resp.read()
    conn.close()
    assert resp.status == 403

    # 3. Duplicate Content-Length rejected
    conn = http.client.HTTPConnection("127.0.0.1", ps_srv, timeout=5)
    conn.putrequest("POST", "/hide", skip_host=True)
    conn.putheader("Host", f"127.0.0.1:{ps_srv}")
    conn.putheader("X-Paste-Safe", "1")
    conn.putheader("Content-Length", str(len(body2)))
    conn.putheader("Content-Length", "999999999")
    conn.endheaders(body2)
    resp = conn.getresponse()
    resp.read()
    conn.close()
    assert resp.status == 400

    # 4. data: null treated as text mode
    body3 = json.dumps({"text": "PAN ABCPB1234F", "data": None}).encode()
    conn = http.client.HTTPConnection("127.0.0.1", ps_srv, timeout=5)
    conn.putrequest("POST", "/hide", skip_host=True)
    conn.putheader("Host", f"127.0.0.1:{ps_srv}")
    conn.putheader("X-Paste-Safe", "1")
    conn.putheader("Content-Length", str(len(body3)))
    conn.endheaders(body3)
    resp = conn.getresponse()
    data3 = json.loads(resp.read())
    conn.close()
    assert resp.status == 200
    assert "[PAN_1]" in data3["text"]

    # 5. Non-ASCII digit Content-Length (\xb2) handled cleanly with 403
    conn = http.client.HTTPConnection("127.0.0.1", ps_srv, timeout=5)
    conn.putrequest("POST", "/hide", skip_host=True)
    conn.putheader("Host", f"127.0.0.1:{ps_srv}")
    conn.putheader("Content-Length", "\xb2")
    conn.endheaders()
    resp = conn.getresponse()
    resp.read()
    conn.close()
    assert resp.status == 403


# --- L3: scan .vaultproxyignore edge cases ---
def test_l3_scan_respects_empty_target_and_nested_ignore(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cwd_dir = tmp_path / "cwd"
    cwd_dir.mkdir()
    (cwd_dir / ".vaultproxyignore").write_text("*.txt\n", encoding="utf-8")

    target = tmp_path / "target"
    target.mkdir()
    (target / ".vaultproxyignore").write_text("# comment only\n", encoding="utf-8")
    (target / "secret.txt").write_text(f"API_KEY={_fake_sk('SCAN')}\n", encoding="utf-8")

    sub = target / "sub"
    sub.mkdir()
    (sub / ".vaultproxyignore").write_text("ignored.txt\n", encoding="utf-8")
    (sub / "ignored.txt").write_text(f"API_KEY={_fake_sk('IGN')}\n", encoding="utf-8")

    monkeypatch.chdir(cwd_dir)
    args = build_parser().parse_args(["scan", str(target), "--json"])
    cmd_scan(args)
    out = json.loads(capsys.readouterr().out)
    assert out["files_scanned"] == 1
    assert any(k.endswith("secret.txt") for k in out["findings"])
    assert not any(k.endswith("ignored.txt") for k in out["findings"])
