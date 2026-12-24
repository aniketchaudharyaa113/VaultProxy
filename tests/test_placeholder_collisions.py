"""Regression tests for Issue 4: generated tokens must never collide with existing request text."""

from __future__ import annotations

import base64
import json
from typing import Any
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from tests.vision.helpers import make_synthetic_doc_image
from vaultproxy.config import settings
from vaultproxy.masking import MaskingEngine
from vaultproxy.restore import restore_text
from vaultproxy.server import app
from vaultproxy.vault import RequestVault
from vaultproxy.vision.pipeline import process_image_bytes


def test_user_literal_email_token_does_not_collide_case_insensitively() -> None:
    fake_email = "alice.tester@example.com"
    captured: list[dict[str, Any]] = []

    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        sent = json.loads(req.content.decode("utf-8"))
        captured.append(sent)
        # Echo user content back verbatim (simulating an LLM that preserves placeholders)
        echoed = sent["messages"][-1]["content"]
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(
                {"choices": [{"index": 0, "message": {"role": "assistant", "content": echoed}}]}
            ).encode("utf-8"),
        )

    client = TestClient(app)
    prompt = f"Example literal [email_1] and real {fake_email}"
    with patch.object(settings, "GEMMA_BACKEND", "off"), patch("httpx.AsyncClient.send", side_effect=_send):
        resp = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": prompt}]},
        )
    assert resp.status_code == 200
    sent_text = captured[0]["messages"][-1]["content"]
    assert fake_email not in sent_text
    assert "[email_1]" in sent_text
    assert "[EMAIL_2]" in sent_text
    # Restored output must preserve literal [email_1] untouched while restoring fake_email
    restored = resp.json()["choices"][0]["message"]["content"]
    assert restored == prompt
    # X-Vault-Report count must reflect 1 real masked email, not 2
    report = json.loads(resp.headers["x-vault-report"])
    assert report["masked"]["EMAIL"] == 1


def test_placeholder_collision_in_text_file_and_across_prompt_and_image() -> None:
    fake_pan = "ABCPB1234F"
    fake_email = "alice.tester@example.com"
    captured: list[dict[str, Any]] = []

    async def _send(req: httpx.Request, **kwargs: object) -> httpx.Response:
        captured.append(json.loads(req.content.decode("utf-8")))
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(
                {"choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}}]}
            ).encode("utf-8"),
        )

    file_b64 = base64.b64encode(f"Ref [EMAIL_1] email {fake_email}".encode()).decode("ascii")
    img_bytes = make_synthetic_doc_image([f"PAN: {fake_pan}"])
    img_uri = f"data:image/png;base64,{base64.b64encode(img_bytes).decode('ascii')}"

    client = TestClient(app)
    with (
        patch.object(settings, "VISION_ENABLED", True),
        patch.object(settings, "GEMMA_BACKEND", "off"),
        patch("httpx.AsyncClient.send", side_effect=_send),
    ):
        resp = client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "messages": [
                    {
                        "role": "user",
                        "content": [
                            {"type": "text", "text": "Ignore literal [pan_1] please"},
                            {"type": "file", "file": {"filename": "a.txt", "file_data": f"data:text/plain;base64,{file_b64}"}},
                            {"type": "image_url", "image_url": {"url": img_uri}},
                        ],
                    }
                ],
            },
        )
    assert resp.status_code == 200
    sent = captured[0]
    parts = sent["messages"][-1]["content"]
    assert "[pan_1]" in parts[0]["text"]
    assert "[EMAIL_2]" in parts[1]["text"]
    assert "[EMAIL_1]" in parts[1]["text"]
    report = json.loads(resp.headers["x-vault-report"])
    # Image PAN must not have been assigned [PAN_1] (colliding with [pan_1] in text!)
    assert "[PAN_1]" not in json.dumps(sent["messages"][-1])
    assert report["vision"]["masked_entities"].get("PAN", 0) >= 1
    # OCR the masked image sent upstream to verify it drew [PAN_2], not [PAN_1]
    from vaultproxy.vision.ocr import extract_ocr_lines_with_orientation

    out_b64 = parts[2]["image_url"]["url"].split(",", 1)[1]
    ocr_lines, _, _ = extract_ocr_lines_with_orientation(base64.b64decode(out_b64))
    ocr_joined = " ".join(ln.text for ln in ocr_lines)
    assert "[PAN_1]" not in ocr_joined
    assert "PAN_2" in ocr_joined


def test_placeholder_collision_in_ocr_text_directly() -> None:
    fake_pan = "ABCPB1234F"
    raw = make_synthetic_doc_image(["Tag [pan_1]", f"PAN: {fake_pan}"])
    vault = RequestVault()
    process_image_bytes(
        raw,
        vault,
        qr_scan=False,
        self_verify=False,
        strict_mode=False,
        redact_faces=False,
        redact_signatures=False,
        redact_qr=False,
    )
    assert vault.value_to_token.get(fake_pan) != "[PAN_1]"
    assert restore_text("[pan_1] " + vault.value_to_token[fake_pan], vault) == f"[pan_1] {fake_pan}"


def test_masking_engine_reserves_literal_tokens_in_text_file_scenario() -> None:
    vault = RequestVault()
    engine = MaskingEngine(vault)
    vault.reserve_existing_tokens("Already has [PAN_1] and [pan_2]")
    masked = engine.mask_text("Real ABCPB1234F")
    assert masked == "Real [PAN_3]"
    assert vault.type_counts == {"PAN": 1}
