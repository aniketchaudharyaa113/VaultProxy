"""Public Python library API for VaultProxy."""

from __future__ import annotations

from typing import TYPE_CHECKING

from vaultproxy.config import settings
from vaultproxy.detectors.registry import run_rule_detectors
from vaultproxy.merge import merge_spans
from vaultproxy.restore import restore_text
from vaultproxy.vault import RequestVault

if TYPE_CHECKING:
    from vaultproxy.vision.pipeline import VisionImageResult


def mask(
    text: str,
    *,
    vault: RequestVault | None = None,
    locales: str | None = None,
) -> tuple[str, RequestVault]:
    """Mask sensitive entities in ``text`` using active rule detectors.

    Returns ``(masked_text, vault)`` so callers can later pass ``vault`` to
    :func:`restore`. Heavy optional dependencies (vision/SLM) are never imported.
    """
    active_vault = vault if vault is not None else RequestVault()
    if not text:
        return text, active_vault
    active_vault.reserve_existing_tokens(text)
    spans = merge_spans(run_rule_detectors(text, locales=locales))
    return active_vault.mask_text(text, spans), active_vault


def restore(text: str, vault: RequestVault) -> str:
    """Restore ``[TYPE_N]`` placeholders in ``text`` using ``vault``."""
    return restore_text(text, vault)


def mask_image(
    image_bytes: bytes,
    *,
    vault: RequestVault | None = None,
    ocr_backend: str | None = None,
    qr_scan: bool | None = None,
    self_verify: bool | None = None,
    label_redaction: bool | None = None,
    redact_faces: bool | None = None,
    redact_signatures: bool | None = None,
    redact_qr: bool | None = None,
    qr_policy: str | None = None,
    ocr_langs: str | None = None,
    strict_mode: bool = False,
) -> tuple[bytes, RequestVault, VisionImageResult]:
    """Mask sensitive text, labels, QR codes, signatures, and faces in image bytes.

    Requires the optional ``vision`` extra. Returns
    ``(masked_png_bytes, vault, result)``.
    """
    from vaultproxy.vision.pipeline import process_image_bytes

    active_vault = vault if vault is not None else RequestVault()
    res = process_image_bytes(
        image_bytes,
        active_vault,
        ocr_backend=settings.VISION_OCR_BACKEND if ocr_backend is None else ocr_backend,
        qr_scan=settings.VISION_QR_SCAN if qr_scan is None else qr_scan,
        self_verify=settings.VISION_SELF_VERIFY if self_verify is None else self_verify,
        strict_mode=strict_mode,
        label_redaction=(
            settings.VISION_LABEL_REDACTION
            if label_redaction is None
            else label_redaction
        ),
        redact_faces=settings.VISION_REDACT_FACES if redact_faces is None else redact_faces,
        redact_signatures=(
            settings.VISION_REDACT_SIGNATURES
            if redact_signatures is None
            else redact_signatures
        ),
        redact_qr=settings.VISION_REDACT_QR if redact_qr is None else redact_qr,
        qr_policy=settings.VISION_QR_POLICY if qr_policy is None else qr_policy,
        ocr_langs=ocr_langs if ocr_langs is not None else (settings.VISION_OCR_LANGS or None),
    )
    return res.masked_image_bytes, active_vault, res
