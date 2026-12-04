"""QR code decoding and heuristic suspicious-URL flagging."""

from dataclasses import dataclass, field

from vaultproxy.vision.ocr import BoundingBox


@dataclass(frozen=True)
class QrScanFinding:
    """Decoded QR code classification and heuristic security flags."""

    payload_type: str
    suspicious: bool
    reasons: list[str] = field(default_factory=list)
    bbox: BoundingBox | None = None

    def to_report_dict(self) -> dict[str, object]:
        """Serialize without raw payload contents to avoid PII leakage in headers."""
        data: dict[str, object] = {
            "payload_type": self.payload_type,
            "suspicious": self.suspicious,
            "reasons": list(self.reasons),
        }
        if self.bbox is not None:
            data["bbox"] = list(self.bbox)
        return data


def scan_qr_codes(image_bytes: bytes) -> list[QrScanFinding]:
    """Decode QR codes and flag heuristically suspicious URL payloads."""
    raise NotImplementedError("Vision QR scanning is not yet implemented.")
