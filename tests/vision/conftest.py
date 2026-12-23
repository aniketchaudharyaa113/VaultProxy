"""Skip vision tests cleanly when optional vision/test extras are not installed."""

from __future__ import annotations

import importlib.util

collect_ignore: list[str] = []

_HAS_PIL = importlib.util.find_spec("PIL") is not None
_HAS_RAPIDOCR = importlib.util.find_spec("rapidocr_onnxruntime") is not None
_HAS_QRCODE = importlib.util.find_spec("qrcode") is not None

if not _HAS_PIL:
    collect_ignore.extend(
        [
            "test_cli_vision.py",
            "test_detect.py",
            "test_e2e_vision.py",
            "test_mask.py",
            "test_ocr.py",
            "test_qr_scan.py",
            "test_verify.py",
        ]
    )
elif not _HAS_RAPIDOCR:
    collect_ignore.extend(
        [
            "test_cli_vision.py",
            "test_e2e_vision.py",
            "test_ocr.py",
            "test_verify.py",
        ]
    )

if not _HAS_QRCODE:
    for fname in ("test_cli_vision.py", "test_qr_scan.py"):
        if fname not in collect_ignore:
            collect_ignore.append(fname)
