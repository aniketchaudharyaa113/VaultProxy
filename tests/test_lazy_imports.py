"""Tests for Task 4.2: lazy imports keep vision and HTTP clients out of CLI startup."""

from __future__ import annotations

import subprocess
import sys


def test_cli_import_does_not_load_vision_or_httpx() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys, vaultproxy.cli; "
            "bad = [m for m in ('vaultproxy.vision', 'PIL', 'rapidocr_onnxruntime', 'httpx', 'pypdf') if m in sys.modules]; "
            "assert not bad, f'Eagerly imported: {bad}'",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
