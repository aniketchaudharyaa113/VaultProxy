"""Verify core server does not load demo API or vision code unless DEMO_MODE=true."""

from __future__ import annotations

import os
import subprocess
import sys


def test_core_server_import_does_not_load_demo_api_or_vision() -> None:
    env = {**os.environ, "DEMO_MODE": "false", "VAULT_PROFILE": "development"}
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, vaultproxy.server; "
                "loaded = [m for m in ('vaultproxy.demo_api', 'vaultproxy.demo_vision', 'vaultproxy.vision') if m in sys.modules]; "
                "assert not loaded, f'Unexpectedly loaded: {loaded}'; "
                "print('CORE_CLEAN')"
            ),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "CORE_CLEAN" in proc.stdout


def test_disabled_demo_request_does_not_import_demo_api() -> None:
    env = {**os.environ, "DEMO_MODE": "false", "VAULT_PROFILE": "development"}
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; "
                "from fastapi.testclient import TestClient; "
                "from vaultproxy.server import app; "
                "c = TestClient(app, base_url='http://127.0.0.1:8000'); "
                "r = c.get('/demo/status'); "
                "assert r.status_code == 404, r.status_code; "
                "loaded = [m for m in ('vaultproxy.demo_api', 'vaultproxy.demo_vision', 'vaultproxy.vision') if m in sys.modules]; "
                "assert not loaded, f'Unexpectedly loaded: {loaded}'; "
                "print('REQUEST_CLEAN')"
            ),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "REQUEST_CLEAN" in proc.stdout
