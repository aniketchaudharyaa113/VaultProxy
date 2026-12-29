"""Tests for Task 1.3: `vaultproxy run --upstream` and `--strict` apply for 1 and N workers."""

from __future__ import annotations

import json
import subprocess
import sys
from unittest.mock import patch

from vaultproxy.cli import main
from vaultproxy.config import settings


def test_run_flags_apply_to_single_worker_server_settings() -> None:
    observed: dict[str, object] = {}

    def _fake_uvicorn_run(app_target: str, **kwargs: object) -> None:
        import vaultproxy.server as server_mod

        observed["app_target"] = app_target
        observed["workers"] = kwargs.get("workers")
        observed["upstream"] = server_mod.settings.UPSTREAM_BASE_URL
        observed["strict"] = server_mod.settings.STRICT_MODE
        observed["config_upstream"] = settings.UPSTREAM_BASE_URL
        observed["config_strict"] = settings.STRICT_MODE

    orig_upstream = settings.UPSTREAM_BASE_URL
    orig_strict = settings.STRICT_MODE
    try:
        with (
            patch.dict("os.environ", {}, clear=False),
            patch("uvicorn.run", side_effect=_fake_uvicorn_run),
        ):
            rc = main(
                [
                    "run",
                    "--upstream",
                    "https://custom-upstream.example/v1",
                    "--strict",
                    "--workers",
                    "1",
                ]
            )
    finally:
        settings.UPSTREAM_BASE_URL = orig_upstream
        settings.STRICT_MODE = orig_strict

    assert rc == 0
    assert observed["workers"] == 1
    assert observed["upstream"] == "https://custom-upstream.example/v1"
    assert observed["strict"] is True
    assert observed["config_upstream"] == "https://custom-upstream.example/v1"
    assert observed["config_strict"] is True


def test_run_flags_apply_to_spawned_multi_worker_process() -> None:
    child_result: dict[str, object] = {}

    def _fake_uvicorn_run(app_target: str, **kwargs: object) -> None:
        # Simulate uvicorn spawning a fresh worker process inheriting os.environ
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                "import json, vaultproxy.server as s; "
                "print(json.dumps({'upstream': s.settings.UPSTREAM_BASE_URL, 'strict': s.settings.STRICT_MODE}))",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        child_result.update(json.loads(proc.stdout.strip()))
        child_result["workers"] = kwargs.get("workers")

    orig_upstream = settings.UPSTREAM_BASE_URL
    orig_strict = settings.STRICT_MODE
    try:
        with (
            patch.dict("os.environ", {}, clear=False),
            patch("uvicorn.run", side_effect=_fake_uvicorn_run),
        ):
            rc = main(
                [
                    "run",
                    "--upstream",
                    "https://multi-worker.example/v1",
                    "--strict",
                    "--workers",
                    "2",
                ]
            )
    finally:
        settings.UPSTREAM_BASE_URL = orig_upstream
        settings.STRICT_MODE = orig_strict

    assert rc == 0
    assert child_result["workers"] == 2
    assert child_result["upstream"] == "https://multi-worker.example/v1"
    assert child_result["strict"] is True
