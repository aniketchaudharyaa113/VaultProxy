"""Browser and keyboard accessibility smoke tests for the demo console.

Requires Playwright + Chromium (installed in the CI ``browser-e2e`` job).
"""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Generator
from unittest.mock import patch

import pytest
import uvicorn

playwright_sync = pytest.importorskip("playwright.sync_api")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture(scope="module")
def console_url() -> Generator[str, None, None]:
    from vaultproxy.config import settings
    from vaultproxy.server import app

    port = _free_port()
    with (
        patch.object(settings, "DEMO_MODE", True),
        patch.object(settings, "VAULT_PROFILE", "development"),
        patch.object(settings, "VAULT_AUTH_TOKEN", ""),
    ):
        config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        deadline = time.monotonic() + 10.0
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.05)
        assert server.started, "Demo console server did not start in time."
        try:
            yield f"http://127.0.0.1:{port}"
        finally:
            server.should_exit = True
            thread.join(timeout=5.0)


def test_console_renders_without_errors_and_supports_keyboard_nav(console_url: str) -> None:
    console_errors: list[str] = []
    page_errors: list[str] = []
    status_calls = 0

    with playwright_sync.sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page()
        page.on(
            "console",
            lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
        )
        page.on("pageerror", lambda exc: page_errors.append(str(exc)))

        def _count_status(req: object) -> None:
            nonlocal status_calls
            if "/demo/status" in str(getattr(req, "url", "")):
                status_calls += 1

        page.on("request", _count_status)

        page.goto(f"{console_url}/demo", wait_until="networkidle")
        assert page.locator("#panel-vision").is_visible()
        assert status_calls >= 1

        nav_buttons = page.locator(".nav-btn")
        assert nav_buttons.count() >= 6

        first_btn = nav_buttons.first
        first_btn.focus()
        page.keyboard.press("ArrowDown")
        focused_tab = page.evaluate("document.activeElement?.dataset?.tab")
        assert focused_tab == "live"

        page.keyboard.press("Enter")
        assert page.locator("#panel-live").is_visible()
        assert page.locator('.nav-btn[data-tab="live"]').get_attribute("aria-current") == "page"

        page.keyboard.press("Home")
        assert page.evaluate("document.activeElement?.dataset?.tab") == "vision"
        page.keyboard.press("End")
        assert page.evaluate("document.activeElement?.dataset?.tab") == "benchmark"

        browser.close()

    assert not console_errors, f"Unexpected browser console errors: {console_errors}"
    assert not page_errors, f"Unexpected uncaught page errors: {page_errors}"
