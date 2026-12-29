"""Checks for UI translation catalog, RTL readiness, and UTF-8 preservation."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from vaultproxy.api import mask, restore

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_i18n_catalog_ships_english_only_and_covers_html_keys() -> None:
    i18n_js = (REPO_ROOT / "demo" / "console" / "i18n.js").read_text(encoding="utf-8")
    catalog_match = re.search(r"const CATALOGS = \{([\s\S]*?)\n\};", i18n_js)
    assert catalog_match is not None
    top_level_locales = re.findall(r'^  ([a-z]{2}(?:-[A-Z]{2})?):\s*\{', catalog_match.group(1), re.MULTILINE)
    assert top_level_locales == ["en"], f"Ship English only until native review; found {top_level_locales}"

    catalog_keys = set(re.findall(r'"([^"]+)":\s*"', catalog_match.group(1)))
    html = (REPO_ROOT / "demo" / "console" / "index.html").read_text(encoding="utf-8")
    html_keys = set(re.findall(r'data-i18n="([^"]+)"', html))
    assert html_keys, "Expected data-i18n keys in demo/console/index.html"
    missing = html_keys - catalog_keys
    assert not missing, f"Missing i18n keys in catalog: {sorted(missing)}"

    assert "Intl.NumberFormat" in i18n_js
    assert "Intl.DateTimeFormat" in i18n_js
    assert "RTL_LOCALES" in i18n_js


def test_console_has_utf8_rtl_css_and_dir_auto_inputs() -> None:
    html = (REPO_ROOT / "demo" / "console" / "index.html").read_text(encoding="utf-8")
    css = (REPO_ROOT / "demo" / "console" / "style.css").read_text(encoding="utf-8")
    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")

    assert '<meta charset="UTF-8">' in html
    assert 'dir="auto"' in html
    assert 'demo/console/i18n.js' in html
    assert 'demo/console/i18n.js' in pyproject
    assert '[dir="rtl"]' in css


def test_python_text_io_specifies_utf8_encoding() -> None:
    missing: list[str] = []
    for path in sorted((REPO_ROOT / "vaultproxy").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = ""
            if isinstance(node.func, ast.Name):
                name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                # PIL.Image.open reads binary images, not text files.
                if node.func.attr == "open" and isinstance(node.func.value, ast.Name) and node.func.value.id == "Image":
                    continue
                name = node.func.attr
            if name not in {"open", "read_text", "write_text"}:
                continue
            kw = {k.arg: k.value for k in node.keywords if k.arg}
            if name == "open":
                mode_node = kw.get("mode") or (node.args[1] if len(node.args) > 1 else None)
                if isinstance(mode_node, ast.Constant) and isinstance(mode_node.value, str) and "b" in mode_node.value:
                    continue
            if "encoding" not in kw:
                missing.append(f"{path.relative_to(REPO_ROOT)}:{node.lineno} {name}")
    assert not missing, f"Text file I/O missing explicit encoding='utf-8': {missing}"


def test_utf8_multilingual_and_rtl_roundtrip() -> None:
    sample = (
        "مرحبا email: alice@example.com | שלום | नमस्ते | বাংলা | 日本語 | 🔐 "
        "token: " + "ghp_" + "A" * 36
    )
    masked, vault = mask(sample)
    assert "alice@example.com" not in masked
    assert "مرحبا" in masked
    assert "שלום" in masked
    assert "नमस्ते" in masked
    assert "বাংলা" in masked
    assert "日本語" in masked
    assert "🔐" in masked
    assert restore(masked, vault) == sample
