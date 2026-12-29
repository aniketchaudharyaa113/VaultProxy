"""Verify pyproject.toml is the single source of truth for VaultProxy's version."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import vaultproxy

REPO_ROOT = Path(__file__).resolve().parent.parent


def _pyproject_version() -> str:
    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return str(data["project"]["version"])


def _packaging_root() -> Path:
    contrib_pkg = REPO_ROOT / "contrib" / "packaging"
    return contrib_pkg if contrib_pkg.is_dir() else REPO_ROOT / "packaging"


def test_package_version_matches_pyproject() -> None:
    expected = _pyproject_version()
    assert vaultproxy.__version__ == expected
    init_src = (REPO_ROOT / "vaultproxy" / "__init__.py").read_text(encoding="utf-8")
    assert f'__version__ = "{expected}"' not in init_src


def test_demo_console_version_matches_pyproject() -> None:
    expected = _pyproject_version()
    html = (REPO_ROOT / "demo" / "console" / "index.html").read_text(encoding="utf-8")
    pill_match = re.search(r'class="version-pill">v([0-9]+\.[0-9]+\.[0-9]+)', html)
    assert pill_match is not None
    assert pill_match.group(1) == expected
    asset_versions = set(re.findall(r"\?v=([0-9]+\.[0-9]+\.[0-9]+)", html))
    assert asset_versions == {expected}


def test_packaging_manifests_match_pyproject() -> None:
    expected = _pyproject_version()
    pkg = _packaging_root()

    npm_pkg = json.loads((pkg / "npm" / "package.json").read_text(encoding="utf-8"))
    assert npm_pkg["version"] == expected

    srcinfo = (pkg / "arch" / ".SRCINFO").read_text(encoding="utf-8")
    m = re.search(r"pkgver\s*=\s*([^\s]+)", srcinfo)
    assert m and m.group(1) == expected

    pkgbuild = (pkg / "arch" / "PKGBUILD").read_text(encoding="utf-8")
    m = re.search(r"^pkgver=([^\s]+)", pkgbuild, re.MULTILINE)
    assert m and m.group(1) == expected

    deb_control = (pkg / "debian" / "control").read_text(encoding="utf-8")
    m = re.search(r"^Version:\s*([^\s]+)", deb_control, re.MULTILINE)
    assert m and m.group(1) == expected

    rpm_spec = (pkg / "fedora" / "vaultproxy.spec").read_text(encoding="utf-8")
    m = re.search(r"^Version:\s*([^\s]+)", rpm_spec, re.MULTILINE)
    assert m and m.group(1) == expected

    homebrew = (pkg / "homebrew" / "vaultproxy.rb").read_text(encoding="utf-8")
    m = re.search(r"/tags/v([0-9]+\.[0-9]+\.[0-9]+)\.tar\.gz", homebrew)
    assert m and m.group(1) == expected
