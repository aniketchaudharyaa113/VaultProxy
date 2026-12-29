"""Tests for Linux distribution packaging (Arch, Debian, Fedora trio)."""

from __future__ import annotations

import importlib.util
import tarfile
from pathlib import Path

from vaultproxy import __version__

REPO_ROOT = Path(__file__).resolve().parent.parent


def _import_script(file_path: Path):
    spec = importlib.util.spec_from_file_location(file_path.stem, file_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


deb_builder = _import_script(REPO_ROOT / "contrib" / "packaging" / "build_deb.py")
rpm_builder = _import_script(REPO_ROOT / "contrib" / "packaging" / "build_rpm.py")


def test_arch_packaging_files():
    """Verify Arch Linux PKGBUILD, .SRCINFO, and install scriptlet."""
    pkgbuild = REPO_ROOT / "contrib" / "packaging" / "arch" / "PKGBUILD"
    srcinfo = REPO_ROOT / "contrib" / "packaging" / "arch" / ".SRCINFO"
    install_script = REPO_ROOT / "contrib" / "packaging" / "arch" / "vaultproxy.install"

    assert pkgbuild.exists(), "PKGBUILD is missing"
    assert srcinfo.exists(), ".SRCINFO is missing"
    assert install_script.exists(), "vaultproxy.install is missing"

    content = pkgbuild.read_text(encoding="utf-8")
    assert "pkgname=vaultproxy" in content
    assert f"pkgver={__version__}" in content
    assert "vaultproxy.service" in content
    assert "config.env" in content

    srcinfo_content = srcinfo.read_text(encoding="utf-8")
    assert "pkgbase = vaultproxy" in srcinfo_content
    assert f"pkgver = {__version__}" in srcinfo_content


def test_debian_packaging_and_build():
    """Verify Debian control files and test .deb generation."""
    deb_dir = REPO_ROOT / "contrib" / "packaging" / "debian"
    control_file = deb_dir / "control"
    postinst_file = deb_dir / "postinst"
    prerm_file = deb_dir / "prerm"
    conffiles = deb_dir / "conffiles"

    assert control_file.exists(), "Debian control file is missing"
    assert postinst_file.exists(), "Debian postinst script is missing"
    assert prerm_file.exists(), "Debian prerm script is missing"
    assert conffiles.exists(), "Debian conffiles is missing"

    control_text = control_file.read_text(encoding="utf-8")
    assert "Package: vaultproxy" in control_text
    assert f"Version: {__version__}" in control_text
    assert "Architecture: all" in control_text

    # Generate .deb package
    deb_path = deb_builder.build_deb()
    assert deb_path.exists()
    assert deb_path.stat().st_size > 5000

    # Verify ar archive structure
    with deb_path.open("rb") as f:
        magic = f.read(8)
        assert magic == b"!<arch>\n"


def test_fedora_packaging_and_source_tarball():
    """Verify Fedora spec file and source tarball generation."""
    spec_file = REPO_ROOT / "contrib" / "packaging" / "fedora" / "vaultproxy.spec"
    assert spec_file.exists(), "Fedora spec file is missing"

    spec_text = spec_file.read_text(encoding="utf-8")
    assert "Name:           vaultproxy" in spec_text
    assert f"Version:        {__version__}" in spec_text
    assert "License:        MIT" in spec_text
    assert "Requires:       python3 >= 3.11" in spec_text

    tar_path = rpm_builder.create_source_tarball()
    assert tar_path.exists()
    assert tar_path.stat().st_size > 10000

    # Verify contents of tarball
    with tarfile.open(tar_path, "r:gz") as tar:
        names = tar.getnames()
        assert f"vaultproxy-{__version__}/pyproject.toml" in names
        assert f"vaultproxy-{__version__}/vaultproxy/server.py" in names
        assert f"vaultproxy-{__version__}/contrib/packaging/fedora/vaultproxy.spec" in names


def test_systemd_units():
    """Verify systemd service unit and default environment file."""
    svc = REPO_ROOT / "contrib" / "packaging" / "systemd" / "vaultproxy.service"
    cfg = REPO_ROOT / "contrib" / "packaging" / "systemd" / "config.env"

    assert svc.exists()
    assert cfg.exists()

    svc_text = svc.read_text(encoding="utf-8")
    assert "ExecStart=/usr/bin/vaultproxy run" in svc_text
    assert "User=vaultproxy" in svc_text
    assert "ProtectSystem=full" in svc_text

    cfg_text = cfg.read_text(encoding="utf-8")
    assert "VAULT_PROFILE=" in cfg_text
    assert "UPSTREAM_BASE_URL=" in cfg_text


def test_npm_packaging():
    """Verify Node.js/npm wrapper package and binary launcher."""
    pkg_json = REPO_ROOT / "contrib" / "packaging" / "npm" / "package.json"
    bin_script = REPO_ROOT / "contrib" / "packaging" / "npm" / "bin" / "vaultproxy.js"

    assert pkg_json.exists(), "package.json missing in contrib/packaging/npm"
    assert bin_script.exists(), "bin/vaultproxy.js missing in contrib/packaging/npm"

    import json
    data = json.loads(pkg_json.read_text(encoding="utf-8"))
    assert data["name"] == "vaultproxy"
    assert data["bin"]["vaultproxy"] == "bin/vaultproxy.js"

    script_text = bin_script.read_text(encoding="utf-8")
    assert "#!/usr/bin/env node" in script_text
    assert "vaultproxy" in script_text


def test_macos_homebrew_and_launchd():
    """Verify Homebrew formula and macOS launchd plist daemon."""
    rb = REPO_ROOT / "contrib" / "packaging" / "homebrew" / "vaultproxy.rb"
    plist = REPO_ROOT / "contrib" / "packaging" / "launchd" / "com.vaultproxy.daemon.plist"

    assert rb.exists(), "Homebrew formula missing"
    assert plist.exists(), "Launchd daemon plist missing"

    rb_text = rb.read_text(encoding="utf-8")
    assert "class Vaultproxy < Formula" in rb_text
    assert "service do" in rb_text

    plist_text = plist.read_text(encoding="utf-8")
    assert "com.vaultproxy.daemon" in plist_text
    assert "<key>RunAtLoad</key>" in plist_text


def test_windows_packaging():
    """Verify Windows installer PowerShell script, launcher, and WinSW XML."""
    ps1 = REPO_ROOT / "contrib" / "packaging" / "windows" / "install.ps1"
    cmd = REPO_ROOT / "contrib" / "packaging" / "windows" / "vaultproxy.cmd"
    winsw = REPO_ROOT / "contrib" / "packaging" / "windows" / "winsw.xml"

    assert ps1.exists(), "Windows install.ps1 missing"
    assert cmd.exists(), "Windows vaultproxy.cmd missing"
    assert winsw.exists(), "Windows winsw.xml missing"

    assert "git+https://github.com/aniketchaudharyaa113/VaultProxy" in ps1.read_text(encoding="utf-8")
    assert "uv tool install $RepoUrl" in ps1.read_text(encoding="utf-8")
    assert "vaultproxy" in cmd.read_text(encoding="utf-8")
    assert "<id>vaultproxy</id>" in winsw.read_text(encoding="utf-8")


def test_pre_commit_hooks_definition():
    """Verify root .pre-commit-hooks.yaml configuration."""
    hooks_file = REPO_ROOT / ".pre-commit-hooks.yaml"
    assert hooks_file.exists()
    content = hooks_file.read_text(encoding="utf-8")
    assert "id: vaultproxy-scan" in content
    assert "id: vaultproxy-check" in content

