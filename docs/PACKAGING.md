# VaultProxy Packaging & Distribution Guide (Experimental)

> **Status:** All native OS/registry packaging recipes under `packaging/` (`arch`, `debian`, `fedora`, `homebrew`, `launchd`, `npm`, `systemd`, `windows`) are **experimental and unpublished**. They are retained because `tests/test_packaging.py` and the Node.js launcher CI check exercise them; only `pip install git+https://github.com/aniketchaudharyaa113/VaultProxy` and Docker are verified end-to-end.

---

## 1. Quick Install for Developers (Cross-Platform)

> **Install note (checked 23 Dec 2026):** `vaultproxy` is not yet published on PyPI, npm, Homebrew tap, or AUR. Install from GitHub or build packages locally until published.

### Python Ecosystem (`pipx` / `uv` / `pip` from GitHub)

The easiest way to run VaultProxy on any platform is via standalone CLI package tools installing from GitHub:

```bash
# 1. Using pipx (isolated application environment)
pipx install git+https://github.com/aniketchaudharyaa113/VaultProxy

# 2. Using uv (extremely fast)
uv tool install git+https://github.com/aniketchaudharyaa113/VaultProxy

# 3. Standard pip
pip install git+https://github.com/aniketchaudharyaa113/VaultProxy
# With optional Antardhan vision masking dependencies:
pip install "vaultproxy[vision] @ git+https://github.com/aniketchaudharyaa113/VaultProxy"
```

### Node.js Ecosystem (local launcher from clone)

The npm package is not yet published on npm (checked 23 Dec 2026). After installing the Python package above, you can invoke the bundled launcher from a clone:

```bash
git clone https://github.com/aniketchaudharyaa113/VaultProxy.git
node VaultProxy/packaging/npm/bin/vaultproxy.js run
node VaultProxy/packaging/npm/bin/vaultproxy.js check --file .env
node VaultProxy/packaging/npm/bin/vaultproxy.js scan --fail-on-secrets
```

---

## 2. macOS Packaging (Homebrew & Launchd)

### Homebrew Formula
VaultProxy includes a local Homebrew formula template in [`packaging/homebrew/vaultproxy.rb`](../packaging/homebrew/vaultproxy.rb). No public Homebrew tap is published yet (checked 23 Dec 2026); on macOS, install via Option A (`pipx`, `uv`, or `pip` from GitHub).

### Launchd Daemon
For production background execution on macOS without Homebrew, use the launchd plist configuration at [`packaging/launchd/com.vaultproxy.daemon.plist`](../packaging/launchd/com.vaultproxy.daemon.plist):

```bash
cp packaging/launchd/com.vaultproxy.daemon.plist ~/Library/LaunchAgents/
launchctl load ~/Library/LaunchAgents/com.vaultproxy.daemon.plist
```

---

## 3. Windows Packaging (PowerShell, Batch & WinSW Service)

### PowerShell Automated Installer
VaultProxy includes a Windows installer script in [`packaging/windows/install.ps1`](../packaging/windows/install.ps1):

```powershell
# Run in PowerShell
.\packaging\windows\install.ps1
```

### Windows Command Runner
For Command Prompt (`cmd.exe`) users, [`packaging/windows/vaultproxy.cmd`](../packaging/windows/vaultproxy.cmd) automatically delegates to Python or the installed binary.

### Native Windows Service (Enterprise & DevOps)
To run VaultProxy as an unprivileged, automatic background service on Windows Server or workstations, use the WinSW definition in [`packaging/windows/winsw.xml`](../packaging/windows/winsw.xml):

```powershell
# Using WinSW (Windows Service Wrapper)
winsw.exe install packaging\windows\winsw.xml
winsw.exe start vaultproxy
```

---

## 4. Linux Distribution Packaging (Arch, Debian, Fedora)

VaultProxy provides first-class native Linux packaging for primary distribution families:
- **Arch Linux** (`pacman`, local PKGBUILD; not yet published on AUR): [`packaging/arch/PKGBUILD`](../packaging/arch/PKGBUILD)
- **Debian / Ubuntu** (`apt` / `.deb`): [`packaging/debian/`](../packaging/debian/)
- **Fedora / RHEL / CentOS** (`dnf` / `.rpm`): [`packaging/fedora/vaultproxy.spec`](../packaging/fedora/vaultproxy.spec)

### Debian & Ubuntu (.deb)
```bash
python3 packaging/build_deb.py
sudo apt install -y ./dist/vaultproxy_0.3.5_all.deb
```

### Fedora, RHEL & CentOS (.rpm)
```bash
python3 packaging/build_rpm.py
sudo dnf install -y dist/rpmbuild/RPMS/noarch/vaultproxy-0.3.5-1*.rpm
```

### Arch Linux (local PKGBUILD)
```bash
cd packaging/arch && makepkg -si
```

### Linux Systemd Service Sandbox
All Linux packages install the systemd unit [`packaging/systemd/vaultproxy.service`](../packaging/systemd/vaultproxy.service) with full privilege isolation (`User=vaultproxy`, `ProtectSystem=full`, `ProtectHome=true`, `NoNewPrivileges=true`).

```bash
sudo systemctl enable --now vaultproxy
sudo systemctl status vaultproxy
```

---

## 5. DevOps & CI/CD Secret Scanning

To prevent team members from accidentally committing or sending `.env` files and credentials to external LLMs, use pre-commit hooks or CI/CD pipelines.

### Git Pre-Commit Hook Integration

Add VaultProxy to your repository's `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/aniketchaudharyaa113/VaultProxy
    rev: v0.3.5
    hooks:
      - id: vaultproxy-scan
```

### CI/CD Pipeline Scanning
In GitHub Actions, GitLab CI, or Jenkins:

```bash
# Scan working directory for leaked .env files and cloud secrets; exits with code 1 if found
vaultproxy scan . --fail-on-secrets

# Dry-run check on specific configuration files with JSON output
vaultproxy check --file .env --fail-on-secrets --json
```
