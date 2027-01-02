# VaultProxy Packaging & Distribution Guide (Experimental)

> **Status:** PyPI (`pip install vaultproxy`) and Docker are the supported packaging channels. Native OS/registry packaging recipes live under `contrib/packaging/` (`arch`, `debian`, `fedora`, `homebrew`, `launchd`, `npm`, `systemd`, `windows`) and are **community-supported templates** (not published to OS or npm registries).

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
node VaultProxy/contrib/packaging/npm/bin/vaultproxy.js run
node VaultProxy/contrib/packaging/npm/bin/vaultproxy.js check --file .env
node VaultProxy/contrib/packaging/npm/bin/vaultproxy.js scan --fail-on-secrets
```

---

## 2. macOS Packaging (Homebrew & Launchd)

### Homebrew Formula
VaultProxy includes a local Homebrew formula template in [`contrib/packaging/homebrew/vaultproxy.rb`](../contrib/packaging/homebrew/vaultproxy.rb). No public Homebrew tap is published yet (checked 23 Dec 2026); on macOS, install via Option A (`pipx`, `uv`, or `pip` from GitHub).

### Launchd Daemon
For production background execution on macOS without Homebrew, use the launchd plist configuration at [`contrib/packaging/launchd/com.vaultproxy.daemon.plist`](../contrib/packaging/launchd/com.vaultproxy.daemon.plist):

```bash
cp contrib/packaging/launchd/com.vaultproxy.daemon.plist ~/Library/LaunchAgents/
launchctl load ~/Library/LaunchAgents/com.vaultproxy.daemon.plist
```

---

## 3. Windows Packaging (PowerShell, Batch & WinSW Service)

### PowerShell Automated Installer
VaultProxy includes a Windows installer script in [`contrib/packaging/windows/install.ps1`](../contrib/packaging/windows/install.ps1):

```powershell
# Run in PowerShell
.\contrib\packaging\windows\install.ps1
```

### Windows Command Runner
For Command Prompt (`cmd.exe`) users, [`contrib/packaging/windows/vaultproxy.cmd`](../contrib/packaging/windows/vaultproxy.cmd) automatically delegates to Python or the installed binary.

### Native Windows Service (Enterprise & DevOps)
To run VaultProxy as an unprivileged, automatic background service on Windows Server or workstations, use the WinSW definition in [`contrib/packaging/windows/winsw.xml`](../contrib/packaging/windows/winsw.xml):

```powershell
# Using WinSW (Windows Service Wrapper)
winsw.exe install contrib\packaging\windows\winsw.xml
winsw.exe start vaultproxy
```

---

## 4. Linux Distribution Packaging (Arch, Debian, Fedora)

VaultProxy provides first-class native Linux packaging for primary distribution families:
- **Arch Linux** (`pacman`, local PKGBUILD; not yet published on AUR): [`contrib/packaging/arch/PKGBUILD`](../contrib/packaging/arch/PKGBUILD)
- **Debian / Ubuntu** (`apt` / `.deb`): [`contrib/packaging/debian/`](../contrib/packaging/debian/)
- **Fedora / RHEL / CentOS** (`dnf` / `.rpm`): [`contrib/packaging/fedora/vaultproxy.spec`](../contrib/packaging/fedora/vaultproxy.spec)

### Debian & Ubuntu (.deb)
```bash
python3 contrib/packaging/build_deb.py
sudo apt install -y ./dist/vaultproxy_0.4.1_all.deb
```

### Fedora, RHEL & CentOS (.rpm)
```bash
python3 contrib/packaging/build_rpm.py
sudo dnf install -y dist/rpmbuild/RPMS/noarch/vaultproxy-0.4.1-1*.rpm
```

### Arch Linux (local PKGBUILD)
```bash
cd contrib/packaging/arch && makepkg -si
```

### Linux Systemd Service Sandbox
All Linux packages install the systemd unit [`contrib/packaging/systemd/vaultproxy.service`](../contrib/packaging/systemd/vaultproxy.service) with full privilege isolation (`User=vaultproxy`, `ProtectSystem=full`, `ProtectHome=true`, `NoNewPrivileges=true`).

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
    rev: v0.4.1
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
