# vaultproxy (npm / Node.js launcher)

> **Not yet published on npm or PyPI (checked 23 Dec 2026).** Install the Python package from GitHub and run `node packaging/npm/bin/vaultproxy.js` from a clone until published.

Zero-dependency Node.js CLI launcher for **VaultProxy** — the local-first, OpenAI-compatible privacy proxy for LLM applications with developer & devops secret leak prevention.

## Quick Start from a Clone

1. Install the Python package:
```bash
pip install git+https://github.com/aniketchaudharyaa113/VaultProxy
```

2. Run commands via the bundled Node launcher:
```bash
git clone https://github.com/aniketchaudharyaa113/VaultProxy.git
node VaultProxy/packaging/npm/bin/vaultproxy.js run
node VaultProxy/packaging/npm/bin/vaultproxy.js init
node VaultProxy/packaging/npm/bin/vaultproxy.js doctor
node VaultProxy/packaging/npm/bin/vaultproxy.js check --file .env
node VaultProxy/packaging/npm/bin/vaultproxy.js scan --fail-on-secrets
```

## How It Works

This lightweight Node wrapper locates `vaultproxy` on your system (or in your local Python environment) and forwards arguments to it.
