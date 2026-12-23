# 5-Minute Quickstart

> **Install note (checked 23 Dec 2026):** `vaultproxy` is not yet published on PyPI or npm. Install from GitHub until published.

## 1. Install
```bash
pip install git+https://github.com/aniketchaudharyaa113/VaultProxy
# Optional vision masking:
pip install "vaultproxy[vision] @ git+https://github.com/aniketchaudharyaa113/VaultProxy"
# Optional PDF helpers (or install poppler-utils):
pip install "vaultproxy[pdf] @ git+https://github.com/aniketchaudharyaa113/VaultProxy"
```

## 2. Dry-Run Detection Locally
```bash
vaultproxy check "PAN ABCPB1234F, email alice.tester@example.com"
VAULT_LOCALES=us,global vaultproxy check "SSN 123-45-6780, IBAN DE89 3704 0044 0532 0130 00"
```

## 3. Run Locally Against the Mock Upstream
```bash
# Terminal 1
python3 -m uvicorn demo.mock_upstream:app --port 8001

# Terminal 2
UPSTREAM_BASE_URL=http://127.0.0.1:8001 vaultproxy run --port 8000
```

Or use the one-command Docker launcher:
```bash
bash examples/docker_one_command.sh
```

## 4. Call It as a Python Library
```python
from vaultproxy import mask, restore

masked, vault = mask("My PAN is ABCPB1234F and email is alice@example.com")
print(masked)                  # My PAN is [PAN_1] and email is [EMAIL_1]
print(restore(masked, vault))  # My PAN is ABCPB1234F and email is alice@example.com
```
