# VaultProxy Installation, Demo Workbench, and Docker Guide

> **Version note:** PyPI currently hosts `0.3.5`, which predates the PR #13–#15 and final-round fixes. Until a human maintainer publishes `0.4.0` to PyPI, install from GitHub (`@final` for this PR, or `@main` once merged).

Run all install commands in your **terminal shell**, not inside Python (`>>>`). If you see a `SyntaxError` after typing `pip` or `uv`, type `exit()` first to leave Python and run the command in your terminal.

## 1. Requirements

- **Core (text only):** Python **3.11 or newer**.
- **Images and PDFs (`vision,pdf`):** Python **3.11 or 3.12** (required because `rapidocr-onnxruntime>=1.3.0` only supports Python `<3.13` and `pillow>=13.0.0` requires `>=3.11`).
- **Optional OS packages:** `libzbar0` (faster QR/barcode decoding; OpenCV fallback still runs for QRs if missing), `tesseract-ocr` (only if `VISION_OCR_BACKEND=tesseract`), and `poppler-utils` (only if `pypdfium2` is missing).

## 2. Install from GitHub (CLI tool)

Install [uv](https://docs.astral.sh/uv/) if you do not already have it, then install VaultProxy as an isolated command-line tool:

```bash
uv tool install --python 3.12 "vaultproxy[vision,pdf] @ git+https://github.com/aniketchaudharyaa113/VaultProxy.git@final"
vaultproxy version
```

For text-only without images or PDFs, drop `[vision,pdf]`. If your terminal says `vaultproxy: command not found`, run:

```bash
uv tool update-shell
```

Then close and reopen your terminal and try `vaultproxy version` again.

## 3. Use it in Python code

Create a virtual environment, activate it, and install VaultProxy inside it:

```bash
uv venv --python 3.12 .venv
```

Activate the virtual environment for your shell:
- **bash / zsh (Linux, macOS):** `source .venv/bin/activate`
- **fish (Linux, macOS):** `source .venv/bin/activate.fish`
- **Windows (PowerShell):** `.venv\Scripts\Activate.ps1`

Then install the package:

```bash
uv pip install "vaultproxy[vision,pdf] @ git+https://github.com/aniketchaudharyaa113/VaultProxy.git@final"
```

If you prefer standard `pip` instead of `uv`, create the virtual environment with `python3.12 -m venv` (because `uv venv` does not include `pip`), activate it as shown above, and install with `python -m pip`:

```bash
python3.12 -m venv .venv
source .venv/bin/activate   # fish: source .venv/bin/activate.fish | Win PS: .venv\Scripts\Activate.ps1
python -m pip install "vaultproxy[vision,pdf] @ git+https://github.com/aniketchaudharyaa113/VaultProxy.git@final"
```

For core text-only use on Python 3.11+, drop `[vision,pdf]`.

## 4. Arch Linux

Arch Linux manages system Python packages through `pacman`, so running `pip install` globally triggers an `error: externally-managed-environment` message. Install `uv` with `pacman` and use `uv tool` instead:

```bash
sudo pacman -S uv
uv tool install --python 3.12 "vaultproxy[vision,pdf] @ git+https://github.com/aniketchaudharyaa113/VaultProxy.git@final"
```

## 5. Windows

> CI runs Windows jobs for core text functionality; `[vision,pdf]` is untested on Windows. Also, the built-in terminal approval prompt in `ToolApprovalGuard` denies write calls on Windows (`terminal_unsupported`) unless you supply a custom `approval_callback`.

In PowerShell or Command Prompt (using the Python launcher for Python 3.12):

```powershell
py -3.12 -m venv vp
vp\Scripts\pip install "git+https://github.com/aniketchaudharyaa113/VaultProxy.git@final"
vp\Scripts\vaultproxy check "PAN ABCPB1234F"
```

For additional OS-specific details and compatibility notes, see [`COMPATIBILITY.md`](COMPATIBILITY.md).

## 6. Quick check

Run a local dry run (no API key or running server needed):

```bash
vaultproxy check "PAN ABCPB1234F"
```

Expected output:

```text
=== VaultProxy Check (Dry Run) ===
Detected entities (1 total): PAN: 1

--- Masked Output ---
PAN [PAN_1]
```

Note: `vaultproxy check --file <path>` reads **text files only, not PDFs**. For PDFs, enable `VISION_ENABLED=true` and send the PDF through the proxy or the `/demo` Antardhan Vision tab below.

## 7. Try the interactive `/demo` Workbench

The demo uses a **bundled mock upstream server** (`demo/mock_upstream.py`) that echoes back what VaultProxy sent it. **The mock upstream is NOT a real AI** — it never sends your data anywhere.

### Clone and install (with your venv active)

```bash
git clone -b final https://github.com/aniketchaudharyaa113/VaultProxy.git
cd VaultProxy
uv venv --python 3.12 .venv
source .venv/bin/activate   # fish: source .venv/bin/activate.fish | Win PS: .venv\Scripts\Activate.ps1
uv pip install -e ".[dev,dev-vision]"
```

### Terminal 1 — Start the mock upstream (not a real AI)

```bash
source .venv/bin/activate
python -m uvicorn demo.mock_upstream:app --host 127.0.0.1 --port 8001
```

### Terminal 2 — Start VaultProxy with Demo Mode and Vision enabled

```bash
source .venv/bin/activate
UPSTREAM_BASE_URL=http://127.0.0.1:8001 DEMO_MODE=true VISION_ENABLED=true GEMMA_BACKEND=off vaultproxy run --host 127.0.0.1 --port 8000
```

*(On Windows PowerShell: `$env:UPSTREAM_BASE_URL="http://127.0.0.1:8001"; $env:DEMO_MODE="true"; $env:VISION_ENABLED="true"; $env:GEMMA_BACKEND="off"; vaultproxy run --host 127.0.0.1 --port 8000`.)*

### Open `/demo` in your browser

Visit `http://127.0.0.1:8000/demo`. (If `VAULT_AUTH_TOKEN` is set in `.env`, the browser prompts for it on data requests.)

- **Live Text Proxy:** click **Loan PII** (synthetic Aadhaar, PAN, IFSC, mobile, and UPI values) or paste `My PAN is ABCPB1234F and email is alice@example.com`, keep **VaultProxy Active** checked, and run. **What Cloud Saw** shows placeholders only; **Restored Client Reply** shows the original fake text. Open **Cloud Leak Compare** for side-by-side Proxy OFF vs. Proxy ON.
- **Antardhan Vision (image & QR):** click **1. Bank Statement** (`demo/vision_samples/01_sample_bank_statement.png`) and **Scan & Mask Image** to inspect redacted `[TYPE_N]` boxes and self-attack re-OCR output. Then try **3. QR + Injection** (`demo/vision_samples/03_sample_qr_injection.png`) with `Redact [QR_N]` vs. `Block Suspicious` (HTTP `503`).
- **PDF masking:** generate a synthetic fake PDF and upload it on the **Antardhan Vision** tab:

```bash
python -c "from PIL import Image; Image.open('demo/vision_samples/01_sample_bank_statement.png').convert('RGB').save('sample_fake.pdf', 'PDF')"
```

Remove `sample_fake.pdf` when finished. Note that flattened downloadable PDFs and label-based `NAME`/`DOB`/`ADDRESS` text-layer redaction are enabled in `/demo/vision-run`, whereas real proxy API routes run rule detectors plus optional Gemma SLM on selectable PDF text layers.

Before/after outputs produced on the bundled synthetic `SAMPLE` PNGs (fake data only):

![Antardhan Vision bank statement redaction before and after](images/demo-bank-statement-redaction.png)

![Antardhan Vision QR and prompt injection redaction before and after](images/demo-qr-injection-redaction.png)

## 8. Docker

```bash
docker build -t vaultproxy:latest .
docker run --rm vaultproxy:latest check "Sample PAN ABCPB1234F"
docker run --rm vaultproxy:latest check --image /app/demo/vision_samples/01_sample_bank_statement.png --json
```

Demo stack with Compose (starts both VaultProxy and `mock-upstream` on `http://127.0.0.1:8000/demo`):

```bash
DEMO_MODE=true VISION_ENABLED=true UPSTREAM_BASE_URL=http://mock-upstream:8001 \
  docker compose --profile demo up --build -d
docker compose --profile demo down
```

## 9. Troubleshooting

- **`error: externally-managed-environment` (Arch Linux / PEP 668):** the OS blocks system-wide `pip`. Create a virtual environment first (`uv venv --python 3.12 .venv` and activate it), then install inside it.
- **Commands fail with `SyntaxError` after typing `pip ...`:** you typed a shell command inside the Python REPL (`>>>`). Type `exit()` first, then run commands in your terminal shell.
- **`No matching distribution found for rapidocr-onnxruntime>=1.3.0` on Python 3.13 / 3.14:** `[vision]`, `[pdf]`, and `[dev-vision]` require Python 3.11–3.12. Create the venv with `uv venv --python 3.12 .venv`.
- **`address already in use` on port `8000` (or `8001`):** another VaultProxy or process is already bound to that port. Stop the old process or pass `--port 8010` (and update your client `base_url`).
- **Images or PDFs are not scanned:** `VISION_ENABLED` defaults to `false`. Set `VISION_ENABLED=true` when starting the proxy and make sure `[vision,pdf]` extras are installed.
- **Country IDs missing (e.g., UK NINO/NHS, EU VAT, BR CPF):** default `VAULT_LOCALES` is `in,us,global`. Set `VAULT_LOCALES=all` (or list the packs you need).
