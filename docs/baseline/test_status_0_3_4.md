# Baseline Before 0.3.4 Detector Expansion (2026-12-23)

Captured on branch `main` at commit `2198cab`.

## Version Inventory (Pre-0.3.4)
- `pyproject.toml`: `0.3.3`
- `vaultproxy/__init__.py`: `0.3.3`
- `demo/console/index.html`: pill `v0.3.3`, asset query strings `?v=0.3.3`
- `demo/index.html`: asset query string `?v=0.3.3`
- `packaging/arch/PKGBUILD`: `0.2.1` (drifted)
- `packaging/arch/.SRCINFO`: `0.2.1` (drifted)
- `packaging/debian/control`: `0.2.1` (drifted)
- `packaging/fedora/vaultproxy.spec`: `0.2.1` (drifted)
- `packaging/build_deb.py`: `0.2.1` (drifted)
- `packaging/build_rpm.py`: `0.2.1` (drifted)
- `packaging/homebrew/vaultproxy.rb`: `0.2.1` (drifted)
- `packaging/npm/package.json`: `0.2.1` (drifted)

## Test & Static Check Status (at `2198cab`)
- `pytest tests/ -q -o addopts=`: `291 passed, 1 skipped, 1 warning in 64.67s`
- `ruff check .`: `All checks passed!`
- `mypy vaultproxy/`: `Success: no issues found in 34 source files`
- `bench/RESULTS.md`: `dataset.json` 126/0/0, `heldout.jsonl` 9/0/0, `heldout_v2.jsonl` 37/0/0 (100.00% F1)
