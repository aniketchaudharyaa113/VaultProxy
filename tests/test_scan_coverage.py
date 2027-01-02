"""Tests for Task 1.4: `vaultproxy scan` source coverage, binaries, ignore file, zero-file warning."""

from __future__ import annotations

import json

import pytest

from vaultproxy.cli import main

SOURCE_EXTENSIONS = [
    ".py",
    ".js",
    ".ts",
    ".jsx",
    ".tsx",
    ".go",
    ".java",
    ".rb",
    ".php",
    ".rs",
    ".cs",
    ".md",
    ".csv",
    ".sql",
    ".log",
]


@pytest.mark.parametrize("ext", SOURCE_EXTENSIONS)
def test_scan_covers_common_source_and_text_extensions(tmp_path, capsys, ext: str) -> None:
    fake_tok = "sk-" + "proj-" + "a1b2c3d4e5f6g7h8i9j0k1l2m3"
    target = tmp_path / f"sample{ext}"
    target.write_text(f"config = '{fake_tok}'\n", encoding="utf-8")

    rc = main(["scan", str(tmp_path), "--json", "--fail-on-secrets"])
    data = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert data["files_scanned"] == 1
    assert data["files_with_findings"] == 1
    assert any(str(target) in p for p in data["findings"])


def test_scan_skips_binaries_and_oversized_and_reports_them(tmp_path, capsys) -> None:
    clean = tmp_path / "app.py"
    clean.write_text("x = 1\n", encoding="utf-8")

    binary = tmp_path / "blob.log"
    binary.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + b"sk-" + b"proj-" + b"a" * 30)

    # Round 5 scans text files 1-20 MB in overlapping chunks; test the real 20 MB ceiling.
    oversized = tmp_path / "huge.log"
    oversized.write_bytes(b"a" * (20 * 1024 * 1024 + 100))

    rc = main(["scan", str(tmp_path), "--json"])
    data = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert data["files_scanned"] == 1
    assert data["skipped_count"] >= 2
    reasons = {item["reason"] for item in data["skipped_files"]}
    assert "binary" in reasons
    assert "too_large" in reasons


def test_scan_respects_vaultproxyignore(tmp_path, capsys) -> None:
    fake_tok = "gh" + "p_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8"
    (tmp_path / ".vaultproxyignore").write_text(
        "# Ignore fixtures and generated logs\nignored.py\nfixtures/\n*.snap.ts\n",
        encoding="utf-8",
    )
    (tmp_path / "ignored.py").write_text(f'TOKEN = "{fake_tok}"\n', encoding="utf-8")
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    (fixtures / "fake.js").write_text(f'const token = "{fake_tok}";\n', encoding="utf-8")
    (tmp_path / "foo.snap.ts").write_text(f'const token = "{fake_tok}";\n', encoding="utf-8")

    real_file = tmp_path / "real.py"
    real_file.write_text("hello = 'world'\n", encoding="utf-8")

    rc = main(["scan", str(tmp_path), "--json", "--fail-on-secrets"])
    data = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert data["files_scanned"] == 1
    assert data["files_with_findings"] == 0
    assert any(item["reason"] == "ignored" for item in data["skipped_files"])


def test_scan_warns_clearly_on_zero_files_scanned(tmp_path, capsys) -> None:
    (tmp_path / "data.bin").write_bytes(b"\x00\x01\x02")
    rc = main(["scan", str(tmp_path)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "[WARN]" in out
    assert "[PASS]" not in out
    assert "0 files scanned" in out

    rc_json = main(["scan", str(tmp_path), "--json"])
    data = json.loads(capsys.readouterr().out)
    assert rc_json == 0
    assert data["files_scanned"] == 0
    assert data.get("warning") == "no_files_scanned"
