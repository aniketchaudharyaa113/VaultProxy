"""Phase 4 failing-first tests for --protect-env and staged git pre-commit hook.

All synthetic secrets are constructed via string concatenation so secret
scanners do not flag the test file.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

from vaultproxy.cli import main
from vaultproxy.config import reload_settings, settings
from vaultproxy.known_secrets import clear_known_secrets_cache


def _git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["GIT_AUTHOR_NAME"] = "Test"
    env["GIT_AUTHOR_EMAIL"] = "test@example.com"
    env["GIT_COMMITTER_NAME"] = "Test"
    env["GIT_COMMITTER_EMAIL"] = "test@example.com"
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        env=env,
        text=True,
        capture_output=True,
        check=check,
    )


def _init_git_repo(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    _git(path, "init")
    _git(path, "config", "core.autocrlf", "false")
    return path


def test_run_protect_env_sets_known_secrets_and_never_logs_values(
    tmp_path: Path, capsys
) -> None:
    secret_val = "cobalt-" + "quartz-" + "9941-" + "maple"
    env_file = tmp_path / "app.env"
    env_file.write_text(f"CUSTOM_APP_TOKEN={secret_val}\nSHORT=abc\n", encoding="utf-8")

    old_file = settings.VAULT_KNOWN_SECRETS_FILE
    old_env = os.environ.get("VAULT_KNOWN_SECRETS_FILE")
    try:
        with patch("uvicorn.run") as mock_uvicorn:
            rc = main(
                [
                    "run",
                    "--upstream",
                    "http://127.0.0.1:8001",
                    "--protect-env",
                    str(env_file),
                    "--port",
                    "8123",
                ]
            )
        assert rc == 0
        assert mock_uvicorn.call_count == 1
        assert Path(settings.VAULT_KNOWN_SECRETS_FILE).resolve() == env_file.resolve()
        assert Path(os.environ["VAULT_KNOWN_SECRETS_FILE"]).resolve() == env_file.resolve()
        captured = capsys.readouterr()
        assert secret_val not in captured.out
        assert secret_val not in captured.err
        assert "1" in captured.err
    finally:
        if old_env is None:
            os.environ.pop("VAULT_KNOWN_SECRETS_FILE", None)
        else:
            os.environ["VAULT_KNOWN_SECRETS_FILE"] = old_env
        settings.VAULT_KNOWN_SECRETS_FILE = old_file
        clear_known_secrets_cache()
        reload_settings()


def test_run_protect_env_missing_or_directory_fails_closed(
    tmp_path: Path, capsys
) -> None:
    missing = tmp_path / "nope.env"
    with patch("uvicorn.run") as mock_uvicorn:
        assert main(["run", "--upstream", "http://127.0.0.1:8001", "--protect-env", str(missing)]) == 1
        assert mock_uvicorn.call_count == 0
    err = capsys.readouterr().err
    assert "not found" in err.lower() or "missing" in err.lower()

    with patch("uvicorn.run") as mock_uvicorn:
        assert main(["run", "--upstream", "http://127.0.0.1:8001", "--protect-env", str(tmp_path)]) == 1
        assert mock_uvicorn.call_count == 0


def test_wrap_protect_env_passes_only_to_proxy_and_fails_on_missing(
    tmp_path: Path, capsys
) -> None:
    secret_val = "amber-" + "cedar-" + "4410-" + "ridge"
    env_file = tmp_path / "agent.env"
    env_file.write_text(f"SERVICE_SECRET={secret_val}\n", encoding="utf-8")

    fake_agent = tmp_path / "fake_agent.py"
    fake_agent.write_text("import sys; sys.exit(0)\n", encoding="utf-8")

    # Missing file must fail before launching proxy or agent.
    with (
        patch("shutil.which", return_value=str(fake_agent)),
        patch("subprocess.Popen") as mock_popen,
        patch("subprocess.run") as mock_run,
    ):
        rc = main(["wrap", "claude", "--protect-env", str(tmp_path / "missing.env")])
    assert rc == 1
    assert mock_popen.call_count == 0
    assert mock_run.call_count == 0

    fake_proc = MagicMock()
    fake_proc.poll.return_value = None
    fake_completed = MagicMock(returncode=0)

    with (
        patch("shutil.which", return_value=str(fake_agent)),
        patch("vaultproxy.wrap._wait_for_health", return_value=True),
        patch("vaultproxy.wrap._stop_proxy"),
        patch("subprocess.Popen", return_value=fake_proc) as mock_popen,
        patch("subprocess.run", return_value=fake_completed) as mock_run,
    ):
        rc = main(["wrap", "claude", "--protect-env", str(env_file), "--", "--version"])
    assert rc == 0
    proxy_env = mock_popen.call_args.kwargs["env"]
    child_env = mock_run.call_args.kwargs["env"]
    assert Path(proxy_env["VAULT_KNOWN_SECRETS_FILE"]).resolve() == env_file.resolve()
    assert "VAULT_KNOWN_SECRETS_FILE" not in child_env
    assert secret_val not in json.dumps(child_env)
    captured = capsys.readouterr()
    assert secret_val not in captured.out
    assert secret_val not in captured.err


def test_scan_staged_checks_only_index_and_never_prints_secrets(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    repo = _init_git_repo(tmp_path / "repo")
    monkeypatch.chdir(repo)

    gh_tok = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"
    secret_file = repo / "config.txt"
    clean_file = repo / "notes.md"

    # Case 1: staged clean version, unstaged working-tree secret -> must PASS (0 findings).
    secret_file.write_text("setting=hello\n", encoding="utf-8")
    _git(repo, "add", "config.txt")
    secret_file.write_text(f"token={gh_tok}\n", encoding="utf-8")
    rc = main(["scan", "--staged", "--fail-on-secrets", "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["files_scanned"] == 1
    assert data["files_with_findings"] == 0
    assert gh_tok not in json.dumps(data)

    # Case 2: staged secret, cleaned working tree -> must FAIL without printing secret.
    _git(repo, "add", "config.txt")
    secret_file.write_text("setting=cleaned_in_worktree\n", encoding="utf-8")
    rc = main(["scan", "--staged", "--fail-on-secrets"])
    out = capsys.readouterr()
    assert rc == 1
    assert "config.txt" in out.out
    assert "SECRET" in out.out
    assert gh_tok not in out.out
    assert gh_tok not in out.err

    # Also verify --json output never contains raw secret value.
    rc = main(["scan", "--staged", "--fail-on-secrets", "--json"])
    jraw = capsys.readouterr().out
    assert rc == 1
    assert gh_tok not in jraw
    parsed = json.loads(jraw)
    assert parsed["files_with_findings"] == 1
    assert "config.txt" in parsed["findings"]
    assert parsed["findings"]["config.txt"]["SECRET"] >= 1

    # Case 3: staged .vaultproxyignore skips ignored staged path.
    # (Unstaged worktree .vaultproxyignore must NOT suppress staged scan; tested in test_round5_fixes.py.)
    (repo / ".vaultproxyignore").write_text("config.txt\n", encoding="utf-8")
    _git(repo, "add", ".vaultproxyignore")
    clean_file.write_text("ordinary documentation\n", encoding="utf-8")
    _git(repo, "add", "notes.md")
    rc = main(["scan", "--staged", "--fail-on-secrets", "--json"])
    jdata = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert jdata["files_with_findings"] == 0

    # Case 4: unusual extensionless staged file with secret is still scanned.
    _git(repo, "rm", "--cached", "-f", ".vaultproxyignore")
    (repo / ".vaultproxyignore").unlink()
    extless = repo / "credentials_blob"
    extless.write_text(f"API_TOKEN={gh_tok}\n", encoding="utf-8")
    _git(repo, "rm", "--cached", "-f", "config.txt")
    _git(repo, "add", "credentials_blob")
    rc = main(["scan", "--staged", "--fail-on-secrets"])
    out2 = capsys.readouterr()
    assert rc == 1
    assert "credentials_blob" in out2.out
    assert gh_tok not in out2.out

    # Case 5: binary staged file fails closed by default (Task 1); passes only with --allow-unscanned.
    bin_file = repo / "blob.dat"
    bin_file.write_bytes(b"\x00\x01\x02" + gh_tok.encode("ascii"))
    _git(repo, "rm", "--cached", "-f", "credentials_blob")
    _git(repo, "add", "blob.dat")
    rc = main(["scan", "--staged", "--fail-on-secrets", "--json"])
    jbin = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert any(s["reason"] == "binary" for s in jbin["unscanned_files"])
    rc_override = main(["scan", "--staged", "--fail-on-secrets", "--allow-unscanned", "--json"])
    jbin_ov = json.loads(capsys.readouterr().out)
    assert rc_override == 0
    assert any(s["reason"] == "binary" for s in jbin_ov["skipped_files"])


def test_hook_install_blocks_secret_commit_and_uninstall_respects_foreign_hook(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    repo = _init_git_repo(tmp_path / "repo")
    monkeypatch.chdir(repo)

    rc = main(["hook", "install"])
    assert rc == 0
    hook_path = repo / ".git" / "hooks" / "pre-commit"
    assert hook_path.is_file()
    if os.name != "nt":
        assert hook_path.stat().st_mode & stat.S_IXUSR
    hook_text = hook_path.read_text(encoding="utf-8")
    assert "vaultproxy-managed-hook" in hook_text
    assert "--staged" in hook_text
    assert "--fail-on-secrets" in hook_text

    # Re-installing over a foreign hook without --force must refuse.
    hook_path.write_text("#!/bin/sh\necho custom\n", encoding="utf-8")
    assert main(["hook", "install"]) == 1
    assert "custom" in hook_path.read_text(encoding="utf-8")

    # Uninstall must refuse to delete foreign hook.
    assert main(["hook", "uninstall"]) == 1
    assert hook_path.is_file()

    # Install with --force replaces it, executes on real git commit, and uninstall removes it.
    assert main(["hook", "install", "--force"]) == 0
    assert "vaultproxy-managed-hook" in hook_path.read_text(encoding="utf-8")
    if os.name != "nt":
        gh_tok = "ghp_" + "z9Y8x7W6v5U4t3S2r1Q0p9O8n7M6"
        (repo / "leak.txt").write_text(f"tok={gh_tok}\n", encoding="utf-8")
        _git(repo, "add", "leak.txt")
        commit_res = _git(repo, "commit", "-m", "should block", check=False)
        assert commit_res.returncode != 0
        assert gh_tok not in commit_res.stdout
        assert gh_tok not in commit_res.stderr
        assert "SECRET" in commit_res.stdout or "SECRET" in commit_res.stderr
    assert main(["hook", "uninstall"]) == 0
    assert not hook_path.exists()
