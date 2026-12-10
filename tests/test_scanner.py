"""Fake keys are assembled at runtime so this repo never contains real-looking
secrets that would trip GitHub push protection or scan itself."""

import subprocess
import sys

import pytest

from secrets_guard.cli import main
from secrets_guard.entropy import shannon_entropy
from secrets_guard.scanner import mask, scan_path, scan_text

FAKES = {
    "AWS access key ID": "AKIA" + "IOSFODNN7EXAMPLE",
    "GitHub token": "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
    "Stripe secret key": "sk_live_" + "A1b2C3d4E5f6G7h8I9j0K1l2",
    "Telegram bot token": "123456789:" + "AbCdEfGhIj" * 3 + "AbCde",
    "Google API key": "AIza" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"[:35],
    "Slack token": "xoxb-" + "1234567890-abcdefghij",
    "Private key block": "-----BEGIN RSA " + "PRIVATE KEY-----",
}


@pytest.mark.parametrize("kind,secret", FAKES.items())
def test_detects_known_formats(kind, secret):
    findings = scan_text(f'value = "{secret}"', "f.py")
    assert [f.type for f in findings] == [kind]
    assert findings[0].line == 1


def test_secret_is_never_printed_in_full():
    secret = FAKES["GitHub token"]
    f = scan_text(secret)[0]
    assert secret not in f.masked
    assert f.masked.startswith("ghp_") and "****" in f.masked


def test_mask_short_values_fully_hidden():
    assert mask("abc123") == "******"


def test_high_entropy_assignment_flagged():
    findings = scan_text('db_password = "' + "q8Zr2vLx9T" + "pW4mNc7BhY" + '"')
    assert len(findings) == 1
    assert findings[0].type == "High-entropy secret"


def test_placeholders_and_env_lookups_ignored():
    assert scan_text('api_key = "your_api_key_goes_here"') == []
    assert scan_text('token = "<paste-token-here-please>"') == []
    assert scan_text('password = os.environ["PASSWORD_FROM_ENV"]') == []


def test_plain_text_not_flagged():
    assert scan_text("The quick brown fox jumps over the lazy dog") == []


def test_ignore_marker_skips_line():
    line = f'k = "{FAKES["AWS access key ID"]}"  # secrets-guard: ignore'
    assert scan_text(line) == []


def test_entropy_ordering():
    assert shannon_entropy("aaaaaaaa") < shannon_entropy("q8Zr2vLx9TpW")


def test_scan_path_skips_git_and_binary(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text(FAKES["GitHub token"])
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01" + FAKES["GitHub token"].encode())
    (tmp_path / "app.py").write_text(f'KEY = "{FAKES["GitHub token"]}"\n')
    findings = scan_path(tmp_path)
    assert [f.file.endswith("app.py") for f in findings] == [True]


def test_ignore_file_globs(tmp_path):
    (tmp_path / "fixtures").mkdir()
    (tmp_path / "fixtures" / "a.txt").write_text(FAKES["GitHub token"])
    (tmp_path / ".secretsguardignore").write_text("fixtures/*\n")
    assert scan_path(tmp_path) == []


def test_cli_exit_codes(tmp_path, capsys):
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "ok.py").write_text("print('hello')\n")
    assert main(["scan", str(clean)]) == 0

    dirty = tmp_path / "dirty"
    dirty.mkdir()
    (dirty / "bad.py").write_text(f'K = "{FAKES["Stripe secret key"]}"\n')
    assert main(["scan", str(dirty)]) == 1
    assert FAKES["Stripe secret key"] not in capsys.readouterr().out


def test_staged_scan_blocks_only_staged_content(tmp_path, monkeypatch):
    run = lambda *a: subprocess.run(a, cwd=tmp_path, check=True, capture_output=True)
    run("git", "init")
    (tmp_path / "bad.py").write_text(f'K = "{FAKES["GitHub token"]}"\n')
    monkeypatch.chdir(tmp_path)
    assert main(["scan", "--staged"]) == 0  # nothing staged yet
    run("git", "add", "bad.py")
    assert main(["scan", "--staged"]) == 1
