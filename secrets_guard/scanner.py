"""Core scanning logic: text, files, folders and staged git changes."""

import fnmatch
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .entropy import find_high_entropy
from .patterns import PATTERNS

IGNORE_MARKER = "secrets-guard: ignore"
IGNORE_FILE = ".secretsguardignore"
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox",
             ".pytest_cache", ".mypy_cache", ".ruff_cache", "site-packages"}
MAX_FILE_BYTES = 1_000_000


@dataclass
class Finding:
    file: str
    line: int
    type: str
    severity: str
    masked: str


def mask(secret: str) -> str:
    """Show just enough to recognise a secret, never the whole thing."""
    if len(secret) <= 12:
        return "*" * len(secret)
    return f"{secret[:4]}****{secret[-4:]}"


def _overlaps(span, taken):
    return any(span[0] < t[1] and t[0] < span[1] for t in taken)


def scan_text(text: str, filename: str = "<text>") -> list[Finding]:
    findings = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if IGNORE_MARKER in line:
            continue
        taken = []
        for pat in PATTERNS:
            for m in pat.regex.finditer(line):
                span = m.span()
                if _overlaps(span, taken):
                    continue
                taken.append(span)
                findings.append(Finding(filename, lineno, pat.name, pat.severity, mask(m.group())))
        for start, end in find_high_entropy(line):
            if _overlaps((start, end), taken):
                continue
            taken.append((start, end))
            findings.append(
                Finding(filename, lineno, "High-entropy secret", "medium", mask(line[start:end]))
            )
    return findings


def _is_binary(data: bytes) -> bool:
    return b"\x00" in data[:1024]


def scan_bytes(data: bytes, filename: str) -> list[Finding]:
    if len(data) > MAX_FILE_BYTES or _is_binary(data):
        return []
    return scan_text(data.decode("utf-8", errors="ignore"), filename)


def scan_file(path) -> list[Finding]:
    path = Path(path)
    try:
        return scan_bytes(path.read_bytes(), str(path))
    except OSError:
        return []


def _load_ignores(root: Path) -> list[str]:
    f = root / IGNORE_FILE
    if not f.is_file():
        return []
    lines = f.read_text(encoding="utf-8", errors="ignore").splitlines()
    return [ln.strip() for ln in lines if ln.strip() and not ln.startswith("#")]


def _ignored(rel: str, globs: list[str]) -> bool:
    return any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(os.path.basename(rel), g) for g in globs)


def scan_path(root) -> list[Finding]:
    root = Path(root)
    if root.is_file():
        return scan_file(root)
    globs = _load_ignores(root)
    findings = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.endswith(".egg-info")]
        for name in filenames:
            full = Path(dirpath) / name
            rel = os.path.relpath(full, root)
            if name == IGNORE_FILE or _ignored(rel, globs):
                continue
            findings.extend(scan_file(full))
    return findings


def scan_staged() -> list[Finding]:
    """Scan the content that is about to be committed (not the working tree)."""
    out = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM", "-z"],
        capture_output=True, check=True,
    ).stdout.decode()
    findings = []
    for name in filter(None, out.split("\0")):
        blob = subprocess.run(["git", "show", f":{name}"], capture_output=True)
        if blob.returncode == 0:
            findings.extend(scan_bytes(blob.stdout, name))
    return findings
