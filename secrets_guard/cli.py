import argparse
import os
import stat
import subprocess
import sys

from . import __version__
from .report import format_json, format_text
from .scanner import scan_path, scan_staged

HOOK_TEMPLATE = """#!/bin/sh
# Installed by secrets-guard
"{python}" -m secrets_guard scan --staged || {{
  echo "Commit blocked by secrets-guard. Remove the secret and rotate it." >&2
  exit 1
}}
"""


def install_hook() -> int:
    try:
        git_dir = subprocess.run(
            ["git", "rev-parse", "--git-dir"], capture_output=True, text=True, check=True
        ).stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        print("Not inside a git repository.", file=sys.stderr)
        return 2
    hook = os.path.join(git_dir, "hooks", "pre-commit")
    os.makedirs(os.path.dirname(hook), exist_ok=True)
    with open(hook, "w") as fh:
        fh.write(HOOK_TEMPLATE.format(python=sys.executable))
    os.chmod(hook, os.stat(hook).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"Pre-commit hook installed at {hook}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="secrets-guard", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a folder, a file, or staged git changes")
    scan.add_argument("path", nargs="?", default=".")
    scan.add_argument("--staged", action="store_true", help="scan only what is staged for commit")
    scan.add_argument("--json", action="store_true", help="machine-readable output")

    sub.add_parser("install-hook", help="install a git pre-commit hook in this repo")

    args = parser.parse_args(argv)

    if args.command == "install-hook":
        return install_hook()

    try:
        findings = scan_staged() if args.staged else scan_path(args.path)
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        print(f"Scan failed: {exc}", file=sys.stderr)
        return 2

    print(format_json(findings) if args.json else format_text(findings))
    return 1 if findings else 0
