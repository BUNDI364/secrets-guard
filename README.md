# Secrets Guard

![CI](https://github.com/BUNDI364/secrets-guard/actions/workflows/ci.yml/badge.svg)

A small Python tool that finds leaked API keys, tokens and passwords in your code **before** they reach GitHub. Zero dependencies.

## Why

A secret pushed to a public repo is usually scraped by bots within minutes. Removing it in a later commit does not help, because it stays in the git history. The only safe fix is to stop it from being committed, and to rotate any key that leaks.

## Features

- **Known formats:** AWS, GitHub, Stripe, Telegram, Google, Slack, OpenAI, Anthropic keys, JWTs and private key blocks
- **Entropy detection:** flags random-looking values assigned to names like `password`, `token`, `api_key`, even when no known format matches
- **Pre-commit hook:** scans only what is staged and blocks the commit
- **Masked output:** secrets are never printed in full
- **Exit codes and JSON:** drops straight into CI

## Install

```bash
git clone https://github.com/BUNDI364/secrets-guard.git
cd secrets-guard
pip install -e .
```

## Usage

```bash
secrets-guard scan .             # scan a folder
secrets-guard scan app.py        # scan one file
secrets-guard scan . --json      # JSON output
secrets-guard scan --staged      # scan what is about to be committed
secrets-guard install-hook       # block leaky commits automatically
```

Example output:

```
Found 2 potential secret(s):

  [HIGH  ] config.py:4  GitHub token  (ghp_****r8Zq)
  [MEDIUM] settings.py:11  High-entropy secret  (q8Zr****Y7wK)
```

Exit code is `0` when clean, `1` when something is found, `2` on error.

## Handling false positives

- Add `# secrets-guard: ignore` to a line
- Or list paths in a `.secretsguardignore` file in the scan root (glob patterns, one per line)

## If you leaked a real secret

1. **Rotate it immediately** at the provider. Deleting it from the code is not enough.
2. Move it into an environment variable or a `.env` file listed in `.gitignore`.
3. Check the provider's logs for misuse.

## How it works

| Module | Job |
|---|---|
| `patterns.py` | Regexes for known secret formats |
| `entropy.py` | Shannon entropy check on suspicious assignments, with placeholder filtering |
| `scanner.py` | Walks files, skips `.git`, binaries and large files, reads staged content from git |
| `report.py` | Masked text and JSON output |
| `cli.py` | `scan` and `install-hook` commands |

## Roadmap

- [ ] Scan full git history
- [ ] AI verdict layer: classify findings as real, test key or false positive
- [ ] `--fix` mode: move secrets to `.env` and update `.gitignore`

## Development

```bash
pip install -e ".[dev]"
pytest
```

## License

MIT
