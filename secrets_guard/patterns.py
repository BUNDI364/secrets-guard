"""Known secret formats. Each pattern has a name, severity and compiled regex."""

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Pattern:
    name: str
    severity: str  # "high" or "medium"
    regex: re.Pattern


def _p(name: str, severity: str, expr: str) -> Pattern:
    return Pattern(name, severity, re.compile(expr))


# Order matters: more specific patterns come first, overlapping matches are dropped.
PATTERNS = [
    _p("Anthropic API key", "high", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    _p("OpenAI API key", "high", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}"),
    _p("AWS access key ID", "high", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    _p("GitHub token", "high", r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"),
    _p("GitHub fine-grained token", "high", r"\bgithub_pat_[A-Za-z0-9_]{50,}\b"),
    _p("Stripe secret key", "high", r"\b[sr]k_(?:live|test)_[0-9a-zA-Z]{24,}\b"),
    _p("Telegram bot token", "high", r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"),
    _p("Google API key", "high", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    _p("Slack token", "high", r"\bxox[baprs]-[0-9A-Za-z-]{10,}"),
    _p(
        "Private key block",
        "high",
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----",
    ),
    _p(
        "JSON Web Token",
        "medium",
        r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    ),
]
