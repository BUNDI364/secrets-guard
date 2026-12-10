"""Catch secrets that match no known format: random-looking values assigned to
suspicious names like `password`, `token` or `api_key`."""

import math
import re
from collections import Counter

ASSIGNMENT = re.compile(
    r"""(?ix)
    (?:secret|token|passw(?:or)?d|pwd|api[_-]?key|auth|credential|private[_-]?key)
    [\w-]*["']?\s*[:=]\s*
    ["']([^"'\s]{16,})["']
    """
)

PLACEHOLDER_HINTS = (
    "example", "changeme", "your_", "your-", "xxxx", "placeholder",
    "<", ">", "${", "{{", "environ", "getenv", "dummy", "sample",
)

MIN_ENTROPY = 3.5


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    total = len(value)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


CODE_REFERENCE = re.compile(r"^[A-Za-z_]+(?:[.:/][A-Za-z_]+)+$")


def is_placeholder(value: str) -> bool:
    low = value.lower()
    if CODE_REFERENCE.match(value):  # e.g. "package.module:function"
        return True
    if any(hint in low for hint in PLACEHOLDER_HINTS):
        return True
    return len(set(value)) <= 2


def find_high_entropy(line: str):
    """Yield (start, end) spans of random-looking values in a single line."""
    for m in ASSIGNMENT.finditer(line):
        value = m.group(1)
        if is_placeholder(value):
            continue
        if shannon_entropy(value) >= MIN_ENTROPY:
            yield m.start(1), m.end(1)
