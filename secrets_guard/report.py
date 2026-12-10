"""Output formatting. Secrets are always masked."""

import json
from dataclasses import asdict


def format_text(findings) -> str:
    if not findings:
        return "No secrets found."
    lines = [f"Found {len(findings)} potential secret(s):", ""]
    for f in sorted(findings, key=lambda x: (x.file, x.line)):
        lines.append(f"  [{f.severity.upper():6}] {f.file}:{f.line}  {f.type}  ({f.masked})")
    lines += [
        "",
        "If a real secret was exposed, rotate it now. Deleting it from the code is not enough.",
        "False positive? Add '# secrets-guard: ignore' to that line.",
    ]
    return "\n".join(lines)


def format_json(findings) -> str:
    return json.dumps([asdict(f) for f in findings], indent=2)
