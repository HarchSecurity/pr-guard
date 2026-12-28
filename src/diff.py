
"""Unified-diff parsing and file filtering."""
from __future__ import annotations

import re

CODE_EXTENSIONS = (".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".java",
                   ".rb", ".php", ".cs", ".c", ".cpp", ".rs", ".kt", ".swift")

# Security-relevant non-code files the rule corpus covers (container rules,
# supply-chain shell rules). Without these, the Dockerfile/compose rules
# would be dead code.
SPECIAL_NAMES = ("dockerfile", "docker-compose", "compose")
SHELL_EXTENSIONS = (".sh", ".bash")

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def filter_code_files(path: str) -> bool:
    if path.startswith("vendor/"):
        return False
    if path.endswith(CODE_EXTENSIONS):
        return True
    base = path.rsplit("/", 1)[-1].lower()
    if base in SPECIAL_NAMES or base.startswith("dockerfile"):
        return True
    if base.endswith(SHELL_EXTENSIONS):
        return True
    if base.endswith((".yml", ".yaml")) and "compose" in base:
        return True
    return False


def parse_diff(path: str, patch: str) -> list[dict]:
    """Split a GitHub patch into hunks: [{path, start_line, content}]."""
    if not patch:
        return []
    hunks, current, start = [], None, 0
    for line in patch.splitlines():
        m = HUNK_RE.match(line)
        if m:
            if current:
                hunks.append({"path": path, "start_line": start, "content": current})
            current, start = [], int(m.group(1))
        elif current is not None:
            current.append(line)
    if current:
        hunks.append({"path": path, "start_line": start, "content": "\n".join(current)})
    return hunks


def hunk_text(hunk: dict, added_only: bool = True) -> str:
    """Added lines with real line numbers as ``"<line-no>: <code>"``.

    Context lines are kept only when ``added_only=False`` (used by the
    model prompt builder so the reviewer sees surrounding code).
    """
    out, line = [], hunk["start_line"]
    for raw in hunk["content"].splitlines():
        if raw.startswith("+"):
            out.append(f"{line}: {raw[1:]}")
            line += 1
        elif raw.startswith("-"):
            pass
        elif added_only:
            line += 1
        else:
            out.append(f"{line}: {raw}")
            line += 1
    return "\n".join(out)
