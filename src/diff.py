
"""Unified-diff parsing and file filtering."""
from __future__ import annotations

import re

CODE_EXTENSIONS = (".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".java",
                   ".rb", ".php", ".cs", ".c", ".cpp", ".rs", ".kt", ".swift")

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def filter_code_files(path: str) -> bool:
    return path.endswith(CODE_EXTENSIONS) and not path.startswith("vendor/")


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
