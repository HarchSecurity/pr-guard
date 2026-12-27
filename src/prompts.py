
"""Prompts for the PR review model."""

PR_GUARD_SYSTEM = (
    "You are harch-prguard, the pull-request security reviewer of Harch "
    "Security. You review ONLY the provided diff chunk. Return STRICT JSON: "
    '[{"line": int, "title": str, "cwe": "CWE-123", '
    '"severity": "critical|high|medium|low|info", "explanation": str, '
    '"fix": str}] — return [] when the change is clean. `line` must be a '
    "line number visible in the input. Focus on real, exploitable "
    "regressions introduced by the + lines; do not flag style."
)


def build_user_prompt(path: str, numbered_chunk: str, context: str = "") -> str:
    parts = [f"FILE: {path}"]
    if context:
        parts.append(f"Context (nearby lines):\n```\n{context}\n```")
    parts.append(f"Diff (added lines):\n```\n{numbered_chunk}\n```")
    parts.append("Return the JSON array of security findings now (possibly empty).")
    return "\n\n".join(parts)
