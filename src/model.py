
"""Review-model client with an offline heuristic fallback."""
from __future__ import annotations

import json
import os
import re
import urllib.request

from .diff import hunk_text
from .prompts import PR_GUARD_SYSTEM, build_user_prompt

HEURISTICS = [
    (r"\bpassword\s*=\s*[\'\"]?[^\s\'\"]{6,}", "Hardcoded credential", "CWE-798", "high"),
    (r"eval\s*\(", "Dynamic eval of untrusted input", "CWE-95", "high"),
    (r"pickle\.loads\(", "Unsafe deserialization", "CWE-502", "high"),
    (r"shell\s*=\s*True", "Shell invocation with shell=True", "CWE-78", "medium"),
    (r"md5\s*\(|sha1\s*\(", "Weak hash algorithm", "CWE-327", "medium"),
    (r"verify\s*=\s*False", "TLS verification disabled", "CWE-295", "high"),
]


def heuristic_review(hunks: list[dict]) -> list[dict]:
    findings = []
    for h in hunks:
        for i, line in enumerate(hunk_text(h).splitlines()):
            for pattern, title, cwe, severity in HEURISTICS:
                if re.search(pattern, line, re.I):
                    findings.append({
                        "path": h["path"], "line": h["start_line"] + i,
                        "title": title, "cwe": cwe, "severity": severity,
                        "explanation": f"heuristic match in: {line.strip()[:120]}",
                        "fix": "see CWE guidance",
                    })
    return findings


def gateway_review(hunks: list[dict], api_url: str, api_key: str,
                   model_id: str) -> list[dict]:
    findings: list[dict] = []
    for h in hunks:
        body = json.dumps({
            "model": model_id,
            "messages": [
                {"role": "system", "content": PR_GUARD_SYSTEM},
                {"role": "user", "content": build_user_prompt(h["path"], hunk_text(h))},
            ],
            "max_tokens": 1024, "temperature": 0.1,
        }).encode()
        req = urllib.request.Request(
            api_url.rstrip("/") + "/v1/chat/completions", data=body,
            headers={"Authorization": f"Bearer {api_key}",
                     "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=90) as r:
            content = json.loads(r.read())["choices"][0]["message"]["content"]
        try:
            parsed = json.loads(content)
        except json.JSONDecodeError:
            continue
        for d in parsed if isinstance(parsed, list) else []:
            findings.append({
                "path": h["path"],
                "line": int(d.get("line", h["start_line"])),
                "title": str(d.get("title", "finding")),
                "cwe": str(d.get("cwe", "")),
                "severity": str(d.get("severity", "info")),
                "explanation": str(d.get("explanation", "")),
                "fix": str(d.get("fix", "")),
            })
    return findings


def review_hunks(hunks: list[dict]) -> list[dict]:
    api_url = os.environ.get("HARCH_API_URL", "")
    api_key = os.environ.get("HARCH_API_KEY", "")
    model_id = os.environ.get("HARCH_MODEL", "harch-prguard-v0.1")
    if api_url and api_key:
        return gateway_review(hunks, api_url, api_key, model_id)
    return heuristic_review(hunks)     # offline mode (CI, first-time users)
