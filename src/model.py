
"""Review-model client with an offline heuristic fallback.

The heuristic engine runs when no HARCH_API_URL/HARCH_API_KEY is configured
(offline mode: CI, first-time users). Each rule is (pattern, title, CWE,
severity, options); options keep precision high:

  - ``only_paths``: path globs the rule applies to (Dockerfile rules etc.)
  - ``not_paths`` : path globs exempted (tests, notebooks)
  - ``not_line``  : regex that suppresses the rule when it also matches

The first matching rule per line wins, so a single line cannot pile up
several findings. Findings carry the diff line number for inline comments.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import urllib.request

from .diff import hunk_text
from .prompts import PR_GUARD_SYSTEM, build_user_prompt

# (pattern, title, cwe, severity, options)
RULES: list[tuple[str, str, str, str, dict]] = [
    # ---------------------------------------------------------------- secrets
    (r"\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|"
     r"private[_-]?key|client[_-]?secret|auth[_-]?token)\s*[:=]\s*"
     r"[\'\"]?[^\s\'\"]{8,}",
     "Hardcoded credential", "CWE-798", "high", {}),
    (r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
     "Private key material in source", "CWE-798", "critical", {}),
    (r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}",
     "GitHub token committed", "CWE-798", "critical",
     {"not_line": r"GH_TOKEN|GITHUB_TOKEN|secrets\."}),
    (r"\bhf_[A-Za-z0-9]{20,}", "Hugging Face token committed", "CWE-798",
     "critical", {"not_line": r"secrets\.|HF_TOKEN"}),
    (r"\bsk-[A-Za-z0-9_-]{20,}", "OpenAI-style API key committed", "CWE-798",
     "critical", {"not_line": r"secrets\.|sk-\{|\$\{|\bexamples?\b"}),

    # ------------------------------------------------- injection & deserialization
    (r"\beval\s*\(", "Dynamic eval of untrusted input", "CWE-95", "high",
     {"not_line": r"ast\.literal_eval|safe_eval|literal_eval"}),
    (r"\bexec\s*\(", "Dynamic exec of untrusted input", "CWE-95", "high",
     {"not_line": r"executor|execute\b"}),
    (r"\bpickle\.loads?\s*\(", "Unsafe deserialization (pickle)", "CWE-502",
     "high", {}),
    (r"\byaml\.load\s*\((?![^)]*Loader\s*=)", "yaml.load without SafeLoader",
     "CWE-502", "high",
     {"not_line": r"SafeLoader|FullLoader|CSafeLoader"}),
    (r"\bmarshal\.loads?\s*\(", "Unsafe deserialization (marshal)", "CWE-502",
     "high", {}),
    (r"subprocess\.(call|run|Popen|check_output)\s*\([^)]*shell\s*=\s*True",
     "Shell invocation with shell=True", "CWE-78", "medium",
     {"not_line": r"shlex\.quote|shell=False"}),
    (r"\bos\.(system|popen)\s*\(", "Shell invocation via os.system/popen",
     "CWE-78", "medium", {}),

    # ------------------------------------------------------------- cryptography
    (r"\b(md5|sha1)\s*\(", "Weak hash algorithm (MD5/SHA-1)", "CWE-327",
     "medium", {"not_paths": ["**/test*", "**/*_test.py"],
                "not_line": r"\b(benchmark|legacy|compat)\b"}),
    (r"\bDES\b|\b3DES\b|MODE_ECB", "Weak cipher (DES/3DES/ECB mode)",
     "CWE-327", "high", {}),
    (r"\bsecrets?\.token_(urlsafe|hex)\s*\(\s*[01]?\s*\)",
     "Insufficient entropy in random token", "CWE-338", "medium", {}),
    (r"\brandom\.(random|randint|choice|randrange)\s*\(",
     "Non-cryptographic RNG used", "CWE-338", "low",
     {"not_paths": ["**/test*", "**/*_test.py", "**/notebooks/**"]}),

    # ------------------------------------------------------------ TLS & network
    (r"verify\s*=\s*False", "TLS verification disabled", "CWE-295", "high", {}),
    (r"InsecureRequestWarning|disable_warnings\s*\(",
     "TLS warnings suppressed", "CWE-295", "medium", {}),
    (r"\brequests\.(get|post|put|delete|head|patch)\s*\(\s*[\'\"]http:",
     "Plaintext HTTP request", "CWE-319", "medium", {}),
    (r"ssl\._create_unverified_context|ssl\.CERT_NONE",
     "TLS certificate check disabled", "CWE-295", "high", {}),

    # ------------------------------------------------------------ SQL & templates
    (r"execute\w*\s*\(\s*f[\'\"]"
     r"|execute\w*\s*\(\s*[\'\"][^\'\"]*[\'\"]\s*[%+]",
     "SQL query built by string concatenation/format", "CWE-89", "high",
     {"not_line": r"parameter[s]?\s*=|executemany|\bparams\b"}),
    (r"\brender_template_string\s*\(",
     "Template string rendered (injection risk)", "CWE-1336", "medium", {}),
    (r"\.innerHTML\s*=", "Assignment to innerHTML (XSS risk)", "CWE-79",
     "medium", {}),
    (r"\bdocument\.write\s*\(", "document.write (XSS risk)", "CWE-79", "low",
     {}),

    # ------------------------------------------------------------ dangerous APIs
    (r"setattr\s*\(\s*\w+\s*,\s*[\'\"]__(class|globals|builtins|subclasses)__",
     "Dangerous attribute access via setattr", "CWE-470", "high", {}),
    (r"__import__\s*\(\s*[\'\"]", "Dynamic import by string", "CWE-470",
     "medium", {}),
    (r"\btempfile\.mktemp\s*\(", "Insecure temp file (mktemp)", "CWE-377",
     "medium", {}),
    (r"os\.chmod\s*\([^)]*0o[0-7]*6[67][67]",
     "Overly permissive file mode (world-writable)", "CWE-732", "medium", {}),

    # ----------------------------------------------------------- containers/k8s
    (r"curl\s+[^\n]*\|\s*(ba)?sh", "curl piped into shell (supply-chain risk)",
     "CWE-829", "high", {"not_paths": ["**/test*"]}),
    (r"wget\s+[^\n]*\|\s*(ba)?sh", "wget piped into shell (supply-chain risk)",
     "CWE-829", "high", {}),
    (r"--privileged\b", "Docker privileged flag", "CWE-250", "high",
     {"only_paths": ["**/Dockerfile*", "**/*.dockerfile",
                     "**/docker-compose*", "**/compose*.y*ml"]}),
    (r"--cap-add\s+(SYS_ADMIN|NET_ADMIN|ALL)",
     "Dangerous Linux capability added", "CWE-250", "high",
     {"only_paths": ["**/Dockerfile*", "**/*.dockerfile",
                     "**/docker-compose*", "**/compose*.y*ml"]}),

    # ------------------------------------------------------------- logging & privacy
    (r"logging\.(debug|info|warning|error|critical)\s*\([^)]*"
     r"(password|token|secret|apikey|api_key|authorization|session)",
     "Sensitive data written to logs", "CWE-532", "medium",
     {"not_line": r"redact|mask|sanitize|\*\*\*|len\("}),
]

_COMPILED = [(re.compile(p, re.I), t, c, s, o)
             for p, t, c, s, o in RULES]


def _path_ok(opts: dict, path: str) -> bool:
    """Apply only_paths / not_paths globs to a repo path.

    A glob is matched against the full path AND against basenames —
    using the glob's own last segment for the basename comparison, so
    ``**/Dockerfile*`` matches a root-level ``Dockerfile`` too.
    """
    base = path.rsplit("/", 1)[-1]
    def _hit(g: str) -> bool:
        return (fnmatch.fnmatch(path, g)
                or fnmatch.fnmatch(base, g)
                or fnmatch.fnmatch(base, g.rsplit("/", 1)[-1]))
    only = opts.get("only_paths")
    if only and not any(_hit(g) for g in only):
        return False
    return not any(_hit(g) for g in opts.get("not_paths", []))


def _line_ok(opts: dict, line: str) -> bool:
    """Apply the not_line suppressor to a matched line."""
    nl = opts.get("not_line")
    if nl and re.search(nl, line, re.I):
        return False
    return True


LINE_PREFIX_RE = re.compile(r"^(\d+):\s?(.*)$")


def heuristic_review(hunks: list[dict]) -> list[dict]:
    """Offline rule engine: scan added lines of each hunk.

    ``hunk_text`` yields ``"<line-no>: <code>"`` for added/context lines;
    only lines that carry a line number are scanned (removed lines are
    absent), and the number is parsed for exact inline-comment positions.
    """
    findings: list[dict] = []
    for h in hunks:
        for numbered in hunk_text(h).splitlines():
            m = LINE_PREFIX_RE.match(numbered)
            if not m:
                continue
            lineno, code = int(m.group(1)), m.group(2)
            for pattern, title, cwe, severity, opts in _COMPILED:
                if not _path_ok(opts, h["path"]):
                    continue
                if pattern.search(code) and _line_ok(opts, code):
                    findings.append({
                        "path": h["path"], "line": lineno,
                        "title": title, "cwe": cwe, "severity": severity,
                        "explanation": f"heuristic match in: {code.strip()[:120]}",
                        "fix": f"see {cwe} guidance",
                    })
                    break  # first matching rule wins per line
    return findings


def gateway_review(hunks: list[dict], api_url: str, api_key: str,
                   model_id: str) -> list[dict]:
    """Full review via the HARCH inference gateway (OpenAI-compatible)."""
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
