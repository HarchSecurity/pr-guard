
"""Tests for the heuristic rule engine (offline mode)."""
from src.diff import hunk_text, parse_diff
from src.model import heuristic_review


def _hunks(path, patch):
    return parse_diff(path, patch)


def test_hardcoded_password():
    patch = "@@ -1,2 +1,3 @@\n+password = 'hunter2secret'\n print(1)"
    findings = heuristic_review(_hunks("app/config.py", patch))
    assert any(f["cwe"] == "CWE-798" and f["severity"] == "high"
               for f in findings)


def test_github_token_committed():
    patch = "@@ -1 +1,2 @@\n+TOKEN = \"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij\"\n"
    findings = heuristic_review(_hunks("deploy/utils.py", patch))
    assert any(f["cwe"] == "CWE-798" and f["severity"] == "critical"
               for f in findings)


def test_github_token_via_secrets_not_flagged():
    patch = "@@ -1 +1,2 @@\n+TOKEN = \"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij\"  # from secrets.GITHUB_TOKEN\n"
    findings = heuristic_review(_hunks("deploy/utils.py", patch))
    assert not any(f["title"] == "GitHub token committed" for f in findings)


def test_private_key():
    patch = ("@@ -1 +1,2 @@\n"
             "+-----BEGIN RSA PRIVATE KEY-----\n+MIIEpAIBAAKCAQEA7x9t\n")
    findings = heuristic_review(_hunks("keys/prod.pem", patch))
    assert any(f["severity"] == "critical" for f in findings)


def test_tls_disable():
    patch = "@@ -5,2 +5,3 @@\n+requests.get(url, verify=False)\n x=1"
    findings = heuristic_review(_hunks("app/call.py", patch))
    assert any(f["cwe"] == "CWE-295" for f in findings)


def test_yaml_load_without_safe_loader():
    patch = "@@ -3 +3,2 @@\n+cfg = yaml.load(data)\n"
    findings = heuristic_review(_hunks("app/load.py", patch))
    assert any(f["cwe"] == "CWE-502" for f in findings)


def test_yaml_load_with_safeloader_not_flagged():
    patch = "@@ -3 +3,2 @@\n+cfg = yaml.load(data, Loader=yaml.SafeLoader)\n"
    findings = heuristic_review(_hunks("app/load.py", patch))
    assert not any(f["cwe"] == "CWE-502" for f in findings)


def test_sql_concat():
    patch = "@@ -7 +7,2 @@\n+cur.execute(\"SELECT * FROM users WHERE id=\" + uid)\n"
    findings = heuristic_review(_hunks("db/query.py", patch))
    assert any(f["cwe"] == "CWE-89" for f in findings)


def test_sql_with_params_not_flagged():
    patch = "@@ -7 +7,2 @@\n+cur.execute(\"SELECT * FROM users WHERE id=%s\", (uid,))\n"
    findings = heuristic_review(_hunks("db/query.py", patch))
    assert not any(f["cwe"] == "CWE-89" for f in findings)


def test_weak_hash_in_src():
    patch = "@@ -2 +2,2 @@\n+h = md5(data)\n"
    findings = heuristic_review(_hunks("app/hash.py", patch))
    assert any(f["cwe"] == "CWE-327" for f in findings)


def test_weak_hash_in_tests_not_flagged():
    patch = "@@ -2 +2,2 @@\n+h = md5(data)\n"
    findings = heuristic_review(_hunks("tests/test_hash.py", patch))
    assert not any(f["cwe"] == "CWE-327" for f in findings)


def test_curl_piped_shell():
    patch = "@@ -1 +1,2 @@\n+RUN curl -sL https://get.example.com | sh\n"
    findings = heuristic_review(_hunks("Dockerfile", patch))
    assert any(f["cwe"] == "CWE-829" for f in findings)


def test_docker_privileged_only_in_dockerfiles():
    patch = "@@ -1 +1,2 @@\n+docker run --privileged ubuntu\n"
    py = heuristic_review(_hunks("scripts/run.py", patch))
    assert not any(f["cwe"] == "CWE-250" for f in py)
    df = heuristic_review(_hunks("ci/Dockerfile", patch))
    assert any(f["cwe"] == "CWE-250" for f in df)


def test_sensitive_logging():
    patch = "@@ -9 +9,2 @@\n+logging.info(f\"login ok for {password}\")\n"
    findings = heuristic_review(_hunks("auth/views.py", patch))
    assert any(f["cwe"] == "CWE-532" for f in findings)


def test_sensitive_logging_redacted_not_flagged():
    patch = "@@ -9 +9,2 @@\n+logging.info(\"login ok, token=%s\", redact(token))\n"
    findings = heuristic_review(_hunks("auth/views.py", patch))
    assert not any(f["cwe"] == "CWE-532" for f in findings)


def test_line_numbers_are_real():
    patch = "@@ -10,2 +10,3 @@\n old1\n+password = 'supersecret42'\n old2"
    hunks = _hunks("app/conf.py", patch)
    findings = heuristic_review(hunks)
    assert findings and findings[0]["line"] == 11


def test_context_lines_not_flagged():
    patch = "@@ -10,2 +10,3 @@\n+import os\n eval(x)\n+import sys"
    hunks = _hunks("app/ctx.py", patch)
    findings = heuristic_review(hunks)
    # 'eval(x)' is a context line (unchanged) — must not be reported
    assert not any(f["cwe"] == "CWE-95" for f in findings)


def test_clean_diff_no_findings():
    patch = "@@ -1,2 +1,3 @@\n+total = sum(items)\n print(total)"
    assert heuristic_review(_hunks("app/stats.py", patch)) == []


def test_first_rule_wins_no_duplicates():
    patch = "@@ -1 +1,2 @@\n+password = 'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij'\n"
    findings = heuristic_review(_hunks("app/cfg.py", patch))
    assert len(findings) == 1


def test_hunk_text_added_only():
    hunk = {"path": "a.py", "start_line": 10,
            "content": " ctx\n+added\n-removed\n ctx2"}
    assert hunk_text(hunk) == "11: added"
    assert hunk_text(hunk, added_only=False) == "10:  ctx\n11: added\n12:  ctx2"


def test_hunk_text_keeps_line_numbers_aligned():
    hunk = {"path": "a.py", "start_line": 5,
            "content": "-old\n+new1\n+new2\n ctx"}
    assert hunk_text(hunk) == "5: new1\n6: new2"


def test_openai_key():
    patch = "@@ -2 +2,2 @@\n+key = \"sk-abcdefghij1234567890abcdefghij\"\n"
    findings = heuristic_review(_hunks("app/llm.py", patch))
    assert any(f["title"] == "OpenAI-style API key committed" for f in findings)


def test_suppressed_line_exception():
    # 'sk-' followed by placeholder syntax should not be flagged
    patch = "@@ -2 +2,2 @@\n+url = \"https://api.test/v1 sk-{key}\"\n"
    findings = heuristic_review(_hunks("app/llm.py", patch))
    assert not any(f["title"] == "OpenAI-style API key committed"
                   for f in findings)
