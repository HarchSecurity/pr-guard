

from src.diff import parse_diff
from src.model import heuristic_review


def test_heuristic_finds_hardcoded_password():
    patch = "@@ -1,2 +1,3 @@\n+password = 'hunter2secret'\n print(1)"
    hunks = parse_diff("app/config.py", patch)
    findings = heuristic_review(hunks)
    assert any(f["cwe"] == "CWE-798" for f in findings)


def test_heuristic_finds_tls_disable():
    patch = "@@ -5,2 +5,3 @@\n+requests.get(url, verify=False)"
    hunks = parse_diff("app/call.py", patch)
    findings = heuristic_review(hunks)
    assert any(f["cwe"] == "CWE-295" for f in findings)


def test_clean_diff_no_findings():
    patch = "@@ -1,2 +1,3 @@\n+total = sum(items)\n print(total)"
    hunks = parse_diff("app/stats.py", patch)
    assert heuristic_review(hunks) == []
