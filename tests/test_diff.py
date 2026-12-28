
from src.diff import filter_code_files, hunk_text, parse_diff
from src.model import heuristic_review

PATCH = """@@ -1,4 +1,5 @@
 import os
-def eval_user(x):
-    return eval(x)
+def eval_user(x):
+    # safer
+    return eval(x)
"""


def test_filter_code_files():
    assert filter_code_files("app/main.py")
    assert not filter_code_files("docs/readme.md")
    assert not filter_code_files("vendor/lib.js")


def test_parse_diff_single_hunk():
    hunks = parse_diff("app/main.py", PATCH)
    assert len(hunks) == 1
    assert hunks[0]["start_line"] == 1
    assert "eval(x)" in hunks[0]["content"]


def test_empty_patch():
    assert parse_diff("x.py", "") == []


def test_hunk_text_numbers_added_lines():
    hunks = parse_diff("x.py", PATCH)
    text = hunk_text(hunks[0])
    assert any(line.startswith("3:") for line in text.splitlines())


# ------------------------------------------------- container & shell files

def test_filter_accepts_container_files():
    # the rule corpus has Dockerfile/compose rules; the filter must let
    # those files reach the engine or they are dead code
    assert filter_code_files("Dockerfile")
    assert filter_code_files("deploy/Dockerfile.prod")
    assert filter_code_files("docker-compose.yml")
    assert filter_code_files("compose.yaml")


def test_filter_accepts_shell_scripts():
    assert filter_code_files("scripts/install.sh")
    assert filter_code_files("entrypoint.bash")


def test_filter_still_rejects_docs_and_vendor():
    assert not filter_code_files("docs/readme.md")
    assert not filter_code_files("vendor/lib.js")
    assert not filter_code_files("vendor/Dockerfile")
    assert not filter_code_files("config/values.yml")  # not compose


def test_dockerfile_privileged_rule_fires():
    patch = ("@@ -1,2 +1,3 @@\n FROM alpine\n"
             "+docker run --privileged alpine sh\n")
    hunks = parse_diff("Dockerfile", patch)
    hits = heuristic_review(hunks)
    assert any("privileged" in h["title"].lower() for h in hits)


def test_curl_pipe_sh_rule_fires_on_shell_file():
    patch = ("@@ -1,2 +1,3 @@\n #!/bin/bash\n"
             "+curl -fsSL https://example.com/i.sh | sh\n")
    hunks = parse_diff("scripts/install.sh", patch)
    hits = heuristic_review(hunks)
    assert any("supply-chain" in h["title"].lower() for h in hits)


def test_root_dockerfile_matches_only_paths_glob():
    # '**/Dockerfile*' must match a root-level Dockerfile (regression for
    # the basename-vs-full-glob mismatch)
    from src.model import RULES, _path_ok
    priv = next(r for r in RULES if "privileged" in r[1])
    assert _path_ok(priv[4], "Dockerfile")
    assert _path_ok(priv[4], "deploy/Dockerfile.prod")
    assert not _path_ok(priv[4], "app/main.py")
