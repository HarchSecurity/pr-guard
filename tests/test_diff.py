
from src.diff import filter_code_files, hunk_text, parse_diff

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
