
"""PR Guard entry point — runs inside the action container.

Reads the pull_request_target event payload, reviews the diff, posts one
review. Never logs secrets; never executes repository code.
"""
from __future__ import annotations

import json
import os
import sys

from .diff import filter_code_files, parse_diff
from .github_api import GithubClient
from .model import review_hunks

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def main() -> int:
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    event = json.load(open(event_path))
    repo = os.environ["GITHUB_REPOSITORY"]
    pr = event["pull_request"]
    pr_number = pr["number"]
    token = os.environ.get("GITHUB_TOKEN", "")

    gh = GithubClient(token)
    files = gh.get_pr_files(repo, pr_number)

    hunks = []
    for f in files:
        if not filter_code_files(f["filename"]):
            continue
        hunks.extend(parse_diff(f["filename"], f.get("patch", "")))
    if not hunks:
        gh.post_review(repo, pr_number, "PR Guard: no code changes to review.",
                       comments=[])
        return 0

    threshold = SEVERITY_RANK.get(
        os.environ.get("HARCH_SEVERITY_THRESHOLD", "medium"), 2)
    findings = review_hunks(hunks)
    findings = [x for x in findings
                if SEVERITY_RANK.get(x["severity"], 0) >= threshold]

    max_inline = int(os.environ.get("HARCH_MAX_INLINE", "10"))
    first_time = event.get("pull_request", {}).get("author_association") == "NONE"
    comments = [] if first_time else [
        {"path": x["path"], "line": x["line"], "body": _format(x)}
        for x in findings[:max_inline]
    ]

    if not findings:
        body = "PR Guard: no security findings above threshold."
    else:
        counts = {}
        for x in findings:
            counts[x["severity"]] = counts.get(x["severity"], 0) + 1
        summary = ", ".join(f"{v} {k}" for k, v in
                            sorted(counts.items(), key=lambda kv: -SEVERITY_RANK.get(kv[0], 0)))
        body = f"PR Guard found **{len(findings)}** security finding(s): {summary}."
        body += "\n\nFindings are advisory — a human reviewer still gates the merge."
        if first_time:
            body += "\n\n(First-time contributor: summary-only mode.)"

    gh.post_review(repo, pr_number, body, comments)
    print(f"review posted: {len(findings)} findings")
    return 0


def _format(x: dict) -> str:
    return (f"**[{x['severity'].upper()}] {x['title']}**"
            f"{' — ' + x['cwe'] if x.get('cwe') else ''}\n\n"
            f"{x['explanation']}\n\n_Suggested fix:_ {x.get('fix', '-')}\n\n"
            "_Powered by [HARCH-ZERO](https://github.com/HarchSecurity/model-zero)._")


if __name__ == "__main__":
    sys.exit(main())
