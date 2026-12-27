
"""Thin GitHub REST client for PR review."""
from __future__ import annotations

import json
import os
import urllib.request


class GithubClient:
    def __init__(self, token: str) -> None:
        self.token = token or os.environ.get("GITHUB_TOKEN", "")

    def _request(self, method: str, url: str, payload=None):
        req = urllib.request.Request(
            "https://api.github.com" + url,
            data=json.dumps(payload).encode() if payload else None,
            method=method,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/vnd.github+json",
                "Content-Type": "application/json",
                "User-Agent": "harch-pr-guard",
            })
        with urllib.request.urlopen(req) as r:
            body = r.read().decode()
            return json.loads(body) if body else {}

    def get_pr_files(self, repo: str, number: int) -> list:
        return self._request("GET", f"/repos/{repo}/pulls/{number}/files?per_page=100")

    def post_review(self, repo: str, number: int, body: str, comments: list) -> None:
        payload = {"body": body, "event": "COMMENT", "comments": [
            {"path": c["path"], "line": c["line"], "body": c["body"]}
            for c in comments]}
        self._request("POST", f"/repos/{repo}/pulls/{number}/reviews", payload)
