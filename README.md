
# PR Guard

> **AI security review for pull requests** — a GitHub Action powered by
> `harch-prguard-v0.1`, derived from
> [HARCH-ZERO](https://github.com/HarchSecurity/model-zero).

PR Guard reviews every pull request diff for security regressions before
merge: injection classes, unsafe deserialization, weak crypto, authn/authz
gaps, secrets committed by accident, and more — then posts an inline review
with CWE references and concrete fixes.

## Usage

Create `.github/workflows/pr-guard.yml` in **any** repository:

```yaml
name: PR Guard
on:
  pull_request_target:
    types: [opened, synchronize]

permissions:
  contents: read
  pull-requests: write

jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: HarchSecurity/pr-guard@main
        with:
          api_url: ${{ secrets.HARCH_API_URL }}
          api_key: ${{ secrets.HARCH_API_KEY }}
          max_inline_comments: 10
```

Secrets stay server-side: the action only reads the diff through the GitHub
API and posts one review. Fork PRs from first-time contributors are reviewed
in **summary-only** mode (no inline comments) to stay safe with untrusted code.

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `api_url` | `https://harchsecurity.tech/api` | Harch inference gateway URL |
| `api_key` | — | Gateway API key (store as a repository secret) |
| `max_inline_comments` | `10` | Cap on inline review comments |
| `severity_threshold` | `medium` | Minimum severity that blocks (`none` never blocks) |
| `model` | `harch-prguard-v0.1` | Review model id |

## How it works

```text
pull_request_target event
   │
   ├─► fetch changed files (PATCH, GitHub API)
   ├─► keep code files, chunk hunks
   ├─► harch-prguard-v0.1 reviews each chunk (JSON findings)
   ├─► dedupe + severity filter
   └─► POST /pulls/{n}/reviews  (summary + inline comments)
```

## Development

```bash
pip install requests pytest
PYTHONPATH=src pytest -q
```

The reviewer client is testable offline: `src/model.py` falls back to a
deterministic heuristic layer when `HARCH_API_URL` is unset, so the whole
review path is covered in CI without a GPU.

## License

Harness code: Apache-2.0. The `harch-prguard` model weights are proprietary
Harch Security property, served through the Harch gateway. Findings are
advisory — human approval still gates the merge.
