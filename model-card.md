
---
license: other
license_name: harch-security-proprietary-weights
license_link: https://harchsecurity.tech
base_model: harch-zero-v0.1
tags: [code-review, security, github-action, ci]
---

# Model card — harch-prguard-v0.1

## Intended use
Security review of pull-request diffs in CI: identifying vulnerabilities
introduced by a change, with CWE classification, severity and a concrete fix.

## Out-of-scope use
Full-repository audit (use harch-whitebox), offensive tooling, autonomous
merge decisions — findings are advisory, humans gate the merge.

## Weights & access
The weights of this specialist model are **proprietary Harch Security
property** and are never published, mirrored or redistributed. The harness
in this repository is open tooling (Apache-2.0), but the model itself is
served only through Harch-operated protected endpoints
([HarchSecurity/infra](https://github.com/HarchSecurity/infra)) under the
HARCH-ZERO Model Access Agreement.

## Relation to HARCH-ZERO
LoRA adapter on HARCH-ZERO v0.1 trained on diff->finding pairs from curated
public CVE-fixing commits and synthetic clean/vulnerable diffs.

## Evaluation
HarchSecBench `pr_review` (HarchSecurity/evals): precision on flagged lines,
recall on injected vulnerabilities, false-positive rate on clean diffs.
Published per release.
