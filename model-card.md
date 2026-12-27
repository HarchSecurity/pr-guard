
---
license: apache-2.0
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

## Relation to HARCH-ZERO
LoRA adapter on HARCH-ZERO v0.1 trained on diff->finding pairs from curated
public CVE-fixing commits and synthetic clean/vulnerable diffs.

## Evaluation
HarchSecBench `pr_review` (HarchSecurity/evals): precision on flagged lines,
recall on injected vulnerabilities, false-positive rate on clean diffs.
Published per release.
