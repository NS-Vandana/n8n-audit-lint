---
name: n8n-audit-lint
description: Deterministic security and reliability linter for exported n8n JSON workflows.
---
# n8n-Audit-Lint
Run python n8n_audit_lint.py workflow.json --rules rules.json before deploying n8n workflows. Exit 0 = safe; Exit 1 = fix exposed keys, webhook auth, HTTP retries, or missing Error Trigger.
