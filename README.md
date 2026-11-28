# 🔍 n8n-Audit-Lint

**Zero-dependency deterministic security & production-readiness linter for exported n8n JSON workflows.**

## Why It Exists
AI automation teams and agencies frequently share, version-control, and deploy exported n8n `.json` workflows containing hardcoded API keys, unauthenticated public webhooks, missing global `Error Trigger` handlers, and HTTP/LLM API calls without retry resilience.

`n8n-audit-lint` traverses the full workflow node graph and parameter tree deterministically—with **zero third-party dependencies**—assigning a `0–100` Production Readiness Score and enforcing CI exit codes (`0` pass / `1` fail) before deployment or repository commits.

## Core Guardrails
- **Recursive Secret & Token Scanner:** Walks nested node parameters to catch plaintext API keys (`sk-...`, `gsk_...`, `Bearer ...`, `xoxb-...`) and sensitive keys (`api_key`, `token`, `password`, `authorization`) that aren't bound to `$env` or n8n expressions (`={{ ... }}`).
- **Webhook Authentication Enforcement:** Flags public `n8n-nodes-base.webhook` triggers configured with `authentication: "none"`.
- **Error Handling Verification:** Ensures every production workflow includes an `n8n-nodes-base.errorTrigger` node for failure alerting.
- **API & LLM Retry Resilience:** Verifies that `httpRequest` nodes enable `retryOnFail` to handle transient rate limits and network timeouts.
- **Agent-Ready (`SKILL.md`):** Includes a drop-in `SKILL.md` manifest for Claude Code, Cursor, and automated workflow builders.

## Quickstart
```bash
# Audit an unhardened draft workflow (Fails with Score 40/100, Exit Code 1)
python n8n_audit_lint.py demo_workflows/unsafe_workflow.json --rules rules.json

# Audit a hardened production workflow (Passes with Score 100/100, Exit Code 0)
python n8n_audit_lint.py demo_workflows/safe_workflow.json --rules rules.json

=== N8N-AUDIT-LINT: demo_workflows\unsafe_workflow.json ===
Status: FAIL | Score: 40/100
  - [MISSING_ERROR_HANDLER] Missing 'n8n-nodes-base.errorTrigger' node.
  - [UNAUTHENTICATED_WEBHOOK] Webhook 'Webhook' lacks auth.
  - [NO_RETRY_POLICY] HTTP node 'LLM' has retryOnFail disabled.
