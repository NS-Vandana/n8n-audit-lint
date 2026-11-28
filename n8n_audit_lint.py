import argparse, json, re, sys
from pathlib import Path

def scan_secrets(obj, path, patterns, keys, findings):
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{path}.{k}" if path else k
            if isinstance(v, str) and v.strip() and not v.startswith(("={{", "")):
                if str(k).lower() in keys:
                    findings.append(f"[HARDCODED_SECRET] Plaintext secret in '{p}'.")
                elif any(pat.search(v) for pat in patterns):
                    findings.append(f"[EXPOSED_TOKEN] Secret pattern matched at '{p}'.")
            scan_secrets(v, p, patterns, keys, findings)
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            scan_secrets(item, f"{path}[{i}]", patterns, keys, findings)

def audit_workflow(wf_path, rules):
    wf = json.loads(wf_path.read_text(encoding="utf-8-sig"))
    nodes = wf.get("nodes", [])
    violations, score = [], 100
    pats = [re.compile(p) for p in rules.get("secret_patterns", [])]
    keys = {k.lower() for k in rules.get("sensitive_key_names", [])}
    secrets = []
    scan_secrets(wf, "", pats, keys, secrets)
    for s in secrets:
        violations.append(s); score -= 40
    if rules.get("require_error_trigger") and not any("errorTrigger" in n.get("type", "") for n in nodes):
        violations.append("[MISSING_ERROR_HANDLER] Missing 'n8n-nodes-base.errorTrigger' node."); score -= 20
    for n in nodes:
        name, ntype, params = n.get("name", "Unnamed"), n.get("type", ""), n.get("parameters", {})
        if rules.get("require_webhook_auth") and ntype == "n8n-nodes-base.webhook" and params.get("authentication", "none") in ("", "none"):
            violations.append(f"[UNAUTHENTICATED_WEBHOOK] Webhook '{name}' lacks auth."); score -= 25
        if rules.get("require_http_retry") and "httpRequest" in ntype and not n.get("retryOnFail", False):
            violations.append(f"[NO_RETRY_POLICY] HTTP node '{name}' has retryOnFail disabled."); score -= 15
    return max(0, score), violations

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("--rules", default="rules.json")
    args = ap.parse_args()
    rules = json.loads(Path(args.rules).read_text(encoding="utf-8-sig"))
    t = Path(args.target)
    files = [t] if t.is_file() else sorted(t.rglob("*.json"))
    ok = True
    for f in files:
        score, v = audit_workflow(f, rules)
        print(f"\n=== N8N-AUDIT-LINT: {f} ===\nStatus: {'PASS' if not v else 'FAIL'} | Score: {score}/100")
        for item in v: print(f"  - {item}")
        if v: ok = False
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())
