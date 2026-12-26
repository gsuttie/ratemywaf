---
name: ratemywaf-audit
description: Audit Azure Front Door and Application Gateway WAFs with the read-only RateMyWAF MCP server. Use when grading WAF posture A–F, listing unprotected endpoints or listeners, reviewing findings, or analysing WAF logs for false positives versus real attacks.
---

# RateMyWAF audit

Use the RateMyWAF MCP tools to inspect Azure WAF posture. The server is **strictly read-only**: it queries Resource Graph, ARM GET, and Log Analytics. It never changes Azure resources and does not generate PowerShell fix scripts. Return text remediation guidance, then draft Terraform or Bicep for a human to review.

If Azure credentials are missing, run the same workflow with `sampleData: true`. That uses the built-in Contoso estate and needs no `az login`.

## Tools

| Tool | When to call |
|---|---|
| `ratemywaf_scoring_model` | Explain grades, weights, or hard caps. Offline. |
| `ratemywaf_list_scope` | Discover tenants, subscriptions, and WAF resource counts. |
| `ratemywaf_scan` | Grade an estate. `flow` is `frontDoor`, `applicationGateway`, or `both`. |
| `ratemywaf_get_resource` | Drill into one Front Door or Application Gateway. |
| `ratemywaf_analyze_logs` | Separate false positives from real attacks before recommending Prevention mode or exclusions. |

## Workflow

1. **Scope.** Call `ratemywaf_list_scope`. Prefer subscriptions whose Front Door or Application Gateway counts are greater than zero. If the tool asks for `az login`, stop and tell the user to sign in. HTTP 403 means the identity needs **Reader** on the subscription, and **Log Analytics Reader** for log analysis.

2. **Scan.** Call `ratemywaf_scan` with the chosen `flow` and `subscriptionIds`. Keep `includeFindings` true unless the user only wants grades. Use `resourceNames` when the user named specific resources.

3. **Break hard caps first.** Caps dominate the letter grade:
   - Unprotected endpoints, custom domains, or listeners (max **D**, or **F** if nothing is protected)
   - Detection-only policies (max **C**)
   - No managed rule set (max **C**)
   - WAF logging disabled (max **B**)

   Do not start with Bot Manager or rate-limit extras while a cap is in place.

4. **Prioritise by points.** For each resource, read `improvements` (already sorted by `pointsGained`) and `capReason`. Recommend the change that lifts the cap or gains the most points. Use `ratemywaf_get_resource` when you need surfaces, linked policies, or findings for one resource.

5. **Analyse logs before tightening.** Before recommending Prevention mode or exclusions, call `ratemywaf_analyze_logs` for that `resourceId` and `flow`. Default `timeRange` is `24h`. Leave `workspaceId` / `workspaceCustomerId` unset so the server auto-detects the workspace from diagnostic settings.
   - **Likely real attack** — keep or tighten blocking; consider a scoped custom rule.
   - **Possible false positive** — propose a narrowly scoped exclusion, not a disabled managed rule.
   - **Needs review** — inspect sample URIs, IPs, and match variables before changing the policy.

6. **Draft safe changes.** Propose Terraform or Bicep that a human can review. Do not apply changes, run `az` write commands, or invent PowerShell fix scripts. RateMyWAF findings already include text `fix` guidance.

## Sample-data prompt

To try the workflow immediately:

> Scan the sample RateMyWAF estate (`sampleData: true`, `flow: both`), list the worst grades and hard caps, then analyse logs for `afd-contoso-prod`.

## Output

Lead with the overall worst grade, then capped resources, then the highest-point improvements. Quote scores from the tool results. Do not invent grades.
