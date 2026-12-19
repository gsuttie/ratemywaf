# PRD: RateMyWAF shift-left gate

- **Product:** RateMyWAF (Azure Front Door and Application Gateway WAF grading)
- **Feature:** grade WAF changes in the pull request, before they deploy
- **Status:** proposed, first increment in this pull request
- **Date:** 19 December 2026
- **Audience:** RateMyWAF maintainers and contributors; platform, security and change teams in large regulated organisations

## 1. Summary

RateMyWAF tells you how good a WAF is today. For a large organisation running its edge as code, the more
valuable question is whether the change in front of the reviewer will make it worse. This PRD proposes
that RateMyWAF answers that question in CI: predict the change with Azure what-if, grade the estate
before and after with the existing engine, look at the change itself for risks a grade can hide, and
fail the check when the WAF would be weakened. The live scan stays, as the backstop that catches drift.

Prevention is cheaper than cure. A blocked pull request costs a reviewer ten minutes. A WAF left in
Detection mode for a month costs an incident, a notification decision and an awkward board paper.

## 2. The problem, as a story

It is Friday afternoon. A new release trips managed rule 942430 on the checkout form and real customers
cannot pay. The on-call engineer, under pressure and acting in good faith, changes the policy from
Prevention to Detection in the template, gets a quick approval and deploys. Checkout works. Everybody
goes home.

Nobody changes it back. The monthly WAF review runs 26 days later and grades the Front Door C. For 26
days the WAF logged attacks and blocked none of them.

Now a second version. A vendor's support tool needs to reach an admin path. An engineer adds a custom
rule: Allow when header `x-internal-client` equals `true`. The policy keeps its A, because nothing the
grade measures has changed. But an Allow rule stops all further evaluation, managed rules included, so
anyone who learns that header walks past the WAF.

Both changes went through a pull request. Both were visible in the diff. Neither reviewer had a tool that
said "this makes the WAF weaker". That is the gap.

## 3. Why this matters more in 2027

### 3.1 The organisation

Take a FTSE 100 class group: dozens of product teams, a central platform team, several hundred Azure
subscriptions across more than one tenant (acquisitions bring their own), a mix of Bicep and Terraform,
and a change advisory process built for a time when infrastructure changed monthly. Infrastructure as
code is now the normal path to production, which is good: every edge change is a pull request. It also
means the pull request is the one place every change passes through, and the cheapest place to stop a
bad one.

The complications are real:

- **Many hands.** WAF policies are often owned by a central team while routes, domains and origins
  belong to product teams. A product team can remove WAF coverage without touching the WAF policy, for
  example by adding a custom domain to a Front Door that its security policy does not list.
- **Reviewers are not WAF specialists.** A diff that sets `"rules": []` on a rule group override looks
  like a tidy-up. The ARM reference says it disables every rule in the group.
- **Defaults that bite.** A managed rule override with an action and no state defaults to Disabled. An
  engineer who meant "log this rule" has switched it off.
- **Pressure to unblock.** False positives are the main reason WAFs end up in Detection mode. The tool
  must make the safe fix (a scoped exclusion) easier than the unsafe one (turning the WAF off).
- **Evidence.** Change approval, internal audit and the board all want to see that controls worked, not
  only that they exist.

### 3.2 Governance and regulation

These obligations do not mandate any tool. They do make "we found it in the monthly scan" a weaker
answer than "it could not be merged".

| Driver | What it asks for | Relevance |
|---|---|---|
| UK Corporate Governance Code 2024, Provision 29 | A board declaration on the effectiveness of material internal controls, for financial years beginning on or after 1 January 2026. FRC guidance names cyber as an example and expects the board to have evidence. | For a calendar-year company the first declaration appears in the annual report published in 2027. A gate that logs every decision is that evidence. |
| NIS2 (Directive (EU) 2022/2555), transposed nationally through 2025 and 2026 | Article 21(2): security in acquisition, development and maintenance (e), supply chain security (d), and procedures to assess the effectiveness of measures (f). Article 20: management bodies approve and oversee the measures and can be held liable. | A preventive control on the change path is a secure development and maintenance measure with a measurable effect. |
| EU Cyber Resilience Act (Regulation (EU) 2024/2847) | Reporting obligations from 11 September 2026; main obligations from 11 December 2027. | Relevant where the group sells products with digital elements whose cloud services sit behind these WAFs. |
| PCI DSS v4.0.1, requirement 6.4.2 | Public-facing web applications are protected by an automated technical solution that continually detects and prevents web-based attacks, configured to block them or to raise an alert that is investigated immediately. Mandatory since 31 March 2025. | A quiet switch to Detection mode leaves only the alerting route, and only if someone is watching. A gate that blocks the switch protects compliance as well as customers. |
| DORA (Regulation (EU) 2022/2554), applies since 17 January 2025 | ICT risk management, including protection and prevention, for financial entities. | Applies to the banks and insurers in the index. |
| UK Cyber Security and Resilience Bill | Extends UK NIS duties to managed service providers, data centres and critical suppliers, with faster incident reporting. | Before Parliament at the time of writing; confirm its status before relying on it. |

### 3.3 The platform is moving under your feet

2027 is a migration year for Azure edge security. Each item below is a large change made as code, and
each is a chance to lose protection by accident.

| Date | Change |
|---|---|
| 26 February 2027 | Application Gateway WAF: CRS 3.0 and 3.1 reach end of support for existing policies |
| 15 March 2027 | Application Gateway WAF v2: legacy WAF configuration retires; move to WAF policy |
| 26 March 2027 | Front Door WAF: DRS 1.0, 1.1 and 1.2 reach end of support for existing policies |
| 31 March 2027 | Azure Front Door (classic) retires; migrate to Standard or Premium |
| 30 September 2027 | Azure CDN Standard from Microsoft (classic) retires |

Microsoft now supports the newest three versions of each managed rule set (N, N-1, N-2). DRS 2.2,
released February 2026, is the current N on both Front Door and Application Gateway.

A migration that recreates a Front Door, moves domains between security policies or swaps a legacy
configuration for a policy is exactly where a domain gets left out or a rule group override gets lost.
The gate grades the result of the migration before traffic moves.

## 4. Goals and non-goals

**Goals**

1. Stop a WAF-weakening change before it merges, using the same grading the web app shows.
2. Catch the changes a grade cannot see: Allow rules, whole-group disables, state defaults, loosened
   actions, removed coverage.
3. Fail closed: an estate or a change that cannot be read is a failure, not a pass.
4. Make the exception path explicit: a named, reasoned, expiring waiver in the repository.
5. Produce evidence: a Markdown report for the reviewer and JSON for the record.
6. Add no new dependencies and change no scoring behaviour in the web app.

**Non-goals for this increment**

1. Terraform plan support (roadmap).
2. Changing the scoring model (suggestions in section 9, for the maintainer to decide).
3. Replacing Azure Policy, which remains the deploy-time backstop.
4. Reading WAF logs in CI.

## 5. Users

| User | Needs |
|---|---|
| Product engineer changing routes, domains or WAF rules | A clear "this weakens the WAF, here is the safe fix" in the pull request, in under two minutes |
| Platform or cloud security engineer | One gate across every team's edge, with settings in code and no false sense of safety |
| Change approver | A short, trustworthy statement of what a change does to edge security |
| Internal audit and risk | Evidence that the control ran on every change, and a list of accepted risks with owners and end dates |
| CISO and board | A measure that preventive controls work, for the Provision 29 declaration |

## 6. The method: layered prevention, shifted left

Airport security is a good model. Nobody relies on one scanner. There is a check at booking, at bag
drop, at the gate and on board, and each layer is cheaper than the one after it. The point is not that
the last layer never fires; it is that when it fires, you learn which earlier layer to fix.

| Layer | When | Control | Catches |
|---|---|---|---|
| L0 | Before code | Golden WAF module: Prevention, current DRS, Bot Manager, logging, rate limit by default | Teams starting from a weak baseline |
| L1 | On the laptop | Bicep linter, editor feedback | Syntax, obvious misconfiguration |
| L2 | Pull request, no Azure | Static policy on the compiled template (PSRule, Rego) | Forbidden values in the template itself |
| **L3** | **Pull request, read-only Azure** | **RateMyWAF gate: what-if, grade before and after, change risks, waivers** | **Changes whose effect depends on the live estate, and changes that are legal but weakening** |
| L4 | Deployment | Azure Policy (Deny) for WAF settings; deployment stacks with deny settings | Changes that bypass the pipeline; portal edits to managed resources |
| L5 | Daily | `ratemywaf scan` on a schedule | Drift, and anything L0 to L4 missed |
| L6 | Continuous | WAF log analysis in RateMyWAF | False positives, tuned with scoped exclusions instead of Detection mode |

L3 is the new layer. It is the only one that sees both the proposed change and the live estate, which is
why it can tell that removing a domain from a security policy leaves that domain unprotected, or that a
new endpoint is not covered by any policy.

Every finding at L5 or L6 should lead to a question: which earlier layer should have caught this? Then
add the check there. Over time, the backstop should go quiet.

## 7. Requirements

Status: **Delivered** in this pull request, or **Roadmap**.

| ID | Requirement | Acceptance | Status |
|---|---|---|---|
| FR-1 | Command line with `scan`, `gate`, `demo`, `rules` | Runs on Linux, macOS and Windows with the .NET 10 SDK; no new packages | Delivered |
| FR-2 | Read the live estate read-only, with the web app's own discovery code | Same grades as the web app for the same subscriptions | Delivered |
| FR-3 | Record the estate and save it as a snapshot; grade a snapshot offline | Round trip gives identical grades | Delivered |
| FR-4 | Read what-if JSON (CLI and REST shapes), including potential changes and diagnostics | All change types handled; unreadable input exits 3 | Delivered |
| FR-5 | Apply predicted changes to a copy of the estate and regrade with the unchanged engine | No scoring code duplicated; upstream tests unchanged | Delivered |
| FR-6 | Fail on grade drop, minimum grade (changed or all resources), unwaived risk at or above a threshold, scan or what-if warnings | Each rule switchable; defaults strict | Delivered |
| FR-7 | Change risk analysis, RMW001 to RMW015 (section 8) | Unit test per risk for Front Door and Application Gateway shapes | Delivered |
| FR-8 | Waivers: risk, resource pattern, reason, expiry (required), approver, reference | Expired or over-long waivers do not apply and are reported | Delivered |
| FR-9 | Reports: console, Markdown (appendable to the job summary), JSON, CI annotations | GitHub Actions and Azure Pipelines annotations | Delivered |
| FR-10 | Example pipelines for GitHub Actions and Azure Pipelines | Read-only CI identity, SHA-pinned actions, report-only rollout switch | Delivered |
| FR-11 | Terraform plan adapter (`terraform show -json`) mapping `azurerm_cdn_frontdoor_*` and `azurerm_web_application_firewall_policy` to ARM shapes | Same risks and grades as the equivalent Bicep change | Roadmap |
| FR-12 | Offline template mode: grade a compiled template with no Azure access, for forks and untrusted pull requests | Runs with no credentials | Roadmap |
| FR-13 | Deployment stack what-if input, including detach and delete results | Stack deletes treated as deletes | Roadmap |
| FR-14 | SARIF output for code scanning | Findings appear in the security tab | Roadmap |
| FR-15 | Origin lockdown check: origins reachable only through the WAF | Flags public origins without private link or access restriction | Roadmap |
| FR-16 | Publish as a .NET tool and a GitHub Action | `dotnet tool install` and `uses:` both work | Roadmap |

**Non-functional**

| ID | Requirement |
|---|---|
| NFR-1 | Read-only. The gate never writes to Azure. |
| NFR-2 | Deterministic. The same estate and what-if give the same result. |
| NFR-3 | Fail closed. Exit 3 when the estate or the change cannot be read; warnings fail unless allowed. |
| NFR-4 | Fast. Under two minutes for a typical edge estate, most of it what-if. |
| NFR-5 | Private by default. Reports go to the job summary or a private artifact; what-if output can contain resource properties. |
| NFR-6 | No new third-party dependencies; built only on what RateMyWAF already uses. |

## 8. Change risk catalogue

| ID | Risk | Severity | Why the grade alone misses or understates it |
|---|---|---|---|
| RMW001 | Policy disabled | High | Caught by the grade too; the risk names the cause |
| RMW002 | Prevention to Detection | High | Prevention is pro-rated, so one Detection policy among several only costs points |
| RMW003 | Managed rule set removed | High (DRS/OWASP), Medium (Bot) | Points are kept if any other linked policy has the set |
| RMW004 | Rule set downgraded | Medium | "Latest" is only judged when the catalogue can be read |
| RMW005 | Whole rule group disabled (override with no rules) | High | The grade counts this as zero disabled rules |
| RMW006 | Rule disabled, including state left out | Medium | Only an explicit "Disabled" is counted |
| RMW007 | Rule action loosened to Log or Allow | Medium or High | Overrides cost at most 2 points, in either direction |
| RMW008 | Exclusion added (EqualsAny is High) | Medium or High | Exclusions cost at most 2 points, whatever their breadth |
| RMW009 | Allow custom rule added or widened | High if a client can meet the condition | Never penalised; can earn a hardening point |
| RMW010 | Blocking or rate-limit rule removed or weakened | Medium | Only the 2 or 1 point extras move |
| RMW011 | Body inspection off | Medium | Only 2 points |
| RMW012 | Coverage removed | High | Caught by the grade when the domain is in scope; the risk names it |
| RMW013 | WAF log removed | Medium | Caught as a B cap; the risk names the setting |
| RMW014 | Policy deleted | High | The grade sees the gap only after the deletion |
| RMW015 | Change could not be evaluated | High | Unsupported changes are invisible to grading |

## 9. Observations on the scoring model

These came from reading the rating engine against Microsoft's ARM reference. They are suggestions for
the maintainer. The gate does not change scoring, and covers each gap with a change risk instead.

1. **Prevention is per policy, not per surface.** The C cap applies only when every linked policy is in
   Detection. A Front Door whose main domain runs a Detection policy while a minor domain runs a
   Prevention one avoids the cap. Suggest weighting by surface and capping when any internet-facing
   surface is Detection only.
2. **Managed rule sets count if any linked policy has them.** Same pattern: one well configured policy
   lends its points to the others. Suggest judging per surface.
3. **Tuning hygiene saturates early.** Exclusions cost at most 2 points (one exclusion and twenty-nine
   cost the same). Action overrides cost at most 2 and ignore direction (tightening to Block costs the
   same as loosening to Log). Disabled rules cost at most 6. Suggest weighting by breadth and direction.
4. **A group override with no rules disables the whole group.** The ARM reference for
   `ManagedRuleGroupOverride.rules` says "If none specified, all rules in the group will be disabled."
   The parser counts zero. Suggest counting the group as disabled, with a cap.
5. **Override state defaults to Disabled.** The ARM reference for `ManagedRuleOverride.state` says
   "Defaults to Disabled if not specified." The parser counts only an explicit "Disabled". Suggest
   treating a missing state as Disabled.
6. **Allow rules are not penalised.** An Allow custom rule on a header, cookie or query string bypasses
   the managed rules for anyone who can set it. Today it can earn the geo or IP hardening point. Suggest
   a deduction for Allow on client-controlled values and no hardening points for Allow rules.
7. **Unknowns fail open.** An unreadable rule set catalogue scores "latest" as full points, unknown
   logging scores half, and a policy outside the scan scope counts as covering its surface. Sensible in
   an interactive tool; the gate treats the same warnings as failures.
8. **Origin exposure is not considered.** A WAF is only as good as the route around it. See FR-15.

## 10. Rollout

| Phase | Duration | Gate setting | Exit criterion |
|---|---|---|---|
| 1. Baseline | 1 week | `scan` only, daily | Every edge resource graded; owners known |
| 2. Report only | 2 to 4 weeks | `gate` with `continue-on-error` | Would-be blocks reviewed; templates fixed or waivers recorded |
| 3. Block High | Ongoing | Required check, `--block-on High`, `--min-grade C` on changed resources | Fewer than one false block per team per month |
| 4. Tighten | Per estate | `--block-on Medium`, `--min-grade B`, `--min-grade-scope all` for production | Production estate at B or better |

Waiver governance: CODEOWNERS on the waiver file, 90 day maximum expiry, a monthly report of open
waivers by age and owner.

## 11. Measures of success

| Measure | Target |
|---|---|
| Edge changes that pass through the gate | 100 percent of production edge deployments |
| WAF-weakening changes stopped before merge | Reported monthly; trend up at first, then down as L0 improves |
| Findings first seen at L5 (drift scan) | Trending to zero; each one traced to a missing earlier check |
| Open waivers past 60 days | Zero |
| Time the gate adds to a pull request | Under two minutes |
| False blocks | Under one per team per month after phase 3 |

## 12. Risks and mitigations

| Risk | Mitigation |
|---|---|
| What-if misses a change (nested template links, `reference()`, short-circuiting) | Fail on Unsupported and on what-if diagnostics; keep L4 and L5; prefer modules over template links |
| Teams see the gate as friction and waive everything | Clear fix text per risk; waivers need a reason, an approver and an end date; report waiver counts |
| The live estate changes between the gate and the deployment | Re-run what-if and the gate in the deployment job; deployment stacks with deny settings |
| CI identity drifts to write access | Separate CI and CD identities; Reader plus a what-if custom role only |
| Report leaks configuration | Job summary or private artifact only; never a public comment |
| Gate and web app disagree | The gate calls the web app's engine; snapshot tests pin the result |

## 13. Roadmap

1. Terraform plan adapter (FR-11). Terraform is common in large estates.
2. Offline template mode for untrusted pull requests (FR-12).
3. Deployment stack what-if (FR-13).
4. SARIF output (FR-14) and a published .NET tool and GitHub Action (FR-16).
5. Origin lockdown checks (FR-15).
6. Scoring model changes from section 9, if the maintainer agrees, released with a scoring version so
   grades stay comparable over time.

## Sources

- FRC, UK Corporate Governance Code 2024 and guidance: https://www.frc.org.uk/library/standards-codes-policy/corporate-governance/corporate-governance-code-guidance/
- NIS2 Directive (EU) 2022/2555: https://eur-lex.europa.eu/eli/dir/2022/2555/oj
- Cyber Resilience Act, Regulation (EU) 2024/2847: https://eur-lex.europa.eu/eli/reg/2024/2847/oj
- DORA, Regulation (EU) 2022/2554: https://eur-lex.europa.eu/eli/reg/2022/2554/oj
- PCI DSS v4.0.1: https://www.pcisecuritystandards.org/document_library/
- Azure WAF managed rule set support policy: https://learn.microsoft.com/azure/web-application-firewall/ruleset-support-policy
- Upgrade to Application Gateway WAF policy (legacy configuration retirement): https://learn.microsoft.com/azure/web-application-firewall/ag/upgrade-ag-waf-policy
- Azure Front Door (classic) retirement and CDN tiers: https://learn.microsoft.com/azure/frontdoor/front-door-cdn-comparison
- Bicep what-if, limitations and validation levels: https://learn.microsoft.com/azure/azure-resource-manager/bicep/deploy-what-if
- Validate Bicep changes and gate deployments: https://learn.microsoft.com/azure/azure-resource-manager/bicep/validation-deployment-gates
- ARM reference, Front Door WAF policy (`ManagedRuleGroupOverride`, `ManagedRuleOverride`): https://learn.microsoft.com/azure/templates/microsoft.network/frontdoorwebapplicationfirewallpolicies
