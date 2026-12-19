# Shift-left WAF gate: grade the change before it deploys

RateMyWAF grades a WAF as it is today. That is useful, and it is also late: by the time a scan finds a
policy left in Detection mode, it has been in Detection mode for real traffic. This command line adds the
same grading to the pull request, so a change that weakens a WAF is stopped before it reaches Azure.

Think of the difference between a smoke alarm and building control. A smoke alarm tells you the kitchen
is on fire. Building control looks at the plans and refuses the ones without a fire door. You still want
the smoke alarm, but you would rather the fire door was in the plans.

## What the gate does

```
pull request ──> what-if (Azure predicts the change, read-only)
                     │
                     ▼
       ┌──────────────────────────────┐
       │ estate now  (live scan or    │──> RateMyWAF grade, before
       │              snapshot)       │
       │ estate now + predicted change│──> RateMyWAF grade, after
       └──────────────────────────────┘
                     │
                     ▼
     compare grades  +  change risks  +  waivers  ──> pass or fail the check
```

1. **Read the estate.** A live, read-only scan through the same discovery code the web app uses. Every
   Resource Graph row and ARM list result is recorded. A saved snapshot can stand in for the live scan.
2. **Apply the change.** The `before` and `after` payloads from `az deployment ... what-if
   --result-format FullResourcePayloads` are applied to a copy of the recorded estate: creates and
   modifies replace the resource (keeping read-only properties such as policy links), deletes remove it
   and its children.
3. **Grade both.** The unchanged RateMyWAF engine grades every Front Door and Application Gateway in
   scope, before and after. No scoring logic is duplicated, so the gate and the web app always agree.
4. **Look at the change itself.** A grade can hide a dangerous change. Adding an Allow rule on a header
   keeps a policy at A while letting anyone who sends that header skip the managed rules. The gate checks
   the change for fifteen such risks (below).
5. **Decide.** The check fails when a grade drops, a changed resource falls below `--min-grade`, a risk at
   or above `--block-on` is not covered by a valid waiver, or the estate or the what-if could not be read
   in full. No result is a failed result.

## Try it without Azure

```bash
dotnet build src/RateMyWaf.Cli
alias ratemywaf='dotnet src/RateMyWaf.Cli/bin/Debug/net10.0/RateMyWaf.Cli.dll'

ratemywaf demo                                            # the built-in Contoso demo estate
ratemywaf scan --snapshot samples/gate/estate.json        # a recorded estate, graded offline
ratemywaf gate --snapshot samples/gate/estate.json --whatif samples/gate/whatif-allow-bypass.json
ratemywaf rules                                           # the change risks and their fixes
```

The samples are a synthetic Contoso estate (one Front Door Premium, one Application Gateway, both
graded A) and five what-if results:

| Sample | What the change does | Grade after | Gate |
|---|---|---|---|
| `whatif-safe.json` | Adds a Block rule | A (100) | passes |
| `whatif-detection.json` | Switches the policy to Detection | C (80) | fails: grade drop, RMW002 |
| `whatif-allow-bypass.json` | Adds an Allow rule on a request header | A (100) | fails: RMW009 |
| `whatif-group-disabled.json` | Overrides the SQLI group with no rules listed, and sets one XSS rule to Log with no state | A (99) | fails: RMW005; RMW006 warns |
| `whatif-domain-removed.json` | Drops a custom domain from the security policy | D (85) | fails: grade drop, RMW012 |

The third and fourth rows are the reason the gate looks past the grade.

## In a pipeline

Complete examples: [GitHub Actions](../samples/pipelines/github-actions-waf-gate.yml) and
[Azure Pipelines](../samples/pipelines/azure-pipelines-waf-gate.yml).

**Identity.** Use a CI identity that can read and preview but not change anything: Reader on the target
scope plus a custom role granting `Microsoft.Resources/deployments/whatIf/action`, with what-if run at
`--validation-level ProviderNoRbac` (Azure CLI 2.76.0 or later). Deploy with a separate CD identity after
approval. Do not give Azure credentials to `pull_request_target` workflows that run pull request code.
See Microsoft's [Validate Bicep changes and gate deployments](https://learn.microsoft.com/azure/azure-resource-manager/bicep/validation-deployment-gates).

**Predict the change.**

```bash
az deployment group what-if \
  --resource-group rg-edge \
  --parameters infra/edge/main.bicepparam \
  --validation-level ProviderNoRbac \
  --result-format FullResourcePayloads \
  --no-pretty-print --output json > whatif.json
```

Subscription, management group and tenant scope what-if work the same way. Pass several `--whatif`
files when one pull request deploys to several scopes.

**Grade it.**

```bash
ratemywaf gate --whatif whatif.json \
  --min-grade B \
  --waivers infra/edge/waf-waivers.json \
  --markdown "$GITHUB_STEP_SUMMARY" \
  --json waf-gate.json
```

| Option | Default | Meaning |
|---|---|---|
| `--whatif <file>` | required | What-if JSON. Repeat for several deployments. |
| `--snapshot <file>` | live scan | Use a saved estate (from `scan --save-snapshot`) instead of reading Azure. |
| `--no-live` | off | Grade against an empty estate: for greenfield deployments and tests. Rule set currency is not checked. |
| `--subscription <id>` | from the what-if IDs | Subscriptions to scan. |
| `--min-grade <A-F>` | none | Lowest acceptable grade after the change. |
| `--min-grade-scope affected\|all` | affected | Apply the minimum to changed resources only, or to everything in scope. |
| `--allow-grade-drop` | off | Do not fail on a grade drop (the minimum still applies). |
| `--block-on High\|Medium\|Info` | High | Fail on unwaived change risks at or above this severity. |
| `--waivers <file>` | none | Time-boxed acceptances of specific risks. |
| `--max-waiver-days <n>` | 90 | A waiver that expires further ahead than this does not apply. |
| `--allow-warnings` | off | Do not fail when part of the estate or the what-if could not be read. |
| `--markdown <file>` | none | Append a Markdown report (works with `$GITHUB_STEP_SUMMARY`). |
| `--json <file>` | none | Machine-readable result. |
| `--credential cli\|default` | cli | Azure CLI login (what `azure/login` and `AzureCLI@2` set up), or `DefaultAzureCredential`. |

Exit codes: `0` passed, `1` gate failed, `2` usage error, `3` could not evaluate. Under GitHub Actions
and Azure Pipelines each failure is also written as an error annotation on the run.

**Keep the report private.** What-if output can contain resource properties. Write the report to the
job summary or a private artifact, not to a public pull request comment.

**Roll out in report mode first.** Run the gate with `continue-on-error` for two to four weeks, read
what it would have blocked, fix the templates or record waivers, then make it a required check.

## Change risks

| ID | Risk | Severity |
|---|---|---|
| RMW001 | WAF policy disabled | High |
| RMW002 | Prevention switched to Detection (a missing mode reads as Detection) | High |
| RMW003 | Managed rule set removed | High for DRS or OWASP, Medium for Bot Manager |
| RMW004 | Managed rule set downgraded | Medium |
| RMW005 | Whole rule group disabled: a group override that lists no rules disables every rule in the group | High |
| RMW006 | Managed rule disabled, including an override with an action but no state, which defaults to Disabled | Medium |
| RMW007 | Managed rule action loosened to Log (Medium) or Allow (High) | Medium or High |
| RMW008 | Exclusion added (EqualsAny is High) | Medium or High |
| RMW009 | Allow custom rule added or widened: High when a client can meet the condition (header, cookie, query, body, URI, method) or it is negated, Medium for address or country only | Medium or High |
| RMW010 | Blocking or rate-limit custom rule removed, disabled or loosened | Medium |
| RMW011 | Request body inspection turned off | Medium |
| RMW012 | WAF coverage removed: domain dropped from a security policy, profile-level policy narrowed, gateway or listener policy detached, WAF tier dropped, classic endpoint link removed | High |
| RMW013 | WAF log category removed from a diagnostic setting | Medium |
| RMW014 | WAF policy deleted | High |
| RMW015 | What-if could not predict a WAF-relevant change (Unsupported, no `after` payload, or an unevaluated nested deployment) | High |

`ratemywaf rules` prints each risk with its fix.

## Waivers

Sometimes the risky change is the right call: a false positive is blocking checkout and the fix needs a
day. The answer is a waiver, written down, reviewed in the same pull request, and with an end date.

```json
{
  "waivers": [
    {
      "risk": "RMW009",
      "resource": "wafcontoso",
      "reason": "Internal tooling header allowed while the tool moves behind private link.",
      "expires": "2027-02-26",
      "approvedBy": "security-architecture",
      "reference": "CHANGE-1234"
    }
  ]
}
```

`risk` is a risk ID or `*`. `resource` matches the resource name or ID, with `*` as a wildcard.
`expires` is required. An expired waiver stops applying on its own, and the report says so. Protect the
waiver file with a CODEOWNERS entry so only the security owners can approve changes to it.

## Where the gate sits

The gate is one layer. It is strongest with the layers around it:

| Layer | When | Control |
|---|---|---|
| L0 | Before any code | A shared, secure-by-default WAF module: Prevention, current DRS, Bot Manager, logging on |
| L1 | On the laptop | Bicep linter rules and editor feedback |
| L2 | Pull request, no Azure | Static policy checks on the compiled template (PSRule, Rego) |
| **L3** | **Pull request, read-only Azure** | **This gate: grade before and after, change risks, waivers** |
| L4 | Deployment | Azure Policy in Deny effect for WAF settings, and deployment stacks with deny settings so the portal cannot undo the code |
| L5 | Daily | `ratemywaf scan` on a schedule, to catch drift and changes made outside the pipeline |
| L6 | Continuously | WAF log review in the RateMyWAF web app, to tune false positives with exclusions instead of Detection mode |

L5 and L6 are the backstop. If they find something, ask which earlier layer should have caught it, and
add the check there.

## What the gate does not do

- It trusts what-if. What-if does not resolve `reference()` values, does not look inside template specs
  or `templateLink` deployments, and can short-circuit large deployments. The gate fails closed on
  Unsupported results and on what-if diagnostics, but a change what-if never mentions is invisible to it.
- It reads ARM and Bicep what-if output. Terraform plans are not supported yet.
- It does not read WAF logs. Log analysis stays in the web app.
- It does not check origin lockdown (whether the origin can be reached without going through the WAF).
- It grades with the current scoring model. See the pull request notes for suggested scoring changes.
