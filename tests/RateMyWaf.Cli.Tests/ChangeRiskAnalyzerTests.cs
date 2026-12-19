using System.Text.Json.Nodes;
using RateMyWaf.Cli.Gate;
using RateMyWaf.Cli.WhatIf;
using Xunit;
using static RateMyWaf.Cli.Tests.Changes;

namespace RateMyWaf.Cli.Tests;

public class ChangeRiskAnalyzerTests
{
    private static List<ChangeRisk> Analyze(params WhatIfChange[] changes) => ChangeRiskAnalyzer.Analyze(changes);

    private static ChangeRisk Single(string id, List<ChangeRisk> risks)
    {
        var match = risks.Where(r => r.Id == id).ToList();
        Assert.True(match.Count == 1, $"Expected one {id}, got: {string.Join("; ", risks.Select(r => $"{r.Id} {r.Detail}"))}");
        return match[0];
    }

    [Fact]
    public void Unchanged_policy_has_no_risks()
    {
        Assert.Empty(Analyze(Modify(FdPolicyId, FdPolicy(), FdPolicy())));
    }

    [Fact]
    public void RMW001_policy_disabled_is_high()
    {
        var risk = Single("RMW001", Analyze(Modify(FdPolicyId, FdPolicy(), FdPolicy(p => Props(p)["policySettings"]!["enabledState"] = "Disabled"))));
        Assert.Equal(RiskSeverity.High, risk.Severity);
    }

    [Fact]
    public void RMW002_prevention_to_detection_is_high_for_both_policy_shapes()
    {
        Single("RMW002", Analyze(Modify(FdPolicyId, FdPolicy(), FdPolicy(p => Props(p)["policySettings"]!["mode"] = "Detection"))));
        Single("RMW002", Analyze(Modify(AgwPolicyId, AgwPolicy(), AgwPolicy(p => Props(p)["policySettings"]!["mode"] = "Detection"))));
    }

    [Fact]
    public void RMW002_mode_left_out_reads_as_detection()
    {
        Single("RMW002", Analyze(Modify(FdPolicyId, FdPolicy(), FdPolicy(p => ((JsonObject)Props(p)["policySettings"]!).Remove("mode")))));
    }

    [Fact]
    public void RMW003_removing_drs_is_high_and_bot_manager_medium()
    {
        var drs = Single("RMW003", Analyze(Modify(FdPolicyId, FdPolicy(), FdPolicy(p => ((JsonArray)Props(p)["managedRules"]!["managedRuleSets"]!).RemoveAt(0)))));
        Assert.Equal(RiskSeverity.High, drs.Severity);
        var bot = Single("RMW003", Analyze(Modify(FdPolicyId, FdPolicy(), FdPolicy(p => ((JsonArray)Props(p)["managedRules"]!["managedRuleSets"]!).RemoveAt(1)))));
        Assert.Equal(RiskSeverity.Medium, bot.Severity);
    }

    [Fact]
    public void RMW004_downgrade_is_flagged_and_upgrade_is_not()
    {
        Single("RMW004", Analyze(Modify(FdPolicyId, FdPolicy(), FdPolicy(p => RuleSet(p)["ruleSetVersion"] = "2.0"))));
        Assert.Empty(Analyze(Modify(FdPolicyId, FdPolicy(p => RuleSet(p)["ruleSetVersion"] = "2.0"), FdPolicy())));
    }

    [Fact]
    public void RMW005_group_override_without_rules_disables_the_whole_group()
    {
        var risk = Single("RMW005", Analyze(Modify(FdPolicyId, FdPolicy(), FdPolicy(p =>
            RuleSet(p)["ruleGroupOverrides"] = new JsonArray(Json("""{ "ruleGroupName": "SQLI", "rules": [] }"""))))));
        Assert.Equal(RiskSeverity.High, risk.Severity);
        Assert.Contains("SQLI", risk.Detail);
    }

    [Fact]
    public void RMW005_not_raised_for_an_override_that_only_scopes_exclusions()
    {
        var risks = Analyze(Modify(FdPolicyId, FdPolicy(), FdPolicy(p =>
            RuleSet(p)["ruleGroupOverrides"] = new JsonArray(Json("""
                { "ruleGroupName": "SQLI", "rules": [],
                  "exclusions": [ { "matchVariable": "RequestCookieNames", "selectorMatchOperator": "Equals", "selector": "session" } ] }
                """)))));
        Assert.DoesNotContain(risks, r => r.Id == "RMW005");
        Assert.Equal(RiskSeverity.Medium, Single("RMW008", risks).Severity);
    }

    [Fact]
    public void RMW006_rule_with_action_but_no_state_is_disabled_by_default()
    {
        var risks = Analyze(Modify(FdPolicyId, FdPolicy(), FdPolicy(p =>
            RuleSet(p)["ruleGroupOverrides"] = new JsonArray(Json("""{ "ruleGroupName": "XSS", "rules": [ { "ruleId": "941100", "action": "Log" } ] }""")))));
        var risk = Single("RMW006", risks);
        Assert.Contains("defaults to Disabled", risk.Detail);
        Assert.DoesNotContain(risks, r => r.Id == "RMW007");
    }

    [Fact]
    public void RMW007_log_is_medium_and_allow_is_high()
    {
        WhatIfChange WithAction(string action) => Modify(FdPolicyId, FdPolicy(), FdPolicy(p =>
            RuleSet(p)["ruleGroupOverrides"] = new JsonArray(Json($$"""
                { "ruleGroupName": "XSS", "rules": [ { "ruleId": "941100", "enabledState": "Enabled", "action": "{{action}}" } ] }
                """))));

        Assert.Equal(RiskSeverity.Medium, Single("RMW007", Analyze(WithAction("Log"))).Severity);
        Assert.Equal(RiskSeverity.High, Single("RMW007", Analyze(WithAction("Allow"))).Severity);
        Assert.Empty(Analyze(WithAction("Block")));
    }

    [Fact]
    public void RMW008_equals_any_exclusion_is_high()
    {
        var risk = Single("RMW008", Analyze(Modify(FdPolicyId, FdPolicy(), FdPolicy(p =>
            RuleSet(p)["exclusions"] = new JsonArray(Json("""{ "matchVariable": "RequestHeaderNames", "selectorMatchOperator": "EqualsAny" }"""))))));
        Assert.Equal(RiskSeverity.High, risk.Severity);
    }

    [Fact]
    public void RMW008_existing_exclusion_is_not_reported_again()
    {
        static void Exclude(JsonObject p) =>
            RuleSet(p)["exclusions"] = new JsonArray(Json("""{ "matchVariable": "RequestCookieNames", "selectorMatchOperator": "Equals", "selector": "session" }"""));
        Assert.Empty(Analyze(Modify(FdPolicyId, FdPolicy(Exclude), FdPolicy(Exclude))));
    }

    [Fact]
    public void RMW009_allow_on_a_header_is_high()
    {
        var risk = Single("RMW009", Analyze(Modify(FdPolicyId, FdPolicy(), FdPolicy(p => CustomRules(p).Add(Json("""
            { "name": "AllowInternal", "enabledState": "Enabled", "priority": 50, "ruleType": "MatchRule",
              "matchConditions": [ { "matchVariable": "RequestHeader", "selector": "x-internal", "operator": "Equal", "matchValue": [ "1" ] } ],
              "action": "Allow" }
            """))))));
        Assert.Equal(RiskSeverity.High, risk.Severity);
        Assert.Contains("x-internal", risk.Detail);
    }

    [Fact]
    public void RMW009_allow_on_ip_addresses_only_is_medium_and_negated_ip_is_high()
    {
        WhatIfChange Allow(bool negate) => Modify(FdPolicyId, FdPolicy(), FdPolicy(p => CustomRules(p).Add(Json($$"""
            { "name": "AllowOffice", "enabledState": "Enabled", "priority": 50, "ruleType": "MatchRule",
              "matchConditions": [ { "matchVariable": "RemoteAddr", "operator": "IPMatch", "negateCondition": {{(negate ? "true" : "false")}}, "matchValue": [ "198.51.100.0/24" ] } ],
              "action": "Allow" }
            """))));
        Assert.Equal(RiskSeverity.Medium, Single("RMW009", Analyze(Allow(negate: false))).Severity);
        Assert.Equal(RiskSeverity.High, Single("RMW009", Analyze(Allow(negate: true))).Severity);
    }

    [Fact]
    public void RMW009_app_gateway_allow_on_a_cookie_is_high()
    {
        var risk = Single("RMW009", Analyze(Modify(AgwPolicyId, AgwPolicy(), AgwPolicy(p => ((JsonArray)Props(p)["customRules"]!).Add(Json("""
            { "name": "AllowPartner", "priority": 5, "ruleType": "MatchRule", "state": "Enabled", "action": "Allow",
              "matchConditions": [ { "matchVariables": [ { "variableName": "RequestCookies", "selector": "partner" } ],
                                     "operator": "Contains", "negationConditon": false, "matchValues": [ "yes" ] } ] }
            """))))));
        Assert.Equal(RiskSeverity.High, risk.Severity);
    }

    [Fact]
    public void RMW009_unchanged_allow_rule_is_not_reported()
    {
        static void AddAllow(JsonObject p) => CustomRules(p).Add(Json("""
            { "name": "AllowOffice", "enabledState": "Enabled", "priority": 50, "ruleType": "MatchRule",
              "matchConditions": [ { "matchVariable": "RemoteAddr", "operator": "IPMatch", "matchValue": [ "198.51.100.0/24" ] } ],
              "action": "Allow" }
            """));
        Assert.Empty(Analyze(Modify(FdPolicyId, FdPolicy(AddAllow), FdPolicy(AddAllow))));
    }

    [Fact]
    public void RMW010_removing_or_disabling_a_blocking_rule()
    {
        Single("RMW010", Analyze(Modify(FdPolicyId, FdPolicy(), FdPolicy(p => CustomRules(p).RemoveAt(0)))));
        Single("RMW010", Analyze(Modify(FdPolicyId, FdPolicy(), FdPolicy(p => CustomRules(p)[1]!["enabledState"] = "Disabled"))));
        Single("RMW010", Analyze(Modify(FdPolicyId, FdPolicy(), FdPolicy(p => CustomRules(p)[1]!["action"] = "Log"))));
    }

    [Fact]
    public void RMW011_request_body_inspection_off()
    {
        Single("RMW011", Analyze(Modify(FdPolicyId, FdPolicy(), FdPolicy(p => Props(p)["policySettings"]!["requestBodyCheck"] = "Disabled"))));
        Single("RMW011", Analyze(Modify(AgwPolicyId, AgwPolicy(), AgwPolicy(p => Props(p)["policySettings"]!["requestBodyCheck"] = false))));
    }

    private static JsonObject SecurityPolicy(bool profileLevel, params string[] domains) => Json($$"""
        { "id": "{{ProfileId}}/securityPolicies/sp", "name": "sp",
          "properties": { "parameters": { "type": "WebApplicationFirewall", "wafPolicy": { "id": "{{FdPolicyId}}" },
            "isProfileLevel": {{(profileLevel ? "true" : "false")}},
            "associations": [ { "domains": [ {{string.Join(",", domains.Select(d => $"{{ \"id\": \"{ProfileId}/customDomains/{d}\" }}"))}} ], "patternsToMatch": [ "/*" ] } ] } } }
        """);

    [Fact]
    public void RMW012_domain_dropped_from_security_policy()
    {
        var risk = Single("RMW012", Analyze(Modify($"{ProfileId}/securityPolicies/sp", SecurityPolicy(false, "www", "api"), SecurityPolicy(false, "www"))));
        Assert.Contains("api", risk.Detail);
    }

    [Fact]
    public void RMW012_not_raised_when_the_domain_moves_to_another_security_policy_or_is_deleted()
    {
        var moved = Analyze(
            Modify($"{ProfileId}/securityPolicies/sp", SecurityPolicy(false, "www", "api"), SecurityPolicy(false, "www")),
            Create($"{ProfileId}/securityPolicies/sp2", SecurityPolicy(false, "api")));
        Assert.DoesNotContain(moved, r => r.Id == "RMW012");

        var deleted = Analyze(
            Modify($"{ProfileId}/securityPolicies/sp", SecurityPolicy(false, "www", "api"), SecurityPolicy(false, "www")),
            Delete($"{ProfileId}/customDomains/api", Json("{}")));
        Assert.DoesNotContain(deleted, r => r.Id == "RMW012");
    }

    [Fact]
    public void RMW012_profile_level_policy_removed_or_security_policy_deleted()
    {
        Single("RMW012", Analyze(Modify($"{ProfileId}/securityPolicies/sp", SecurityPolicy(true), SecurityPolicy(false, "www"))));
        Single("RMW012", Analyze(Delete($"{ProfileId}/securityPolicies/sp", SecurityPolicy(false, "www"))));
    }

    private static JsonObject Gateway(string tier, string? policyId, string? listenerPolicyId = null) => Json($$"""
        { "id": "{{GatewayId}}", "name": "agw-contoso",
          "properties": { "sku": { "name": "{{tier}}", "tier": "{{tier}}" },
            {{(policyId is null ? "" : $"\"firewallPolicy\": {{ \"id\": \"{policyId}\" }},")}}
            "httpListeners": [ { "name": "https", "properties": { "protocol": "Https"
              {{(listenerPolicyId is null ? "" : $", \"firewallPolicy\": {{ \"id\": \"{listenerPolicyId}\" }}")}} } } ] } }
        """);

    [Fact]
    public void RMW012_app_gateway_policy_detached_tier_dropped_or_listener_uncovered()
    {
        Single("RMW012", Analyze(Modify(GatewayId, Gateway("WAF_v2", AgwPolicyId), Gateway("WAF_v2", null))));
        Assert.Contains(Analyze(Modify(GatewayId, Gateway("WAF_v2", AgwPolicyId), Gateway("Standard_v2", AgwPolicyId))), r => r.Id == "RMW012");
        Single("RMW012", Analyze(Modify(GatewayId, Gateway("WAF_v2", null, AgwPolicyId), Gateway("WAF_v2", null))));
        Assert.Empty(Analyze(Modify(GatewayId, Gateway("WAF_v2", AgwPolicyId), Gateway("WAF_v2", AgwPolicyId))));
    }

    [Fact]
    public void RMW012_classic_front_door_endpoint_loses_its_waf_link()
    {
        static JsonObject ClassicFd(bool linked) => Json($$"""
            { "id": "{{Rg}}/providers/Microsoft.Network/frontDoors/fd-classic", "name": "fd-classic",
              "properties": { "frontendEndpoints": [ { "name": "www", "properties": { "hostName": "www.contoso.com"
                {{(linked ? $", \"webApplicationFirewallPolicyLink\": {{ \"id\": \"{FdPolicyId}\" }}" : "")}} } } ] } }
            """);
        Single("RMW012", Analyze(Modify($"{Rg}/providers/Microsoft.Network/frontDoors/fd-classic", ClassicFd(true), ClassicFd(false))));
    }

    [Fact]
    public void RMW005_and_RMW006_for_legacy_inline_app_gateway_configuration()
    {
        static JsonObject Legacy(string disabledGroups) => Json($$"""
            { "id": "{{GatewayId}}", "name": "agw-contoso",
              "properties": { "sku": { "tier": "WAF_v2" }, "webApplicationFirewallConfiguration": {
                "enabled": true, "firewallMode": "Prevention", "ruleSetType": "OWASP", "ruleSetVersion": "3.2",
                "disabledRuleGroups": {{disabledGroups}} } } }
            """);
        Single("RMW005", Analyze(Modify(GatewayId, Legacy("[]"), Legacy("""[ { "ruleGroupName": "REQUEST-942-APPLICATION-ATTACK-SQLI", "rules": [] } ]"""))));
        Single("RMW006", Analyze(Modify(GatewayId, Legacy("[]"), Legacy("""[ { "ruleGroupName": "REQUEST-942-APPLICATION-ATTACK-SQLI", "rules": [ 942430 ] } ]"""))));
    }

    [Fact]
    public void RMW013_waf_log_category_removed_from_diagnostic_setting()
    {
        var id = $"{ProfileId}/providers/Microsoft.Insights/diagnosticSettings/waf-logs";
        var on = Json("""{ "properties": { "logs": [ { "category": "FrontDoorWebApplicationFirewallLog", "enabled": true } ] } }""");
        var off = Json("""{ "properties": { "logs": [ { "category": "FrontDoorAccessLog", "enabled": true } ] } }""");
        Single("RMW013", Analyze(Modify(id, on, off)));
        Single("RMW013", Analyze(Delete(id, on)));
        Assert.Empty(Analyze(Modify(id, on, on)));
    }

    [Fact]
    public void RMW014_policy_deleted()
    {
        Assert.Equal(RiskSeverity.High, Single("RMW014", Analyze(Delete(FdPolicyId, FdPolicy()))).Severity);
    }

    [Fact]
    public void RMW015_unsupported_waf_change_fails_closed_and_other_resources_are_ignored()
    {
        var waf = new WhatIfChange { ResourceId = FdPolicyId, ChangeType = "Unsupported", UnsupportedReason = "reference() cannot be evaluated" };
        var storage = new WhatIfChange { ResourceId = $"{Rg}/providers/Microsoft.Storage/storageAccounts/stcontoso", ChangeType = "Unsupported" };
        var risks = Analyze(waf, storage);
        Assert.Equal(RiskSeverity.High, Single("RMW015", risks).Severity);
        Assert.Single(risks);
    }

    [Fact]
    public void RMW015_modify_without_after_payload_fails_closed()
    {
        Single("RMW015", Analyze(new WhatIfChange { ResourceId = FdPolicyId, ChangeType = "Modify", Before = FdPolicy() }));
    }

    [Fact]
    public void Potential_changes_are_marked()
    {
        var change = new WhatIfChange
        {
            ResourceId = FdPolicyId, ChangeType = "Modify", Before = FdPolicy(),
            After = FdPolicy(p => Props(p)["policySettings"]!["mode"] = "Detection"), IsPotential = true,
        };
        Assert.Contains("potential", Single("RMW002", Analyze(change)).Detail);
    }

    [Fact]
    public void Every_risk_id_has_a_title_and_a_fix()
    {
        foreach (var id in RiskCatalog.Ids)
        {
            Assert.NotEqual(id, RiskCatalog.Title(id));
            Assert.False(string.IsNullOrWhiteSpace(RiskCatalog.Fix(id)));
        }
        Assert.Equal(15, RiskCatalog.Ids.Count());
    }
}
