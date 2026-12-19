using System.Text.Json.Nodes;
using RateMyWaf.Cli.WhatIf;

namespace RateMyWaf.Cli.Tests;

internal static class Samples
{
    /// <summary>The repository root, found by walking up to RateMyWaf.slnx.</summary>
    public static string Root { get; } = FindRoot();

    public static string Path(string name) => System.IO.Path.Combine(Root, "samples", "gate", name);

    public static string Estate => Path("estate.json");

    private static string FindRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(System.IO.Path.Combine(dir.FullName, "RateMyWaf.slnx"))) dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("Could not find the repository root (RateMyWaf.slnx).");
    }
}

/// <summary>Builds what-if changes in the shapes ARM returns, for the change-risk tests.</summary>
internal static class Changes
{
    public const string Sub = "00000000-0000-0000-0000-000000000001";
    public const string Rg = $"/subscriptions/{Sub}/resourceGroups/rg-edge";
    public const string FdPolicyId = $"{Rg}/providers/Microsoft.Network/FrontDoorWebApplicationFirewallPolicies/wafcontoso";
    public const string AgwPolicyId = $"{Rg}/providers/Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/wafagw";
    public const string ProfileId = $"{Rg}/providers/Microsoft.Cdn/profiles/fd-contoso";
    public const string GatewayId = $"{Rg}/providers/Microsoft.Network/applicationGateways/agw-contoso";

    public static JsonObject Json(string json) => (JsonObject)JsonNode.Parse(json)!;

    public static WhatIfChange Modify(string id, JsonObject before, JsonObject after) =>
        new() { ResourceId = id, ChangeType = "Modify", Before = before, After = after };

    public static WhatIfChange Create(string id, JsonObject after) =>
        new() { ResourceId = id, ChangeType = "Create", After = after };

    public static WhatIfChange Delete(string id, JsonObject before) =>
        new() { ResourceId = id, ChangeType = "Delete", Before = before };

    /// <summary>A Front Door WAF policy in Prevention with DRS 2.1, Bot Manager 1.1 and two blocking custom rules.</summary>
    public static JsonObject FdPolicy(Action<JsonObject>? mutate = null)
    {
        var policy = Json($$"""
        {
          "id": "{{FdPolicyId}}", "name": "wafcontoso", "type": "Microsoft.Network/FrontDoorWebApplicationFirewallPolicies",
          "location": "Global", "sku": { "name": "Premium_AzureFrontDoor" },
          "properties": {
            "policySettings": { "enabledState": "Enabled", "mode": "Prevention", "requestBodyCheck": "Enabled" },
            "customRules": { "rules": [
              { "name": "RateLimitPerClient", "enabledState": "Enabled", "priority": 100, "ruleType": "RateLimitRule",
                "rateLimitDurationInMinutes": 1, "rateLimitThreshold": 1000,
                "matchConditions": [ { "matchVariable": "RequestUri", "operator": "Any", "negateCondition": false, "matchValue": [] } ],
                "action": "Block" },
              { "name": "BlockUnknownCountry", "enabledState": "Enabled", "priority": 200, "ruleType": "MatchRule",
                "matchConditions": [ { "matchVariable": "SocketAddr", "operator": "GeoMatch", "negateCondition": false, "matchValue": [ "ZZ" ] } ],
                "action": "Block" } ] },
            "managedRules": { "managedRuleSets": [
              { "ruleSetType": "Microsoft_DefaultRuleSet", "ruleSetVersion": "2.1", "ruleSetAction": "Block", "ruleGroupOverrides": [], "exclusions": [] },
              { "ruleSetType": "Microsoft_BotManagerRuleSet", "ruleSetVersion": "1.1", "ruleGroupOverrides": [], "exclusions": [] } ] }
          }
        }
        """);
        mutate?.Invoke(policy);
        return policy;
    }

    /// <summary>An Application Gateway WAF policy in Prevention with OWASP 3.2.</summary>
    public static JsonObject AgwPolicy(Action<JsonObject>? mutate = null)
    {
        var policy = Json($$"""
        {
          "id": "{{AgwPolicyId}}", "name": "wafagw", "type": "Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies",
          "location": "westeurope",
          "properties": {
            "policySettings": { "state": "Enabled", "mode": "Prevention", "requestBodyCheck": true },
            "customRules": [],
            "managedRules": { "managedRuleSets": [ { "ruleSetType": "OWASP", "ruleSetVersion": "3.2", "ruleGroupOverrides": [] } ], "exclusions": [] }
          }
        }
        """);
        mutate?.Invoke(policy);
        return policy;
    }

    public static JsonObject Props(JsonObject resource) => (JsonObject)resource["properties"]!;

    public static JsonArray CustomRules(JsonObject fdPolicy) => (JsonArray)Props(fdPolicy)["customRules"]!["rules"]!;

    public static JsonObject RuleSet(JsonObject policy, int index = 0) =>
        (JsonObject)Props(policy)["managedRules"]!["managedRuleSets"]![index]!;
}
