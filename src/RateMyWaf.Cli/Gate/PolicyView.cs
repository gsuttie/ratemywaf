using System.Text.Json;
using System.Text.Json.Nodes;
using RateMyWaf.Cli.WhatIf;

namespace RateMyWaf.Cli.Gate;

/// <summary>Case-insensitive readers over System.Text.Json.Nodes, tolerant of missing values.</summary>
internal static class JsonRead
{
    public static JsonObject? Obj(JsonNode? node, string name) => WhatIfResult.Get(node as JsonObject, name) as JsonObject;

    public static IEnumerable<JsonObject> Arr(JsonNode? node, string name) =>
        (WhatIfResult.Get(node as JsonObject, name) as JsonArray ?? new JsonArray()).OfType<JsonObject>();

    public static IEnumerable<string> Strings(JsonNode? node, string name) =>
        (WhatIfResult.Get(node as JsonObject, name) as JsonArray ?? new JsonArray())
            .OfType<JsonValue>()
            .Select(v => v.GetValueKind() == JsonValueKind.String ? v.GetValue<string>() : v.ToJsonString());

    public static string Str(JsonNode? node, string name) => WhatIfResult.Str(node as JsonObject, name);

    /// <summary>A boolean that may be written as true/false or "Enabled"/"Disabled"; null when absent.</summary>
    public static bool? Flag(JsonNode? node, string name)
    {
        var value = WhatIfResult.Get(node as JsonObject, name);
        if (value is not JsonValue v) return null;
        return v.GetValueKind() switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            JsonValueKind.String => v.GetValue<string>() switch
            {
                var s when s.Equals("Enabled", StringComparison.OrdinalIgnoreCase) || s.Equals("true", StringComparison.OrdinalIgnoreCase) => true,
                var s when s.Equals("Disabled", StringComparison.OrdinalIgnoreCase) || s.Equals("false", StringComparison.OrdinalIgnoreCase) => false,
                _ => null
            },
            _ => null
        };
    }

    public static string FirstNonEmpty(params string[] values) => values.FirstOrDefault(v => !string.IsNullOrEmpty(v)) ?? string.Empty;

    /// <summary>Stable text for a JSON value: object keys sorted, so equal content gives equal text.</summary>
    public static string Canonical(JsonNode? node) => node switch
    {
        null => "null",
        JsonObject o => "{" + string.Join(",", o.OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase)
            .Select(p => $"\"{p.Key.ToLowerInvariant()}\":{Canonical(p.Value)}")) + "}",
        JsonArray a => "[" + string.Join(",", a.Select(Canonical)) + "]",
        _ => node.ToJsonString()
    };
}

/// <summary>
/// The parts of a WAF policy (Front Door, Application Gateway or CDN) that the gate compares,
/// with Microsoft's documented defaults applied so a template and a live resource read the same.
/// </summary>
internal sealed class PolicyView
{
    public bool Exists { get; private init; }
    public bool Enabled { get; private init; } = true;

    /// <summary>"Prevention" or "Detection"; an unset mode reads as Detection.</summary>
    public string Mode { get; private init; } = "Detection";
    public bool BodyCheck { get; private init; } = true;
    public List<RuleSetView> RuleSets { get; } = new();

    /// <summary>Canonical text of each exclusion, keyed to a readable label.</summary>
    public Dictionary<string, ExclusionView> Exclusions { get; } = new(StringComparer.Ordinal);
    public Dictionary<string, CustomRuleView> CustomRules { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>How many domains, endpoints or listeners the service says the policy is linked to.</summary>
    public int LinkCount { get; private init; }

    public bool IsPrevention => Mode.Equals("Prevention", StringComparison.OrdinalIgnoreCase);

    public static readonly PolicyView None = new();

    public static PolicyView From(JsonObject? resource)
    {
        if (resource is null) return None;
        var props = JsonRead.Obj(resource, "properties") ?? new JsonObject();
        var settings = JsonRead.Obj(props, "policySettings");

        var mode = JsonRead.Str(settings, "mode");
        var view = new PolicyView
        {
            Exists = true,
            Enabled = !JsonRead.FirstNonEmpty(JsonRead.Str(settings, "state"), JsonRead.Str(settings, "enabledState"))
                .Equals("Disabled", StringComparison.OrdinalIgnoreCase),
            Mode = string.IsNullOrEmpty(mode) ? "Detection" : mode,
            BodyCheck = JsonRead.Flag(settings, "requestBodyCheck") ?? true,
            LinkCount = new[] { "frontendEndpointLinks", "routingRuleLinks", "securityPolicyLinks", "applicationGateways", "httpListeners", "pathBasedRules", "endpointLinks" }
                .Sum(k => JsonRead.Arr(props, k).Count()),
        };

        var managed = JsonRead.Obj(props, "managedRules");
        foreach (var exclusion in JsonRead.Arr(managed, "exclusions"))
            view.AddExclusion(exclusion, "policy");

        foreach (var rs in JsonRead.Arr(managed, "managedRuleSets"))
        {
            var ruleSet = new RuleSetView(JsonRead.Str(rs, "ruleSetType"), JsonRead.Str(rs, "ruleSetVersion"));
            view.RuleSets.Add(ruleSet);
            foreach (var exclusion in JsonRead.Arr(rs, "exclusions"))
                view.AddExclusion(exclusion, ruleSet.Type);

            foreach (var g in JsonRead.Arr(rs, "ruleGroupOverrides"))
            {
                var groupName = JsonRead.Str(g, "ruleGroupName");
                var rules = JsonRead.Arr(g, "rules").ToList();
                var groupExclusions = JsonRead.Arr(g, "exclusions").ToList();
                foreach (var exclusion in groupExclusions)
                    view.AddExclusion(exclusion, $"{ruleSet.Type} / {groupName}");

                // ARM reference, ManagedRuleGroupOverride.rules: "If none specified, all rules in the
                // group will be disabled." An override that carries exclusions only is read as scoping
                // those exclusions, not as switching the group off.
                var group = new GroupView(groupName, WholeGroupDisabled: rules.Count == 0 && groupExclusions.Count == 0);
                ruleSet.Groups[groupName] = group;

                foreach (var r in rules)
                {
                    var ruleId = JsonRead.Str(r, "ruleId");
                    var state = JsonRead.FirstNonEmpty(JsonRead.Str(r, "state"), JsonRead.Str(r, "enabledState"));
                    // ARM reference, ManagedRuleOverride.state: "Defaults to Disabled if not specified."
                    group.Rules[ruleId] = new RuleView(
                        ruleId,
                        Enabled: state.Equals("Enabled", StringComparison.OrdinalIgnoreCase),
                        StateDefaulted: string.IsNullOrEmpty(state),
                        Action: NullIfEmpty(JsonRead.Str(r, "action")));
                    foreach (var exclusion in JsonRead.Arr(r, "exclusions"))
                        view.AddExclusion(exclusion, $"{ruleSet.Type} / {groupName} / {ruleId}");
                }
            }
        }

        // Custom rules: Front Door and CDN wrap them as { rules: [...] }; Application Gateway uses an array.
        var custom = WhatIfResult.Get(props, "customRules");
        var customRules = custom is JsonArray direct
            ? direct.OfType<JsonObject>()
            : JsonRead.Arr(custom, "rules");
        foreach (var rule in customRules.Concat(JsonRead.Arr(JsonRead.Obj(props, "rateLimitRules"), "rules")))
        {
            var view1 = CustomRuleView.From(rule);
            view.CustomRules[view1.Name] = view1;
        }
        return view;
    }

    private void AddExclusion(JsonObject exclusion, string scope)
    {
        var key = $"{scope.ToLowerInvariant()}|{JsonRead.Canonical(exclusion)}";
        var variable = JsonRead.Str(exclusion, "matchVariable");
        var op = JsonRead.Str(exclusion, "selectorMatchOperator");
        var selector = JsonRead.Str(exclusion, "selector");
        Exclusions[key] = new ExclusionView(
            $"{variable} {op} '{selector}' (scope: {scope})".Replace(" ''", string.Empty),
            Broad: op.Equals("EqualsAny", StringComparison.OrdinalIgnoreCase));
    }

    private static string? NullIfEmpty(string s) => string.IsNullOrEmpty(s) ? null : s;
}

internal sealed record ExclusionView(string Label, bool Broad);

internal sealed class RuleSetView(string type, string version)
{
    public string Type { get; } = type;
    public string Version { get; } = version;
    public Dictionary<string, GroupView> Groups { get; } = new(StringComparer.OrdinalIgnoreCase);

    public bool IsDefaultRuleSet =>
        Type.Contains("DefaultRuleSet", StringComparison.OrdinalIgnoreCase) ||
        Type.Contains("OWASP", StringComparison.OrdinalIgnoreCase);
}

internal sealed record GroupView(string Name, bool WholeGroupDisabled)
{
    public Dictionary<string, RuleView> Rules { get; } = new(StringComparer.OrdinalIgnoreCase);
}

internal sealed record RuleView(string RuleId, bool Enabled, bool StateDefaulted, string? Action);

internal sealed class CustomRuleView
{
    public string Name { get; private init; } = string.Empty;
    public bool Enabled { get; private init; } = true;
    public string Action { get; private init; } = string.Empty;
    public string RuleType { get; private init; } = string.Empty;
    public List<ConditionView> Conditions { get; } = new();

    /// <summary>Canonical text of what the rule matches and does, to tell an edited rule from an unchanged one.</summary>
    public string Signature { get; private init; } = string.Empty;

    public bool IsAllow => Action.Equals("Allow", StringComparison.OrdinalIgnoreCase);

    public bool IsBlocking =>
        RuleType.Equals("RateLimitRule", StringComparison.OrdinalIgnoreCase) ||
        new[] { "Block", "Redirect", "JSChallenge", "CAPTCHA" }.Any(a => Action.Equals(a, StringComparison.OrdinalIgnoreCase));

    public static CustomRuleView From(JsonObject rule)
    {
        var view = new CustomRuleView
        {
            Name = JsonRead.Str(rule, "name"),
            Enabled = !JsonRead.FirstNonEmpty(JsonRead.Str(rule, "state"), JsonRead.Str(rule, "enabledState"))
                .Equals("Disabled", StringComparison.OrdinalIgnoreCase),
            Action = JsonRead.Str(rule, "action"),
            RuleType = JsonRead.Str(rule, "ruleType"),
            Signature = $"{JsonRead.Str(rule, "action")}|{JsonRead.Str(rule, "ruleType")}|{JsonRead.Canonical(WhatIfResult.Get(rule, "matchConditions"))}".ToLowerInvariant(),
        };

        foreach (var c in JsonRead.Arr(rule, "matchConditions"))
        {
            var variables = new List<string>();
            var fdVariable = JsonRead.Str(c, "matchVariable");
            if (!string.IsNullOrEmpty(fdVariable)) variables.Add(fdVariable);
            variables.AddRange(JsonRead.Arr(c, "matchVariables").Select(v => JsonRead.Str(v, "variableName")).Where(v => v.Length > 0));

            var negated = new[] { "negateCondition", "negationConditon", "negationCondition" }.Any(p => JsonRead.Flag(c, p) == true);
            var values = JsonRead.Strings(c, "matchValue").Concat(JsonRead.Strings(c, "matchValues")).ToList();
            var selector = JsonRead.FirstNonEmpty(JsonRead.Str(c, "selector"),
                JsonRead.Arr(c, "matchVariables").Select(v => JsonRead.Str(v, "selector")).FirstOrDefault(s => s.Length > 0) ?? string.Empty);
            view.Conditions.Add(new ConditionView(variables, selector, JsonRead.Str(c, "operator"), negated, values));
        }
        return view;
    }
}

internal sealed record ConditionView(List<string> Variables, string Selector, string Operator, bool Negated, List<string> Values)
{
    private static readonly string[] AddressVariables = ["RemoteAddr", "SocketAddr"];

    /// <summary>True when the client can choose the value (header, cookie, query, body, URI, method).</summary>
    public bool ClientControlled => Variables.Any(v => !AddressVariables.Contains(v, StringComparer.OrdinalIgnoreCase));

    public string Describe()
    {
        var variable = string.Join(", ", Variables) + (string.IsNullOrEmpty(Selector) ? "" : $".{Selector}");
        var values = Values.Count switch
        {
            0 => "",
            <= 3 => $" [{string.Join(", ", Values)}]",
            _ => $" [{string.Join(", ", Values.Take(3))}, +{Values.Count - 3} more]"
        };
        return $"{variable} {(Negated ? "NOT " : "")}{Operator}{values}".Trim();
    }
}
