using System.Text.Json.Nodes;
using RateMyWaf.Cli.Estate;
using RateMyWaf.Cli.WhatIf;

namespace RateMyWaf.Cli.Gate;

/// <summary>
/// Reads the before and after payloads of a what-if and reports the WAF changes that matter,
/// whatever they do to the grade. Pure: no Azure calls, deterministic for the same input.
/// </summary>
internal static class ChangeRiskAnalyzer
{
    internal const string TypeFdPolicy = "microsoft.network/frontdoorwebapplicationfirewallpolicies";
    internal const string TypeAppGwPolicy = "microsoft.network/applicationgatewaywebapplicationfirewallpolicies";
    internal const string TypeCdnPolicy = "microsoft.cdn/cdnwebapplicationfirewallpolicies";
    internal const string TypeSecurityPolicy = "microsoft.cdn/profiles/securitypolicies";
    internal const string TypeCustomDomain = "microsoft.cdn/profiles/customdomains";
    internal const string TypeAfdEndpoint = "microsoft.cdn/profiles/afdendpoints";
    internal const string TypeProfile = "microsoft.cdn/profiles";
    internal const string TypeAppGateway = "microsoft.network/applicationgateways";
    internal const string TypeClassicFrontDoor = "microsoft.network/frontdoors";
    internal const string TypeDiagnosticSetting = "microsoft.insights/diagnosticsettings";
    internal const string TypeDeployment = "microsoft.resources/deployments";

    private static readonly HashSet<string> PolicyTypes = [TypeFdPolicy, TypeAppGwPolicy, TypeCdnPolicy];
    private static readonly HashSet<string> EdgeTypes = [TypeProfile, TypeAppGateway, TypeClassicFrontDoor];

    /// <summary>Resource types whose changes can weaken a WAF; Unsupported on any of them fails closed.</summary>
    public static bool IsWafRelevant(WhatIfChange c) =>
        PolicyTypes.Contains(c.ResourceType) || EdgeTypes.Contains(c.ResourceType) ||
        c.ResourceType is TypeSecurityPolicy or TypeCustomDomain or TypeAfdEndpoint or TypeDeployment ||
        (c.ResourceType == TypeDiagnosticSetting && EdgeTypes.Contains(ResourceIds.TypeOf(DiagnosticParent(c.ResourceId))));

    /// <param name="changes">Every change of every what-if in the pull request.</param>
    /// <param name="stillCoveredAfter">
    /// Optional: true when a Front Door domain or endpoint ID is still covered by an enabled WAF policy
    /// in the predicted estate (for example by a security policy this what-if does not touch).
    /// </param>
    public static List<ChangeRisk> Analyze(IReadOnlyList<WhatIfChange> changes, Func<string, bool>? stillCoveredAfter = null)
    {
        var risks = new List<ChangeRisk>();
        var context = CrossChangeContext.From(changes);
        context.StillCoveredAfter = stillCoveredAfter;

        foreach (var change in changes)
        {
            if (change.Is("NoChange") || change.Is("Ignore")) continue;

            var suffix = change.IsPotential ? " (what-if lists this as a potential change)" : string.Empty;
            void Add(string id, RiskSeverity severity, string detail) =>
                risks.Add(new ChangeRisk { Id = id, Severity = severity, ResourceId = change.ResourceId, Detail = detail + suffix });

            if (change.Is("Unsupported") || (!change.Is("Delete") && change.After is null))
            {
                if (IsWafRelevant(change))
                    Add("RMW015", RiskSeverity.High,
                        $"what-if could not predict the {change.ChangeType} of {Describe(change)}" +
                        (change.UnsupportedReason is null ? (change.After is null && !change.Is("Unsupported") ? ": no 'after' payload (was --result-format FullResourcePayloads used?)." : ".") : $": {change.UnsupportedReason}"));
                continue;
            }

            switch (change.ResourceType)
            {
                case var t when PolicyTypes.Contains(t):
                    AnalyzePolicy(change, Add);
                    break;
                case TypeSecurityPolicy:
                    AnalyzeSecurityPolicy(change, context, Add);
                    break;
                case TypeAppGateway:
                    AnalyzeAppGateway(change, Add);
                    break;
                case TypeClassicFrontDoor:
                    AnalyzeClassicFrontDoor(change, Add);
                    break;
                case TypeDiagnosticSetting when EdgeTypes.Contains(ResourceIds.TypeOf(DiagnosticParent(change.ResourceId))):
                    AnalyzeDiagnosticSetting(change, Add);
                    break;
            }
        }

        return risks
            .OrderByDescending(r => r.Severity)
            .ThenBy(r => r.Id, StringComparer.Ordinal)
            .ThenBy(r => r.ResourceId, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    // ── WAF policies ────────────────────────────────────────────────────────

    private static void AnalyzePolicy(WhatIfChange change, Action<string, RiskSeverity, string> add)
    {
        var name = change.ResourceName;
        var before = PolicyView.From(change.Before);

        if (change.Is("Delete"))
        {
            if (before.Exists)
                add("RMW014", RiskSeverity.High,
                    $"WAF policy '{name}' is deleted" + (before.LinkCount > 0 ? $" while still linked to {before.LinkCount} resource(s)." : "."));
            return;
        }

        var after = PolicyView.From(change.After);
        if (!after.Exists) return;

        if (before.Exists && before.Enabled && !after.Enabled)
            add("RMW001", RiskSeverity.High, $"WAF policy '{name}' goes from Enabled to Disabled: it stops inspecting traffic.");

        if (before.Exists && before.IsPrevention && !after.IsPrevention)
            add("RMW002", RiskSeverity.High, $"WAF policy '{name}' goes from Prevention to {after.Mode}: attacks are logged but no longer blocked.");

        if (before.Exists && before.BodyCheck && !after.BodyCheck)
            add("RMW011", RiskSeverity.Medium, $"WAF policy '{name}' stops inspecting request bodies.");

        // Rule sets removed or downgraded.
        foreach (var old in before.RuleSets)
        {
            var now = after.RuleSets.FirstOrDefault(r => r.Type.Equals(old.Type, StringComparison.OrdinalIgnoreCase));
            if (now is null)
                add("RMW003", old.IsDefaultRuleSet ? RiskSeverity.High : RiskSeverity.Medium,
                    $"WAF policy '{name}' removes the managed rule set {old.Type} {old.Version}.");
            else if (CompareVersions(now.Version, old.Version) < 0)
                add("RMW004", RiskSeverity.Medium,
                    $"WAF policy '{name}' downgrades {old.Type} from {old.Version} to {now.Version}.");
        }

        // Rule group and rule overrides.
        foreach (var ruleSet in after.RuleSets)
        {
            var oldSet = before.RuleSets.FirstOrDefault(r => r.Type.Equals(ruleSet.Type, StringComparison.OrdinalIgnoreCase));
            foreach (var group in ruleSet.Groups.Values)
            {
                GroupView? oldGroup = null;
                oldSet?.Groups.TryGetValue(group.Name, out oldGroup);

                if (group.WholeGroupDisabled && oldGroup is not { WholeGroupDisabled: true })
                    add("RMW005", RiskSeverity.High,
                        $"WAF policy '{name}' disables every rule in {ruleSet.Type} group '{group.Name}' (a group override with no rules listed).");

                foreach (var rule in group.Rules.Values)
                {
                    RuleView? oldRule = null;
                    oldGroup?.Rules.TryGetValue(rule.RuleId, out oldRule);
                    var wasOn = oldRule is null ? oldGroup is not { WholeGroupDisabled: true } : oldRule.Enabled;

                    if (!rule.Enabled && wasOn)
                    {
                        add("RMW006", RiskSeverity.Medium,
                            $"WAF policy '{name}' disables managed rule {rule.RuleId} in '{group.Name}'" +
                            (rule.StateDefaulted
                                ? $"{(rule.Action is null ? "" : $" (the override sets action {rule.Action} but no state, and state defaults to Disabled)")}."
                                : "."));
                        continue;
                    }

                    if (rule.Enabled && IsLoose(rule.Action) && !(oldRule is { Enabled: true } && IsLoose(oldRule.Action) && Same(oldRule.Action, rule.Action)))
                    {
                        var allow = Same(rule.Action, "Allow");
                        add("RMW007", allow ? RiskSeverity.High : RiskSeverity.Medium,
                            $"WAF policy '{name}' sets managed rule {rule.RuleId} in '{group.Name}' to {rule.Action}" +
                            (allow ? ": matching requests skip all further inspection." : ": it no longer blocks."));
                    }
                }
            }
        }

        // Exclusions.
        foreach (var (key, exclusion) in after.Exclusions)
            if (!before.Exclusions.ContainsKey(key))
                add("RMW008", exclusion.Broad ? RiskSeverity.High : RiskSeverity.Medium,
                    $"WAF policy '{name}' adds the exclusion {exclusion.Label}" +
                    (exclusion.Broad ? ": EqualsAny excludes every value of that request part." : "."));

        // Custom rules: Allow rules added or widened.
        foreach (var rule in after.CustomRules.Values.Where(r => r.Enabled && r.IsAllow))
        {
            before.CustomRules.TryGetValue(rule.Name, out var old);
            if (old is { Enabled: true, IsAllow: true } && old.Signature == rule.Signature) continue;

            var spoofable = rule.Conditions.Count == 0 || rule.Conditions.Any(c => c.ClientControlled || c.Negated);
            var what = rule.Conditions.Count == 0 ? "every request" : string.Join(" AND ", rule.Conditions.Select(c => c.Describe()));
            add("RMW009", spoofable ? RiskSeverity.High : RiskSeverity.Medium,
                $"WAF policy '{name}' {(old is null ? "adds" : "changes")} custom rule '{rule.Name}' to Allow when {what}" +
                (spoofable ? ": a client can meet this condition and skip the managed rules." : ": requests from these addresses skip the managed rules."));
        }

        // Custom rules: blocking rules removed, disabled or loosened.
        foreach (var old in before.CustomRules.Values.Where(r => r.Enabled && r.IsBlocking))
        {
            after.CustomRules.TryGetValue(old.Name, out var now);
            if (now is null)
                add("RMW010", RiskSeverity.Medium, $"WAF policy '{name}' removes the {old.RuleType} '{old.Name}' ({old.Action}).");
            else if (!now.Enabled)
                add("RMW010", RiskSeverity.Medium, $"WAF policy '{name}' disables the {old.RuleType} '{old.Name}' ({old.Action}).");
            else if (!now.IsBlocking && !now.IsAllow)
                add("RMW010", RiskSeverity.Medium, $"WAF policy '{name}' changes custom rule '{old.Name}' from {old.Action} to {now.Action}.");
        }
    }

    // ── Front Door security policies (domain coverage) ─────────────────────

    private static void AnalyzeSecurityPolicy(WhatIfChange change, CrossChangeContext context, Action<string, RiskSeverity, string> add)
    {
        var before = SecurityPolicyCoverage.From(change.Before);
        if (!before.Any) return;
        var after = change.Is("Delete") ? SecurityPolicyCoverage.Empty : SecurityPolicyCoverage.From(change.After);
        if (after.ProfileLevel) return;

        var lost = before.ProfileLevel
            ? new List<string> { "every domain of the profile" }
            : before.Domains
                .Where(d => !after.Domains.Contains(d, StringComparer.OrdinalIgnoreCase))
                .Where(d => !context.DomainsCoveredAfter.Contains(ResourceIds.Key(d)))   // moved to another security policy
                .Where(d => !context.DeletedIds.Contains(ResourceIds.Key(d)))            // the domain itself goes away
                .Where(d => context.StillCoveredAfter?.Invoke(d) != true)               // covered by a policy outside this change
                .Select(ResourceIds.LastSegment)
                .ToList();
        if (lost.Count == 0) return;

        add("RMW012", RiskSeverity.High,
            change.Is("Delete")
                ? $"Security policy '{change.ResourceName}' is deleted: {string.Join(", ", lost)} lose their WAF."
                : $"Security policy '{change.ResourceName}' stops covering {string.Join(", ", lost)}, which no other security policy in this change picks up.");
    }

    // ── Application Gateway ─────────────────────────────────────────────────

    private static void AnalyzeAppGateway(WhatIfChange change, Action<string, RiskSeverity, string> add)
    {
        if (change.Is("Delete") || change.Before is null || change.After is null) return;
        var name = change.ResourceName;
        var b = JsonRead.Obj(change.Before, "properties");
        var a = JsonRead.Obj(change.After, "properties");

        var oldTier = JsonRead.Str(JsonRead.Obj(b, "sku"), "tier");
        var newTier = JsonRead.Str(JsonRead.Obj(a, "sku"), "tier");
        if (oldTier.StartsWith("WAF", StringComparison.OrdinalIgnoreCase) && newTier.Length > 0 && !newTier.StartsWith("WAF", StringComparison.OrdinalIgnoreCase))
            add("RMW012", RiskSeverity.High, $"Application Gateway '{name}' moves from the {oldTier} tier to {newTier}, which has no WAF.");

        var oldPolicy = JsonRead.Str(JsonRead.Obj(b, "firewallPolicy"), "id");
        var newPolicy = JsonRead.Str(JsonRead.Obj(a, "firewallPolicy"), "id");
        if (oldPolicy.Length > 0 && newPolicy.Length == 0)
            add("RMW012", RiskSeverity.High, $"Application Gateway '{name}' detaches its gateway-level WAF policy '{ResourceIds.LastSegment(oldPolicy)}'.");

        if (newPolicy.Length == 0)
        {
            var newListeners = JsonRead.Arr(a, "httpListeners").ToDictionary(l => JsonRead.Str(l, "name"), StringComparer.OrdinalIgnoreCase);
            foreach (var listener in JsonRead.Arr(b, "httpListeners"))
            {
                var listenerName = JsonRead.Str(listener, "name");
                var had = JsonRead.Str(JsonRead.Obj(JsonRead.Obj(listener, "properties"), "firewallPolicy"), "id");
                if (had.Length == 0 || !newListeners.TryGetValue(listenerName, out var now)) continue;
                if (JsonRead.Str(JsonRead.Obj(JsonRead.Obj(now, "properties"), "firewallPolicy"), "id").Length == 0)
                    add("RMW012", RiskSeverity.High, $"Application Gateway '{name}' listener '{listenerName}' loses its WAF policy and no gateway-level policy covers it.");
            }
        }

        // Legacy inline configuration (retiring; still graded while it exists).
        var oldWaf = JsonRead.Obj(b, "webApplicationFirewallConfiguration");
        var newWaf = JsonRead.Obj(a, "webApplicationFirewallConfiguration");
        if (oldWaf is null) return;
        if (JsonRead.Flag(oldWaf, "enabled") == true && JsonRead.Flag(newWaf, "enabled") != true && newPolicy.Length == 0)
            add("RMW012", RiskSeverity.High, $"Application Gateway '{name}' turns off its inline WAF configuration with no WAF policy in its place.");
        if (JsonRead.Str(oldWaf, "firewallMode").Equals("Prevention", StringComparison.OrdinalIgnoreCase) &&
            JsonRead.Str(newWaf, "firewallMode").Equals("Detection", StringComparison.OrdinalIgnoreCase))
            add("RMW002", RiskSeverity.High, $"Application Gateway '{name}' switches its inline WAF from Prevention to Detection.");

        var oldGroups = DisabledGroups(oldWaf);
        foreach (var (group, rules) in DisabledGroups(newWaf))
        {
            oldGroups.TryGetValue(group, out var oldRules);
            if (rules.Count == 0 && (oldRules is null || oldRules.Count > 0))
                add("RMW005", RiskSeverity.High, $"Application Gateway '{name}' disables every rule in inline WAF group '{group}'.");
            else
                foreach (var rule in rules.Where(r => oldRules is null || (oldRules.Count > 0 && !oldRules.Contains(r))))
                    add("RMW006", RiskSeverity.Medium, $"Application Gateway '{name}' disables inline WAF rule {rule} in '{group}'.");
        }
    }

    private static Dictionary<string, HashSet<string>> DisabledGroups(JsonObject? waf) =>
        JsonRead.Arr(waf, "disabledRuleGroups")
            .GroupBy(g => JsonRead.Str(g, "ruleGroupName"), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(
                g => g.Key,
                g => g.SelectMany(x => JsonRead.Strings(x, "rules")).ToHashSet(StringComparer.OrdinalIgnoreCase),
                StringComparer.OrdinalIgnoreCase);

    // ── Front Door (classic) ───────────────────────────────────────────────

    private static void AnalyzeClassicFrontDoor(WhatIfChange change, Action<string, RiskSeverity, string> add)
    {
        if (change.Is("Delete") || change.Before is null || change.After is null) return;
        var now = JsonRead.Arr(JsonRead.Obj(change.After, "properties"), "frontendEndpoints")
            .ToDictionary(e => JsonRead.Str(e, "name"), StringComparer.OrdinalIgnoreCase);
        foreach (var endpoint in JsonRead.Arr(JsonRead.Obj(change.Before, "properties"), "frontendEndpoints"))
        {
            var endpointName = JsonRead.Str(endpoint, "name");
            if (WafLink(endpoint).Length == 0 || !now.TryGetValue(endpointName, out var after)) continue;
            if (WafLink(after).Length == 0)
                add("RMW012", RiskSeverity.High, $"Front Door (classic) '{change.ResourceName}' endpoint '{endpointName}' loses its WAF policy link.");
        }

        static string WafLink(JsonObject endpoint) =>
            JsonRead.Str(JsonRead.Obj(JsonRead.Obj(endpoint, "properties"), "webApplicationFirewallPolicyLink"), "id");
    }

    // ── Diagnostic settings (WAF logs) ─────────────────────────────────────

    private static void AnalyzeDiagnosticSetting(WhatIfChange change, Action<string, RiskSeverity, string> add)
    {
        var parent = ResourceIds.LastSegment(DiagnosticParent(change.ResourceId));
        if (!FirewallLogOn(change.Before)) return;
        if (change.Is("Delete"))
            add("RMW013", RiskSeverity.Medium, $"Diagnostic setting '{change.ResourceName}' on '{parent}' is deleted; it sent the WAF log.");
        else if (!FirewallLogOn(change.After))
            add("RMW013", RiskSeverity.Medium, $"Diagnostic setting '{change.ResourceName}' on '{parent}' stops sending the WAF log.");
    }

    private static bool FirewallLogOn(JsonObject? setting) =>
        JsonRead.Arr(JsonRead.Obj(setting, "properties"), "logs").Any(l =>
            JsonRead.Flag(l, "enabled") == true &&
            (JsonRead.Str(l, "category").Contains("FirewallLog", StringComparison.OrdinalIgnoreCase) ||
             JsonRead.Str(l, "categoryGroup").Equals("allLogs", StringComparison.OrdinalIgnoreCase)));

    internal static string DiagnosticParent(string id)
    {
        var i = id.IndexOf("/providers/microsoft.insights/diagnosticsettings/", StringComparison.OrdinalIgnoreCase);
        return i < 0 ? string.Empty : id[..i];
    }

    // ── Helpers ─────────────────────────────────────────────────────────────

    private static bool IsLoose(string? action) => Same(action, "Log") || Same(action, "Allow");

    private static bool Same(string? a, string? b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    private static string Describe(WhatIfChange c) => $"{c.ResourceType} '{c.ResourceName}'";

    internal static int CompareVersions(string a, string b)
    {
        static string Normalize(string v) => v.Contains('.') ? v : v + ".0";
        if (Version.TryParse(Normalize(a), out var va) && Version.TryParse(Normalize(b), out var vb))
            return va.CompareTo(vb);
        return string.Compare(a, b, StringComparison.OrdinalIgnoreCase);
    }

    private sealed class SecurityPolicyCoverage
    {
        public static readonly SecurityPolicyCoverage Empty = new();
        public bool ProfileLevel { get; private init; }
        public List<string> Domains { get; } = new();
        public bool Any => ProfileLevel || Domains.Count > 0;

        public static SecurityPolicyCoverage From(JsonObject? resource)
        {
            var parameters = JsonRead.Obj(JsonRead.Obj(resource, "properties"), "parameters");
            if (resource is null || !JsonRead.Str(parameters, "type").Equals("WebApplicationFirewall", StringComparison.OrdinalIgnoreCase)
                || JsonRead.Str(JsonRead.Obj(parameters, "wafPolicy"), "id").Length == 0)
                return Empty;

            var coverage = new SecurityPolicyCoverage { ProfileLevel = JsonRead.Flag(parameters, "isProfileLevel") == true };
            foreach (var association in JsonRead.Arr(parameters, "associations"))
                foreach (var domain in JsonRead.Arr(association, "domains"))
                {
                    var id = JsonRead.Str(domain, "id");
                    if (id.Length > 0) coverage.Domains.Add(id);
                }
            return coverage;
        }
    }

    /// <summary>Facts across all changes, so a domain moved between security policies is not reported as lost.</summary>
    private sealed class CrossChangeContext
    {
        public HashSet<string> DomainsCoveredAfter { get; } = new(StringComparer.Ordinal);
        public HashSet<string> DeletedIds { get; } = new(StringComparer.Ordinal);
        public Func<string, bool>? StillCoveredAfter { get; set; }

        public static CrossChangeContext From(IEnumerable<WhatIfChange> changes)
        {
            var context = new CrossChangeContext();
            foreach (var c in changes)
            {
                if (c.Is("Delete")) context.DeletedIds.Add(ResourceIds.Key(c.ResourceId));
                if (c.ResourceType != TypeSecurityPolicy || c.Is("Delete")) continue;
                var after = SecurityPolicyCoverage.From(c.After ?? c.Before);
                foreach (var d in after.Domains) context.DomainsCoveredAfter.Add(ResourceIds.Key(d));
            }
            return context;
        }
    }
}
