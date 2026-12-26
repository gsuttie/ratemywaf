using RateMyWaf.Models;
using RateMyWaf.Services;

namespace RateMyWaf.Mcp;

/// <summary>
/// Read-only orchestration over the shared RateMyWAF engine. Used by the MCP tools and by tests.
/// Never generates or runs fix scripts, and never writes to Azure.
/// </summary>
public sealed class WafAuditService
{
    private readonly IAzureSubscriptionCatalog _catalog;
    private readonly WafDiscoveryService _discovery;
    private readonly WafLogAnalysisService _logs;

    public WafAuditService(
        IAzureSubscriptionCatalog catalog,
        WafDiscoveryService discovery,
        WafLogAnalysisService logs)
    {
        _catalog = catalog;
        _discovery = discovery;
        _logs = logs;
    }

    public async Task<ListScopeResult> ListScopeAsync(string? tenantId, CancellationToken ct = default)
    {
        var subscriptions = await _catalog.GetSubscriptionsAsync(ct);
        var tenants = await _catalog.GetTenantsAsync(ct);

        if (!string.IsNullOrWhiteSpace(tenantId))
        {
            subscriptions = subscriptions
                .Where(s => s.TenantId.Equals(tenantId, StringComparison.OrdinalIgnoreCase))
                .ToList();
        }

        var result = new ListScopeResult();
        foreach (var group in subscriptions.GroupBy(s => s.TenantId, StringComparer.OrdinalIgnoreCase))
        {
            var ids = group.Select(s => s.SubscriptionId).ToList();
            var summaries = ids.Count == 0
                ? new Dictionary<string, WafSubscriptionSummary>(StringComparer.OrdinalIgnoreCase)
                : await _discovery.GetSummariesAsync(ids, string.IsNullOrEmpty(group.Key) ? tenantId : group.Key, ct);

            foreach (var sub in group.OrderBy(s => s.DisplayName, StringComparer.OrdinalIgnoreCase))
            {
                summaries.TryGetValue(sub.SubscriptionId, out var summary);
                result.Subscriptions.Add(new ScopeSubscription
                {
                    SubscriptionId = sub.SubscriptionId,
                    DisplayName = sub.DisplayName,
                    State = sub.State,
                    TenantId = sub.TenantId,
                    FrontDoorCount = summary?.FrontDoorCount ?? 0,
                    ApplicationGatewayCount = summary?.AppGatewayCount ?? 0,
                    FrontDoorWafPolicyCount = summary?.FrontDoorPolicyCount ?? 0,
                    ApplicationGatewayWafPolicyCount = summary?.AppGatewayPolicyCount ?? 0
                });
            }
        }

        var tenantIds = result.Subscriptions.Select(s => s.TenantId)
            .Concat(tenants.Keys)
            .Where(t => !string.IsNullOrEmpty(t))
            .Distinct(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(tenantId))
            tenantIds = tenantIds.Where(t => t.Equals(tenantId, StringComparison.OrdinalIgnoreCase));

        foreach (var id in tenantIds)
        {
            result.Tenants.Add(tenants.TryGetValue(id, out var info)
                ? info
                : new TenantInfo { TenantId = id, DisplayName = id });
        }

        result.Summary = BuildScopeSummary(result);
        return result;
    }

    public async Task<ScanToolResult> ScanAsync(
        string flow,
        IReadOnlyList<string>? subscriptionIds,
        string? tenantId,
        IReadOnlyList<string>? resourceNames,
        bool includeFindings = true,
        bool sampleData = false,
        CancellationToken ct = default)
    {
        var flows = ParseFlows(flow);
        var ids = NormalizeIds(subscriptionIds);

        if (!sampleData && ids.Count == 0)
            throw new InvalidOperationException("subscriptionIds is required unless sampleData is true. Call ratemywaf_list_scope to discover subscription IDs.");

        if (sampleData && ids.Count == 0)
            ids = [DemoDataService.SubProd, DemoDataService.SubShared];

        var merged = new WafScanResult();
        foreach (var kind in flows)
        {
            var scan = sampleData
                ? DemoDataService.Scan(kind, ids)
                : await ScanLiveAsync(kind, ids, tenantId, ct);
            merged.Merge(scan);
            merged.Flow = kind;
        }

        FilterByNames(merged, resourceNames);

        var ratings = merged.Ratings
            .OrderByDescending(r => r.Grade, StringComparer.Ordinal)
            .ThenBy(r => r.Score)
            .ToList();
        var worst = WafRatingService.Worst(ratings);

        var result = new ScanToolResult
        {
            Flow = flows.Count == 2 ? "both" : FlowKey(flows[0]),
            SampleData = sampleData,
            SubscriptionIds = ids,
            OverallWorstGrade = worst?.Grade,
            OverallWorstGradeLabel = worst?.GradeLabel,
            Ratings = ratings,
            Findings = includeFindings ? merged.Findings : null,
            Policies = merged.WafPolicies,
            FrontDoors = merged.FrontDoors,
            ApplicationGateways = merged.AppGateways,
            Warnings = merged.Warnings
        };
        result.Summary = BuildScanSummary(result);
        return result;
    }

    public async Task<ResourceToolResult> GetResourceAsync(
        string? resourceId,
        string? name,
        IReadOnlyList<string>? subscriptionIds,
        bool sampleData = false,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(resourceId) && string.IsNullOrWhiteSpace(name))
            throw new InvalidOperationException("Provide resourceId, or name plus subscriptionIds.");

        WafFlowKind? hintedFlow = null;
        var ids = NormalizeIds(subscriptionIds);

        if (!string.IsNullOrWhiteSpace(resourceId))
        {
            hintedFlow = FlowFromResourceId(resourceId);
            var sub = SubscriptionFromResourceId(resourceId);
            if (!string.IsNullOrEmpty(sub) && ids.Count == 0)
                ids.Add(sub);
        }

        if (!sampleData && ids.Count == 0)
            throw new InvalidOperationException("subscriptionIds is required when looking up a resource by name (unless sampleData is true).");

        if (sampleData && ids.Count == 0)
            ids = [DemoDataService.SubProd, DemoDataService.SubShared];

        var flows = hintedFlow is { } flow
            ? new List<WafFlowKind> { flow }
            : [WafFlowKind.FrontDoor, WafFlowKind.ApplicationGateway];

        foreach (var kind in flows)
        {
            var scan = sampleData
                ? DemoDataService.Scan(kind, ids)
                : await ScanLiveAsync(kind, ids, tenantId: null, ct);

            var fd = scan.FrontDoors.FirstOrDefault(f => Matches(f.Id, f.Name, resourceId, name));
            if (fd is not null)
                return BuildResourceResult(scan, kind, fd, null, sampleData);

            var gw = scan.AppGateways.FirstOrDefault(g => Matches(g.Id, g.Name, resourceId, name));
            if (gw is not null)
                return BuildResourceResult(scan, kind, null, gw, sampleData);
        }

        throw new InvalidOperationException(
            "No Front Door or Application Gateway matched that resourceId or name in the selected subscriptions.");
    }

    public async Task<LogAnalysisToolResult> AnalyzeLogsAsync(
        string resourceId,
        string flow,
        string? timeRange,
        string? workspaceId,
        string? workspaceCustomerId,
        IReadOnlyList<string>? policyNames,
        bool sampleData = false,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(resourceId))
            throw new InvalidOperationException("resourceId is required.");

        var kind = ParseSingleFlow(flow);
        var range = string.IsNullOrWhiteSpace(timeRange) ? "24h" : timeRange.Trim();
        if (WafLogAnalysisService.TimeRanges.All(t => t.Key != range))
            throw new InvalidOperationException("timeRange must be one of: 1h, 6h, 24h, 3d, 7d, 14d, 30d.");

        var ids = new List<string>();
        var sub = SubscriptionFromResourceId(resourceId);
        if (!string.IsNullOrEmpty(sub)) ids.Add(sub);
        if (sampleData && ids.Count == 0)
            ids = [DemoDataService.SubProd, DemoDataService.SubShared];
        if (!sampleData && ids.Count == 0)
            throw new InvalidOperationException("resourceId must be a full ARM resource ID that includes the subscription.");

        var scan = sampleData
            ? DemoDataService.Scan(kind, ids)
            : await ScanLiveAsync(kind, ids, tenantId: null, ct);

        var fd = scan.FrontDoors.FirstOrDefault(f => f.Id.Equals(resourceId, StringComparison.OrdinalIgnoreCase));
        var gw = scan.AppGateways.FirstOrDefault(g => g.Id.Equals(resourceId, StringComparison.OrdinalIgnoreCase));
        if (fd is null && gw is null)
            throw new InvalidOperationException("That resourceId was not found in the selected flow and subscription.");

        var targetId = fd?.Id ?? gw!.Id;
        var targetName = fd?.Name ?? gw!.Name;
        var policies = WafPolicyLinks.LinkedPolicies(scan, targetId);
        if (policyNames is { Count: > 0 })
        {
            var wanted = new HashSet<string>(policyNames, StringComparer.OrdinalIgnoreCase);
            policies = policies.Where(p => wanted.Contains(p.Name)).ToList();
        }

        WafLogAnalysis analysis;
        if (sampleData)
        {
            analysis = DemoDataService.LogAnalysis(kind, targetId, targetName, policies, range);
            var demoWorkspace = ResolveDemoWorkspace(fd, gw, workspaceId, workspaceCustomerId);
            analysis.WorkspaceName = demoWorkspace?.Name ?? string.Empty;
        }
        else
        {
            var workspace = await ResolveWorkspaceAsync(scan, fd, gw, workspaceId, workspaceCustomerId, ids, ct);
            analysis = await _logs.AnalyzeAsync(kind, targetId, targetName, policies, range, tenantId: null, workspace, ct);
        }

        if (!analysis.LogsQueryable && !string.IsNullOrEmpty(analysis.QueryError))
            analysis.QueryError = SafeErrors.Sanitize(analysis.QueryError);

        var result = new LogAnalysisToolResult
        {
            SampleData = sampleData,
            Analysis = analysis,
            Summary = BuildLogSummary(analysis)
        };
        return result;
    }

    public static ScoringModelResult ScoringModel()
    {
        var result = new ScoringModelResult
        {
            Categories =
            [
                new() { Name = WafRatingService.CoverageCategory, Points = WafRatingService.CoveragePts, Description = "An enabled WAF policy on every endpoint, domain or listener (pro-rated)." },
                new() { Name = WafRatingService.PreventionCategory, Points = WafRatingService.PreventionPts, Description = "Linked policies blocking rather than only logging (pro-rated)." },
                new() { Name = WafRatingService.ManagedCategory, Points = WafRatingService.ManagedPts, Description = "Default rule set 10 · on the latest version 5 · Bot Manager rule set 5." },
                new() { Name = WafRatingService.LoggingCategory, Points = WafRatingService.LoggingPts, Description = "WAF diagnostic logs enabled 10 · flowing to Log Analytics 5." },
                new() { Name = WafRatingService.HygieneCategory, Points = WafRatingService.HygienePts, Description = "Deductions for disabled managed rules, action overrides and exclusions." },
                new() { Name = WafRatingService.ExtrasCategory, Points = WafRatingService.ExtrasPts, Description = "Rate-limit rule 2 · geo/IP rule 1 · request body inspection 2." },
            ],
            GradeBands =
            [
                new() { Grade = "A", MinimumScore = 90, Label = WafRatingService.LabelForGrade("A") },
                new() { Grade = "B", MinimumScore = 75, Label = WafRatingService.LabelForGrade("B") },
                new() { Grade = "C", MinimumScore = 60, Label = WafRatingService.LabelForGrade("C") },
                new() { Grade = "D", MinimumScore = 45, Label = WafRatingService.LabelForGrade("D") },
                new() { Grade = "E", MinimumScore = 30, Label = WafRatingService.LabelForGrade("E") },
                new() { Grade = "F", MinimumScore = 0, Label = WafRatingService.LabelForGrade("F") },
            ],
            HardCaps =
            [
                new() { Condition = "No enabled WAF policy is protecting the resource", MaxGrade = "F" },
                new() { Condition = "Any endpoint, domain or listener has no WAF at all", MaxGrade = "D" },
                new() { Condition = "All linked policies run in Detection mode", MaxGrade = "C" },
                new() { Condition = "No managed rule set is configured", MaxGrade = "C" },
                new() { Condition = "WAF logging is disabled", MaxGrade = "B" },
            ],
            Labels = WafRatingService.Legend
                .Select(l => new GradeLabel { Grade = l.Grade, Label = l.Label, Description = l.Description })
                .ToList()
        };
        result.Summary =
            "RateMyWAF scores 100 points across six categories and maps the total to A–F, then applies hard caps. " +
            "A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 45, E ≥ 30, F below. " +
            "Caps: no WAF → F; unprotected surface → D; Detection-only → C; no managed rules → C; logging off → B.";
        return result;
    }

    private async Task<WafScanResult> ScanLiveAsync(
        WafFlowKind flow, IReadOnlyList<string> subscriptionIds, string? tenantId, CancellationToken ct)
    {
        if (!string.IsNullOrWhiteSpace(tenantId) || subscriptionIds.Count == 0)
            return await _discovery.ScanAsync(flow, subscriptionIds, tenantId, ct: ct);

        var catalog = await _catalog.GetSubscriptionsAsync(ct);
        var groups = catalog
            .Where(s => subscriptionIds.Contains(s.SubscriptionId, StringComparer.OrdinalIgnoreCase))
            .GroupBy(s => s.TenantId, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (groups.Count == 0)
            return await _discovery.ScanAsync(flow, subscriptionIds, tenantId, ct: ct);

        var merged = new WafScanResult { Flow = flow };
        foreach (var group in groups)
            merged.Merge(await _discovery.ScanAsync(flow, group.Select(s => s.SubscriptionId).ToList(), group.Key, ct: ct));
        merged.CompletedAt = DateTime.Now;
        return merged;
    }

    private async Task<LogWorkspaceInfo?> ResolveWorkspaceAsync(
        WafScanResult scan, FrontDoorInfo? fd, AppGatewayInfo? gw,
        string? workspaceId, string? workspaceCustomerId,
        IReadOnlyList<string> scannedSubscriptionIds, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(workspaceId) && string.IsNullOrWhiteSpace(workspaceCustomerId))
        {
            var diagnosticIds = fd?.LogWorkspaceIds ?? gw?.LogWorkspaceIds ?? [];
            if (diagnosticIds.Count == 0) return null; // resource-centric auto-detect
            workspaceId = diagnosticIds[0];
        }

        var catalog = await _catalog.GetSubscriptionsAsync(ct);
        var allSubs = catalog.Select(s => s.SubscriptionId).ToList();
        if (allSubs.Count == 0) allSubs = scannedSubscriptionIds.ToList();

        var workspaces = await _discovery.GetWorkspacesAsync(allSubs, tenantId: null, ct);
        LogWorkspaceInfo? match = null;
        if (!string.IsNullOrWhiteSpace(workspaceId))
            match = workspaces.FirstOrDefault(w => w.Id.Equals(workspaceId, StringComparison.OrdinalIgnoreCase));
        if (match is null && !string.IsNullOrWhiteSpace(workspaceCustomerId))
            match = workspaces.FirstOrDefault(w => w.CustomerId.Equals(workspaceCustomerId, StringComparison.OrdinalIgnoreCase));

        if (match is not null) return match;

        if (!string.IsNullOrWhiteSpace(workspaceCustomerId))
            return new LogWorkspaceInfo { CustomerId = workspaceCustomerId, Id = workspaceId ?? "", Name = workspaceCustomerId };

        throw new InvalidOperationException(
            "Could not resolve that Log Analytics workspace. Pass workspaceCustomerId (the workspace GUID) or a workspace ARM ID the credential can read.");
    }

    private static LogWorkspaceInfo? ResolveDemoWorkspace(
        FrontDoorInfo? fd, AppGatewayInfo? gw, string? workspaceId, string? workspaceCustomerId)
    {
        var workspaces = DemoDataService.Workspaces();
        if (!string.IsNullOrWhiteSpace(workspaceId))
            return workspaces.FirstOrDefault(w => w.Id.Equals(workspaceId, StringComparison.OrdinalIgnoreCase));
        if (!string.IsNullOrWhiteSpace(workspaceCustomerId))
            return workspaces.FirstOrDefault(w => w.CustomerId.Equals(workspaceCustomerId, StringComparison.OrdinalIgnoreCase));
        var diagnostic = (fd?.LogWorkspaceIds ?? gw?.LogWorkspaceIds ?? []).FirstOrDefault();
        return diagnostic is null ? null : workspaces.FirstOrDefault(w => w.Id.Equals(diagnostic, StringComparison.OrdinalIgnoreCase));
    }

    private static ResourceToolResult BuildResourceResult(
        WafScanResult scan, WafFlowKind kind, FrontDoorInfo? fd, AppGatewayInfo? gw, bool sampleData)
    {
        var id = fd?.Id ?? gw!.Id;
        var name = fd?.Name ?? gw!.Name;
        var rating = scan.Ratings.FirstOrDefault(r => r.TargetId.Equals(id, StringComparison.OrdinalIgnoreCase));
        var surfaces = fd?.Endpoints ?? gw!.Listeners;
        var linked = WafPolicyLinks.LinkedPolicies(scan, id);
        var findings = scan.Findings
            .Where(f => f.ResourceId.Equals(id, StringComparison.OrdinalIgnoreCase) ||
                        linked.Any(p => p.Id.Equals(f.ResourceId, StringComparison.OrdinalIgnoreCase)))
            .ToList();

        var result = new ResourceToolResult
        {
            SampleData = sampleData,
            Flow = FlowKey(kind),
            FrontDoor = fd,
            ApplicationGateway = gw,
            Rating = rating,
            Surfaces = surfaces,
            LinkedPolicies = linked,
            Findings = findings
        };
        result.Summary = rating is null
            ? $"{name}: no rating was produced."
            : $"{name} scored {rating.Score}/100, grade {rating.Grade} ({rating.GradeLabel})" +
              (rating.CapReason is null ? "." : $". Cap: {rating.CapReason}") +
              (rating.Improvements.Count == 0
                  ? ""
                  : $" Top improvement: {rating.Improvements[0].Action} (+{rating.Improvements[0].PointsGained} → {rating.Improvements[0].ResultingGrade}).");
        return result;
    }

    private static void FilterByNames(WafScanResult scan, IReadOnlyList<string>? resourceNames)
    {
        if (resourceNames is not { Count: > 0 }) return;
        var names = new HashSet<string>(resourceNames, StringComparer.OrdinalIgnoreCase);
        scan.FrontDoors = scan.FrontDoors.Where(f => names.Contains(f.Name)).ToList();
        scan.AppGateways = scan.AppGateways.Where(g => names.Contains(g.Name)).ToList();
        var keepIds = scan.FrontDoors.Select(f => f.Id).Concat(scan.AppGateways.Select(g => g.Id))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        scan.Ratings = scan.Ratings.Where(r => keepIds.Contains(r.TargetId)).ToList();

        // Keep policies that are linked to a remaining resource, plus policies whose name was requested.
        var linkedPolicyIds = scan.FrontDoors.SelectMany(fd => WafPolicyLinks.LinkedPolicies(scan, fd.Id).Select(p => p.Id))
            .Concat(scan.AppGateways.SelectMany(gw => WafPolicyLinks.LinkedPolicies(scan, gw.Id).Select(p => p.Id)))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        scan.WafPolicies = scan.WafPolicies
            .Where(p => linkedPolicyIds.Contains(p.Id) || names.Contains(p.Name))
            .ToList();
        scan.Findings = scan.Findings
            .Where(f => names.Contains(f.ResourceName) ||
                        keepIds.Contains(f.ResourceId) ||
                        scan.WafPolicies.Any(p => p.Id.Equals(f.ResourceId, StringComparison.OrdinalIgnoreCase)))
            .ToList();
    }

    private static List<WafFlowKind> ParseFlows(string? flow)
    {
        var key = (flow ?? "").Trim();
        if (key.Equals("both", StringComparison.OrdinalIgnoreCase))
            return [WafFlowKind.FrontDoor, WafFlowKind.ApplicationGateway];
        return [ParseSingleFlow(key)];
    }

    private static WafFlowKind ParseSingleFlow(string? flow)
    {
        var key = (flow ?? "").Trim();
        if (key.Equals("frontDoor", StringComparison.OrdinalIgnoreCase) ||
            key.Equals("frontdoor", StringComparison.OrdinalIgnoreCase) ||
            key.Equals("FrontDoor", StringComparison.OrdinalIgnoreCase))
            return WafFlowKind.FrontDoor;
        if (key.Equals("applicationGateway", StringComparison.OrdinalIgnoreCase) ||
            key.Equals("appGateway", StringComparison.OrdinalIgnoreCase) ||
            key.Equals("applicationgateway", StringComparison.OrdinalIgnoreCase))
            return WafFlowKind.ApplicationGateway;
        throw new InvalidOperationException("flow must be 'frontDoor', 'applicationGateway', or 'both'.");
    }

    private static string FlowKey(WafFlowKind kind) =>
        kind == WafFlowKind.FrontDoor ? "frontDoor" : "applicationGateway";

    private static List<string> NormalizeIds(IReadOnlyList<string>? ids) =>
        ids?.Where(id => !string.IsNullOrWhiteSpace(id)).Select(id => id.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).ToList()
        ?? [];

    private static bool Matches(string id, string name, string? resourceId, string? resourceName)
    {
        if (!string.IsNullOrWhiteSpace(resourceId) && id.Equals(resourceId, StringComparison.OrdinalIgnoreCase))
            return true;
        if (!string.IsNullOrWhiteSpace(resourceName) && name.Equals(resourceName, StringComparison.OrdinalIgnoreCase))
            return true;
        return false;
    }

    internal static string? SubscriptionFromResourceId(string resourceId)
    {
        const string prefix = "/subscriptions/";
        if (!resourceId.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return null;
        var rest = resourceId[prefix.Length..];
        var slash = rest.IndexOf('/');
        return slash < 0 ? rest : rest[..slash];
    }

    internal static WafFlowKind? FlowFromResourceId(string resourceId)
    {
        if (resourceId.Contains("/Microsoft.Network/applicationGateways/", StringComparison.OrdinalIgnoreCase) ||
            resourceId.Contains("/Microsoft.Network/applicationgateways/", StringComparison.OrdinalIgnoreCase))
            return WafFlowKind.ApplicationGateway;
        if (resourceId.Contains("/Microsoft.Cdn/profiles/", StringComparison.OrdinalIgnoreCase) ||
            resourceId.Contains("/Microsoft.Network/frontdoors/", StringComparison.OrdinalIgnoreCase) ||
            resourceId.Contains("/Microsoft.Network/frontDoors/", StringComparison.OrdinalIgnoreCase))
            return WafFlowKind.FrontDoor;
        return null;
    }

    private static string BuildScopeSummary(ListScopeResult result)
    {
        if (result.Subscriptions.Count == 0)
            return "No subscriptions are visible to the current credential. Run 'az login' and make sure the account has Reader access.";
        var fd = result.Subscriptions.Sum(s => s.FrontDoorCount);
        var agw = result.Subscriptions.Sum(s => s.ApplicationGatewayCount);
        return $"Found {result.Subscriptions.Count} subscription(s) across {result.Tenants.Count} tenant(s): " +
               $"{fd} Front Door(s), {agw} Application Gateway(s).";
    }

    private static string BuildScanSummary(ScanToolResult result)
    {
        var count = result.Ratings.Count;
        if (count == 0)
            return $"Scan of {result.Flow} found no matching Front Doors or Application Gateways.";
        var worst = result.Ratings[0];
        var caps = result.Ratings.Count(r => r.CapReason is not null);
        var high = result.Findings?.Count(f => f.Severity == "High") ?? 0;
        return $"Scanned {count} resource(s) ({result.Flow}{(result.SampleData ? ", sample data" : "")}). " +
               $"Worst grade: {result.OverallWorstGrade} ({worst.TargetName}, {worst.Score}/100). " +
               $"{caps} resource(s) are capped. {high} high-severity finding(s). " +
               "Break hard caps first: unprotected surfaces, Detection-only, missing managed rules, disabled logging.";
    }

    private static string BuildLogSummary(WafLogAnalysis analysis)
    {
        if (!analysis.LogsQueryable)
            return $"Log analysis for {analysis.TargetName} failed: {analysis.QueryError}";
        var fp = analysis.RuleActivities.Count(a => a.Classification == "Possible false positive");
        var attack = analysis.RuleActivities.Count(a => a.Classification == "Likely real attack");
        return $"{analysis.TargetName} ({analysis.TimeRangeLabel}): {analysis.TotalEvents} event(s), " +
               $"{analysis.BlockedCount} blocked, {analysis.LoggedCount} logged. " +
               $"{attack} rule(s) look like real attacks, {fp} look like possible false positives. " +
               "Review those classifications before switching to Prevention mode or adding exclusions.";
    }
}
