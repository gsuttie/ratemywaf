using Microsoft.Extensions.Logging;
using RateMyWaf.Models;
using RateMyWaf.Services;
using RateMyWaf.Services.Azure;

namespace RateMyWaf.Cli.Scanning;

/// <summary>
/// Runs RateMyWAF's own discovery and rating (the same code the web app uses) over any
/// <see cref="IAzureApi"/>: live Azure, a recording of it, or an estate snapshot.
/// </summary>
internal static class EstateScanner
{
    public static readonly WafFlowKind[] AllFlows = [WafFlowKind.FrontDoor, WafFlowKind.ApplicationGateway];

    /// <summary>The managed rule set catalogues discovery reads to judge "latest version".</summary>
    public static IEnumerable<string> RuleSetCatalogueUrls(string subscriptionId) =>
    [
        $"{AzureApi.ArmBase}/subscriptions/{subscriptionId}/providers/Microsoft.Network/applicationGatewayAvailableWafRuleSets?api-version=2023-09-01",
        $"{AzureApi.ArmBase}/subscriptions/{subscriptionId}/providers/Microsoft.Network/FrontDoorWebApplicationFirewallManagedRuleSets?api-version=2022-05-01",
        $"{AzureApi.ArmBase}/subscriptions/{subscriptionId}/providers/Microsoft.Cdn/cdnWebApplicationFirewallManagedRuleSets?api-version=2024-02-01",
    ];

    /// <summary>Scans every requested flow and returns one combined, rated result.</summary>
    public static async Task<WafScanResult> ScanAsync(
        IAzureApi api, IReadOnlyCollection<string> subscriptionIds, string? tenantId,
        IReadOnlyCollection<WafFlowKind> flows, ILoggerFactory loggerFactory, CancellationToken ct)
    {
        var discovery = new WafDiscoveryService(api, loggerFactory.CreateLogger<WafDiscoveryService>());
        var combined = new WafScanResult
        {
            Flow = flows.FirstOrDefault(),
            SubscriptionIds = subscriptionIds.ToList(),
        };

        foreach (var flow in flows)
        {
            var result = await discovery.ScanAsync(flow, subscriptionIds, tenantId, progress: null, ct);
            combined.AppGateways.AddRange(result.AppGateways);
            combined.FrontDoors.AddRange(result.FrontDoors);
            combined.WafPolicies.AddRange(result.WafPolicies);
            combined.Findings.AddRange(result.Findings);
            combined.Ratings.AddRange(result.Ratings);
            combined.Warnings.AddRange(result.Warnings.Select(w => $"{flow.Label()}: {w}"));
        }
        combined.Warnings = combined.Warnings.Distinct(StringComparer.Ordinal).ToList();
        return combined;
    }

    /// <summary>
    /// Reads every rule set catalogue for every subscription, so a recording or snapshot can also
    /// answer for a policy kind the estate does not have yet (a change may add one).
    /// </summary>
    public static async Task PrefetchCataloguesAsync(IAzureApi api, IEnumerable<string> subscriptionIds, string? tenantId, CancellationToken ct)
    {
        foreach (var sub in subscriptionIds)
            foreach (var url in RuleSetCatalogueUrls(sub))
            {
                try { await api.GetArmListAsync(url, tenantId, ct); }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    // Recorded as an error by the recording layer; discovery reports it as a warning on replay.
                }
            }
    }

    public static IReadOnlyCollection<WafFlowKind> ParseFlow(string? value) => (value ?? "all").ToLowerInvariant() switch
    {
        "all" => AllFlows,
        "frontdoor" or "front-door" or "fd" => [WafFlowKind.FrontDoor],
        "appgateway" or "app-gateway" or "applicationgateway" or "agw" => [WafFlowKind.ApplicationGateway],
        _ => throw new ArgumentException($"Unknown --flow '{value}'. Use all, frontdoor or appgateway.")
    };
}
