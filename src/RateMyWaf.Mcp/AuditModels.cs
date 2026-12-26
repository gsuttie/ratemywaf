using RateMyWaf.Models;

namespace RateMyWaf.Mcp;

public sealed class ListScopeResult
{
    public string Summary { get; set; } = string.Empty;
    public List<TenantInfo> Tenants { get; set; } = new();
    public List<ScopeSubscription> Subscriptions { get; set; } = new();
}

public sealed class ScopeSubscription
{
    public string SubscriptionId { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string State { get; set; } = string.Empty;
    public string TenantId { get; set; } = string.Empty;
    public int FrontDoorCount { get; set; }
    public int ApplicationGatewayCount { get; set; }
    public int FrontDoorWafPolicyCount { get; set; }
    public int ApplicationGatewayWafPolicyCount { get; set; }
}

public sealed class ScanToolResult
{
    public string Summary { get; set; } = string.Empty;
    public string Flow { get; set; } = string.Empty;
    public bool SampleData { get; set; }
    public List<string> SubscriptionIds { get; set; } = new();
    public string? OverallWorstGrade { get; set; }
    public string? OverallWorstGradeLabel { get; set; }
    public List<WafRating> Ratings { get; set; } = new();
    public List<WafFinding>? Findings { get; set; }
    public List<WafPolicyInfo> Policies { get; set; } = new();
    public List<FrontDoorInfo> FrontDoors { get; set; } = new();
    public List<AppGatewayInfo> ApplicationGateways { get; set; } = new();
    public List<string> Warnings { get; set; } = new();
}

public sealed class ResourceToolResult
{
    public string Summary { get; set; } = string.Empty;
    public bool SampleData { get; set; }
    public string Flow { get; set; } = string.Empty;
    public FrontDoorInfo? FrontDoor { get; set; }
    public AppGatewayInfo? ApplicationGateway { get; set; }
    public WafRating? Rating { get; set; }
    public List<WafSurfaceInfo> Surfaces { get; set; } = new();
    public List<WafPolicyInfo> LinkedPolicies { get; set; } = new();
    public List<WafFinding> Findings { get; set; } = new();
}

public sealed class LogAnalysisToolResult
{
    public string Summary { get; set; } = string.Empty;
    public bool SampleData { get; set; }
    public WafLogAnalysis Analysis { get; set; } = new();
}

public sealed class ScoringModelResult
{
    public string Summary { get; set; } = string.Empty;
    public List<ScoringCategory> Categories { get; set; } = new();
    public List<GradeBand> GradeBands { get; set; } = new();
    public List<HardCap> HardCaps { get; set; } = new();
    public List<GradeLabel> Labels { get; set; } = new();
}

public sealed class ScoringCategory
{
    public string Name { get; set; } = string.Empty;
    public int Points { get; set; }
    public string Description { get; set; } = string.Empty;
}

public sealed class GradeBand
{
    public string Grade { get; set; } = string.Empty;
    public int MinimumScore { get; set; }
    public string Label { get; set; } = string.Empty;
}

public sealed class HardCap
{
    public string Condition { get; set; } = string.Empty;
    public string MaxGrade { get; set; } = string.Empty;
}

public sealed class GradeLabel
{
    public string Grade { get; set; } = string.Empty;
    public string Label { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
}
