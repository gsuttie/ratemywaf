using System.ComponentModel;
using System.Text.Json;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

namespace RateMyWaf.Mcp;

[McpServerToolType]
public sealed class RateMyWafTools
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    private readonly WafAuditService _audit;

    public RateMyWafTools(WafAuditService audit) => _audit = audit;

    [McpServerTool(Name = "ratemywaf_list_scope", Title = "List WAF scan scope",
        ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = true),
     Description("Lists tenants and subscriptions visible to the current Azure credential, with per-subscription Front Door, Application Gateway, and WAF policy counts. Read-only.")]
    public async Task<CallToolResult> ListScope(
        [Description("Optional Azure tenant ID to filter subscriptions.")] string? tenantId = null,
        CancellationToken cancellationToken = default)
    {
        return await RunAsync(() => _audit.ListScopeAsync(tenantId, cancellationToken), r => r.Summary);
    }

    [McpServerTool(Name = "ratemywaf_scan", Title = "Scan and grade WAFs",
        ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = true),
     Description("Discovers Front Door and/or Application Gateway WAFs, grades each A–F, and returns category breakdowns, cap reasons, prioritized improvements, findings, policy inventory, and the overall worst grade. Read-only. Set sampleData=true to use the built-in estate with no Azure credentials.")]
    public async Task<CallToolResult> Scan(
        [Description("frontDoor, applicationGateway, or both.")] string flow,
        [Description("Subscription IDs to scan. Required unless sampleData is true.")] string[]? subscriptionIds = null,
        [Description("Optional Azure tenant ID.")] string? tenantId = null,
        [Description("Optional resource names to keep in the result.")] string[]? resourceNames = null,
        [Description("Include findings with text fix guidance. Default true.")] bool includeFindings = true,
        [Description("Use the built-in sample estate and skip Azure. Default false.")] bool sampleData = false,
        CancellationToken cancellationToken = default)
    {
        return await RunAsync(
            () => _audit.ScanAsync(flow, subscriptionIds, tenantId, resourceNames, includeFindings, sampleData, cancellationToken),
            r => r.Summary);
    }

    [McpServerTool(Name = "ratemywaf_get_resource", Title = "Get one WAF resource",
        ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = true),
     Description("Returns one Front Door or Application Gateway's full rating breakdown, surfaces/coverage, linked policies, and findings. Identify it by resourceId, or by name plus subscriptionIds. Read-only.")]
    public async Task<CallToolResult> GetResource(
        [Description("Full ARM resource ID of the Front Door or Application Gateway.")] string? resourceId = null,
        [Description("Resource name, used with subscriptionIds when resourceId is omitted.")] string? name = null,
        [Description("Subscription IDs to search when looking up by name.")] string[]? subscriptionIds = null,
        [Description("Use the built-in sample estate and skip Azure. Default false.")] bool sampleData = false,
        CancellationToken cancellationToken = default)
    {
        return await RunAsync(
            () => _audit.GetResourceAsync(resourceId, name, subscriptionIds, sampleData, cancellationToken),
            r => r.Summary);
    }

    [McpServerTool(Name = "ratemywaf_analyze_logs", Title = "Analyse WAF logs",
        ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = true),
     Description("Queries WAF logs for one Front Door or Application Gateway and classifies each rule as a likely real attack, possible false positive, or needs review, with period-over-period changes. Read-only. Does not generate fix scripts.")]
    public async Task<CallToolResult> AnalyzeLogs(
        [Description("Full ARM resource ID of the Front Door or Application Gateway.")] string resourceId,
        [Description("frontDoor or applicationGateway.")] string flow,
        [Description("1h, 6h, 24h (default), 3d, 7d, 14d, or 30d.")] string timeRange = "24h",
        [Description("Optional Log Analytics workspace ARM ID. Default auto-detects from diagnostic settings.")] string? workspaceId = null,
        [Description("Optional Log Analytics workspace GUID (customer ID).")] string? workspaceCustomerId = null,
        [Description("Optional WAF policy names to include. Default is every linked policy.")] string[]? policyNames = null,
        [Description("Use the built-in sample estate and skip Azure. Default false.")] bool sampleData = false,
        CancellationToken cancellationToken = default)
    {
        return await RunAsync(
            () => _audit.AnalyzeLogsAsync(resourceId, flow, timeRange, workspaceId, workspaceCustomerId, policyNames, sampleData, cancellationToken),
            r => r.Summary);
    }

    [McpServerTool(Name = "ratemywaf_scoring_model", Title = "Show the A–F scoring model",
        ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false),
     Description("Returns the RateMyWAF scoring model: categories, weights, A–F grade bands, hard caps, and labels. Offline; no Azure calls.")]
    public Task<CallToolResult> ScoringModel()
    {
        var model = WafAuditService.ScoringModel();
        return Task.FromResult(Success(model, model.Summary));
    }

    private static async Task<CallToolResult> RunAsync<T>(Func<Task<T>> action, Func<T, string> summary)
    {
        try
        {
            var result = await action();
            return Success(result, summary(result));
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return Error(SafeErrors.Describe(ex));
        }
    }

    internal static CallToolResult Success<T>(T payload, string markdown)
    {
        var json = JsonSerializer.SerializeToElement(payload, JsonOptions);
        return new CallToolResult
        {
            Content = [new TextContentBlock { Text = markdown }],
            StructuredContent = json
        };
    }

    internal static CallToolResult Error(string message) => new()
    {
        IsError = true,
        Content = [new TextContentBlock { Text = message }]
    };
}
