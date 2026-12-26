using System.Text.Json;
using RateMyWaf.Models;
using RateMyWaf.Services;
using RateMyWaf.Services.Azure;

namespace RateMyWaf.Mcp.Tests;

internal sealed class FakeAzureApi : IAzureApi
{
    public int Calls { get; private set; }
    public Exception? ThrowOnCall { get; set; }
    public List<JsonElement> GraphRows { get; set; } = [];
    public List<JsonElement> ArmItems { get; set; } = [];
    public List<Dictionary<string, JsonElement>> LogRows { get; set; } = [];

    public Task<List<JsonElement>> QueryResourceGraphAsync(string query, IReadOnlyCollection<string> subscriptionIds, string? tenantId, CancellationToken ct = default)
    {
        Calls++;
        if (ThrowOnCall is not null) throw ThrowOnCall;
        return Task.FromResult(GraphRows);
    }

    public Task<List<JsonElement>> GetArmListAsync(string url, string? tenantId, CancellationToken ct = default)
    {
        Calls++;
        if (ThrowOnCall is not null) throw ThrowOnCall;
        return Task.FromResult(ArmItems);
    }

    public Task<List<Dictionary<string, JsonElement>>> QueryLogAnalyticsAsync(string resourceId, string query, string? tenantId, CancellationToken ct = default)
    {
        Calls++;
        if (ThrowOnCall is not null) throw ThrowOnCall;
        return Task.FromResult(LogRows);
    }

    public Task<List<Dictionary<string, JsonElement>>> QueryLogAnalyticsWorkspaceAsync(string workspaceCustomerId, string query, string? tenantId, CancellationToken ct = default)
    {
        Calls++;
        if (ThrowOnCall is not null) throw ThrowOnCall;
        return Task.FromResult(LogRows);
    }
}

internal sealed class FakeCatalog : IAzureSubscriptionCatalog
{
    public Exception? ThrowOnCall { get; set; }
    public List<SubscriptionInfo> Subscriptions { get; set; } =
    [
        new() { SubscriptionId = "sub-1", DisplayName = "Prod", State = "Enabled", TenantId = "tenant-1" }
    ];
    public Dictionary<string, TenantInfo> Tenants { get; set; } = new(StringComparer.OrdinalIgnoreCase)
    {
        ["tenant-1"] = new() { TenantId = "tenant-1", DisplayName = "Contoso", DefaultDomain = "contoso.onmicrosoft.com" }
    };

    public Task<List<SubscriptionInfo>> GetSubscriptionsAsync(CancellationToken ct = default)
    {
        if (ThrowOnCall is not null) throw ThrowOnCall;
        return Task.FromResult(Subscriptions);
    }

    public Task<Dictionary<string, TenantInfo>> GetTenantsAsync(CancellationToken ct = default)
    {
        if (ThrowOnCall is not null) throw ThrowOnCall;
        return Task.FromResult(Tenants);
    }
}

internal sealed class ThrowingAzureApi : IAzureApi
{
    public Task<List<JsonElement>> QueryResourceGraphAsync(string query, IReadOnlyCollection<string> subscriptionIds, string? tenantId, CancellationToken ct = default) =>
        throw new InvalidOperationException("Azure must not be called when sampleData is true.");
    public Task<List<JsonElement>> GetArmListAsync(string url, string? tenantId, CancellationToken ct = default) =>
        throw new InvalidOperationException("Azure must not be called when sampleData is true.");
    public Task<List<Dictionary<string, JsonElement>>> QueryLogAnalyticsAsync(string resourceId, string query, string? tenantId, CancellationToken ct = default) =>
        throw new InvalidOperationException("Azure must not be called when sampleData is true.");
    public Task<List<Dictionary<string, JsonElement>>> QueryLogAnalyticsWorkspaceAsync(string workspaceCustomerId, string query, string? tenantId, CancellationToken ct = default) =>
        throw new InvalidOperationException("Azure must not be called when sampleData is true.");
}

internal sealed class ThrowingCatalog : IAzureSubscriptionCatalog
{
    public Task<List<SubscriptionInfo>> GetSubscriptionsAsync(CancellationToken ct = default) =>
        throw new InvalidOperationException("Azure must not be called when sampleData is true.");
    public Task<Dictionary<string, TenantInfo>> GetTenantsAsync(CancellationToken ct = default) =>
        throw new InvalidOperationException("Azure must not be called when sampleData is true.");
}
