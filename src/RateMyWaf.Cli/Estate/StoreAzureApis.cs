using System.Text.Json;
using RateMyWaf.Services.Azure;

namespace RateMyWaf.Cli.Estate;

/// <summary>Passes every call to the live API and records what came back into an <see cref="EstateStore"/>.</summary>
internal sealed class RecordingAzureApi : IAzureApi
{
    private readonly IAzureApi _inner;
    private readonly EstateStore _store;
    private readonly Lock _gate = new();

    public RecordingAzureApi(IAzureApi inner, EstateStore store)
    {
        _inner = inner;
        _store = store;
    }

    public async Task<List<JsonElement>> QueryResourceGraphAsync(string query, IReadOnlyCollection<string> subscriptionIds, string? tenantId, CancellationToken ct = default)
    {
        var rows = await _inner.QueryResourceGraphAsync(query, subscriptionIds, tenantId, ct);
        lock (_gate) _store.RecordRows(rows);
        return rows;
    }

    public async Task<List<JsonElement>> GetArmListAsync(string url, string? tenantId, CancellationToken ct = default)
    {
        try
        {
            var items = await _inner.GetArmListAsync(url, tenantId, ct);
            lock (_gate) _store.RecordList(url, items);
            return items;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            lock (_gate) _store.RecordListError(url, ex.Message);
            throw;
        }
    }

    public Task<List<Dictionary<string, JsonElement>>> QueryLogAnalyticsAsync(string resourceId, string query, string? tenantId, CancellationToken ct = default) =>
        _inner.QueryLogAnalyticsAsync(resourceId, query, tenantId, ct);

    public Task<List<Dictionary<string, JsonElement>>> QueryLogAnalyticsWorkspaceAsync(string workspaceCustomerId, string query, string? tenantId, CancellationToken ct = default) =>
        _inner.QueryLogAnalyticsWorkspaceAsync(workspaceCustomerId, query, tenantId, ct);
}

/// <summary>Answers RateMyWAF's Azure calls from an <see cref="EstateStore"/>, with no network access.</summary>
internal sealed class StoreAzureApi : IAzureApi
{
    private readonly EstateStore _store;

    public StoreAzureApi(EstateStore store) => _store = store;

    public Task<List<JsonElement>> QueryResourceGraphAsync(string query, IReadOnlyCollection<string> subscriptionIds, string? tenantId, CancellationToken ct = default) =>
        Task.FromResult(_store.QueryRows(query, subscriptionIds).Select(r => JsonSerializer.SerializeToElement(r)).ToList());

    public Task<List<JsonElement>> GetArmListAsync(string url, string? tenantId, CancellationToken ct = default) =>
        Task.FromResult(_store.ListItems(url).Select(r => JsonSerializer.SerializeToElement(r)).ToList());

    public Task<List<Dictionary<string, JsonElement>>> QueryLogAnalyticsAsync(string resourceId, string query, string? tenantId, CancellationToken ct = default) =>
        throw new NotSupportedException("Log Analytics queries need live Azure access; an estate snapshot does not hold logs.");

    public Task<List<Dictionary<string, JsonElement>>> QueryLogAnalyticsWorkspaceAsync(string workspaceCustomerId, string query, string? tenantId, CancellationToken ct = default) =>
        throw new NotSupportedException("Log Analytics queries need live Azure access; an estate snapshot does not hold logs.");
}
