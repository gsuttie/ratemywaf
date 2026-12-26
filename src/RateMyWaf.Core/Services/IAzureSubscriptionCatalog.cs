using RateMyWaf.Models;

namespace RateMyWaf.Services;

/// <summary>Read-only listing of the subscriptions and tenants visible to the current credential.</summary>
public interface IAzureSubscriptionCatalog
{
    Task<List<SubscriptionInfo>> GetSubscriptionsAsync(CancellationToken ct = default);
    Task<Dictionary<string, TenantInfo>> GetTenantsAsync(CancellationToken ct = default);
}
