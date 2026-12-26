using Azure.Core;
using Azure.Identity;

namespace RateMyWaf.Services;

/// <summary>
/// Builds the Azure credential used by both the Blazor app and the MCP server.
/// Default is Azure CLI (<c>az login</c>). Pass <c>Default</c> to use
/// <see cref="DefaultAzureCredential"/> with interactive browser sign-in disabled.
/// </summary>
public static class AzureCredentialFactory
{
    public static TokenCredential Create(string? mode, string? tenantId = null)
    {
        var tenant = string.IsNullOrWhiteSpace(tenantId) ? null : tenantId.Trim();
        if (string.Equals(mode, "Default", StringComparison.OrdinalIgnoreCase))
        {
            var options = new DefaultAzureCredentialOptions
            {
                ExcludeInteractiveBrowserCredential = true
            };
            if (tenant is not null)
            {
                options.TenantId = tenant;
                options.VisualStudioTenantId = tenant;
                options.SharedTokenCacheTenantId = tenant;
            }
            return new DefaultAzureCredential(options);
        }

        return tenant is null
            ? new AzureCliCredential()
            : new AzureCliCredential(new AzureCliCredentialOptions { TenantId = tenant });
    }
}
