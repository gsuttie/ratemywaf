using System.Text.RegularExpressions;

namespace RateMyWaf.Mcp;

/// <summary>Turns Azure failures into short, actionable messages that never include tokens.</summary>
internal static partial class SafeErrors
{
    public static string Describe(Exception ex)
    {
        var raw = Sanitize(ex.Message);
        var combined = raw + " " + Sanitize(ex.InnerException?.Message ?? "");

        if (LooksLikeAuthFailure(combined))
            return "Could not authenticate to Azure. Run 'az login' (optionally with --tenant <tenant-id>) and try again. " +
                   "If you are not using the Azure CLI, set RATEMY_AZURE_CREDENTIAL=Default.";

        if (LooksLikeForbidden(combined))
        {
            if (combined.Contains("Log Analytics", StringComparison.OrdinalIgnoreCase) ||
                combined.Contains("workspace", StringComparison.OrdinalIgnoreCase) ||
                combined.Contains("api.loganalytics.io", StringComparison.OrdinalIgnoreCase))
                return "Azure denied the Log Analytics query (HTTP 403). Grant the signed-in identity Log Analytics Reader on the workspace that receives the WAF logs, then retry.";

            return "Azure denied the request (HTTP 403). Grant the signed-in identity Reader on the subscriptions you want to scan " +
                   "(and Log Analytics Reader on the workspace that receives WAF logs), then retry.";
        }

        if (combined.Contains("HTTP 404", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains("failed (404)", StringComparison.OrdinalIgnoreCase))
            return "Azure returned HTTP 404. Check the resource ID, subscription IDs, and that the WAF logs are sent to a Log Analytics workspace.";

        return string.IsNullOrWhiteSpace(raw)
            ? "The Azure request failed. Run 'az login' and confirm the identity has Reader access."
            : raw;
    }

    public static string Sanitize(string? message)
    {
        if (string.IsNullOrEmpty(message)) return string.Empty;
        var cleaned = BearerToken().Replace(message, "Bearer [redacted]");
        cleaned = JwtLike().Replace(cleaned, "[redacted-token]");
        cleaned = AccessTokenField().Replace(cleaned, "\"access_token\":\"[redacted]\"");
        return cleaned;
    }

    private static bool LooksLikeAuthFailure(string text) =>
        text.Contains("az login", StringComparison.OrdinalIgnoreCase) ||
        text.Contains("Could not acquire an Azure token", StringComparison.OrdinalIgnoreCase) ||
        text.Contains("CredentialUnavailable", StringComparison.OrdinalIgnoreCase) ||
        text.Contains("AADSTS", StringComparison.OrdinalIgnoreCase) ||
        text.Contains("HTTP 401", StringComparison.OrdinalIgnoreCase) ||
        text.Contains("failed (401)", StringComparison.OrdinalIgnoreCase) ||
        text.Contains("Unauthorized", StringComparison.OrdinalIgnoreCase);

    private static bool LooksLikeForbidden(string text) =>
        text.Contains("HTTP 403", StringComparison.OrdinalIgnoreCase) ||
        text.Contains("failed (403)", StringComparison.OrdinalIgnoreCase) ||
        text.Contains("AuthorizationFailed", StringComparison.OrdinalIgnoreCase) ||
        text.Contains("Forbidden", StringComparison.OrdinalIgnoreCase);

    [GeneratedRegex(@"Bearer\s+[A-Za-z0-9\-._~+/]+=*", RegexOptions.IgnoreCase)]
    private static partial Regex BearerToken();

    [GeneratedRegex(@"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")]
    private static partial Regex JwtLike();

    [GeneratedRegex("\"access_token\"\\s*:\\s*\"[^\"]+\"", RegexOptions.IgnoreCase)]
    private static partial Regex AccessTokenField();
}
