namespace RateMyWaf.Cli.Estate;

/// <summary>Small helpers for Azure resource IDs and ARM URLs. Pure string work, no Azure calls.</summary>
internal static class ResourceIds
{
    /// <summary>Trims whitespace and a trailing slash.</summary>
    public static string Normalize(string id) => id.Trim().TrimEnd('/');

    /// <summary>Case-insensitive dictionary key for an ID or an ARM path.</summary>
    public static string Key(string id) => Normalize(id).ToLowerInvariant();

    public static string? SubscriptionOf(string id) => SegmentAfter(id, "subscriptions");

    public static string? ResourceGroupOf(string id) => SegmentAfter(id, "resourceGroups");

    public static string LastSegment(string id)
    {
        var trimmed = Normalize(id);
        var i = trimmed.LastIndexOf('/');
        return i < 0 ? trimmed : trimmed[(i + 1)..];
    }

    /// <summary>
    /// Lower-case resource type from an ID, for example
    /// <c>/subscriptions/s/resourceGroups/rg/providers/Microsoft.Cdn/profiles/p/securityPolicies/sp</c>
    /// gives <c>microsoft.cdn/profiles/securitypolicies</c>. Extension resources
    /// (<c>.../providers/Microsoft.Insights/diagnosticSettings/x</c>) take the last provider.
    /// </summary>
    public static string TypeOf(string id)
    {
        var segments = Normalize(id).Split('/', StringSplitOptions.RemoveEmptyEntries);
        var p = Array.FindLastIndex(segments, s => s.Equals("providers", StringComparison.OrdinalIgnoreCase));
        if (p < 0 || p + 2 >= segments.Length) return string.Empty;

        var parts = new List<string> { segments[p + 1] };
        for (var i = p + 2; i < segments.Length; i += 2) parts.Add(segments[i]);
        return string.Join('/', parts).ToLowerInvariant();
    }

    /// <summary>The collection path an item lives in: the ID without its last segment.</summary>
    public static string CollectionOf(string id)
    {
        var trimmed = Normalize(id);
        var i = trimmed.LastIndexOf('/');
        return i <= 0 ? string.Empty : trimmed[..i];
    }

    /// <summary>The ARM path of a URL: no scheme, host or query string.</summary>
    public static string PathOf(string url)
    {
        var path = url;
        if (Uri.TryCreate(url, UriKind.Absolute, out var uri)) path = uri.AbsolutePath;
        var q = path.IndexOf('?');
        if (q >= 0) path = path[..q];
        return Normalize(Uri.UnescapeDataString(path));
    }

    /// <summary>True when <paramref name="id"/> is <paramref name="parent"/> or sits underneath it.</summary>
    public static bool IsSameOrUnder(string id, string parent) =>
        Key(id) == Key(parent) || Key(id).StartsWith(Key(parent) + "/", StringComparison.Ordinal);

    private static string? SegmentAfter(string id, string name)
    {
        var segments = Normalize(id).Split('/', StringSplitOptions.RemoveEmptyEntries);
        for (var i = 0; i < segments.Length - 1; i++)
            if (segments[i].Equals(name, StringComparison.OrdinalIgnoreCase))
                return segments[i + 1];
        return null;
    }
}
