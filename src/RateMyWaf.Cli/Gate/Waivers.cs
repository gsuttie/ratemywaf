using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using RateMyWaf.Cli.WhatIf;

namespace RateMyWaf.Cli.Gate;

/// <summary>
/// A recorded, time-boxed acceptance of one change risk. Kept in the repository next to the WAF
/// code, so accepting a risk is itself a reviewed change with a name, a reason and an end date.
/// </summary>
internal sealed class Waiver
{
    /// <summary>A risk ID such as RMW009, or * for any.</summary>
    public required string Risk { get; init; }

    /// <summary>A resource name or ID; * matches any run of characters.</summary>
    public required string Resource { get; init; }
    public required string Reason { get; init; }
    public required DateOnly Expires { get; init; }
    public string? ApprovedBy { get; init; }
    public string? Reference { get; init; }

    public bool Matches(ChangeRisk risk) =>
        (Risk == "*" || Risk.Equals(risk.Id, StringComparison.OrdinalIgnoreCase)) &&
        (Glob(Resource, risk.ResourceName) || Glob(Resource, risk.ResourceId));

    private static bool Glob(string pattern, string value) =>
        Regex.IsMatch(value, "^" + Regex.Escape(pattern).Replace("\\*", ".*") + "$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
}

internal static class Waivers
{
    /// <summary>
    /// Reads a waiver file: a JSON array, or an object with a "waivers" array. Each entry needs
    /// risk, resource, reason and expires (yyyy-MM-dd); approvedBy and reference are optional.
    /// </summary>
    public static List<Waiver> Load(string path)
    {
        JsonNode? root;
        try
        {
            root = JsonNode.Parse(File.ReadAllText(path), documentOptions: new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip });
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"Waiver file {path} is not valid JSON: {ex.Message}", ex);
        }

        var entries = root as JsonArray ?? WhatIfResult.Get(root as JsonObject, "waivers") as JsonArray
            ?? throw new InvalidDataException($"Waiver file {path} must be a JSON array, or an object with a 'waivers' array.");

        var waivers = new List<Waiver>();
        var index = 0;
        foreach (var entry in entries)
        {
            index++;
            if (entry is not JsonObject o)
                throw new InvalidDataException($"Waiver {index} in {path} is not an object.");
            string Required(string name)
            {
                var value = WhatIfResult.Str(o, name);
                return value.Length > 0 ? value : throw new InvalidDataException($"Waiver {index} in {path} has no '{name}'. Every waiver needs risk, resource, reason and expires.");
            }

            var expires = Required("expires");
            if (!DateOnly.TryParseExact(expires, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date))
                throw new InvalidDataException($"Waiver {index} in {path} has expires '{expires}'; use yyyy-MM-dd.");

            waivers.Add(new Waiver
            {
                Risk = Required("risk"),
                Resource = Required("resource"),
                Reason = Required("reason"),
                Expires = date,
                ApprovedBy = NullIfEmpty(WhatIfResult.Str(o, "approvedBy")),
                Reference = NullIfEmpty(WhatIfResult.Str(o, "reference")),
            });
        }
        return waivers;
    }

    /// <summary>
    /// Attaches the first valid matching waiver to each risk. A waiver past its expiry, or whose
    /// expiry is further ahead than <paramref name="maxDays"/>, does not apply; the risk says why.
    /// </summary>
    public static void Apply(IEnumerable<ChangeRisk> risks, IReadOnlyList<Waiver> waivers, DateOnly today, int maxDays)
    {
        foreach (var risk in risks)
        {
            var matches = waivers.Where(w => w.Matches(risk)).ToList();
            if (matches.Count == 0) continue;

            var valid = matches.FirstOrDefault(w => w.Expires >= today && w.Expires <= today.AddDays(maxDays));
            if (valid is not null)
            {
                risk.Waiver = valid;
                continue;
            }

            var first = matches[0];
            risk.WaiverNote = first.Expires < today
                ? $"waiver expired on {first.Expires:yyyy-MM-dd}"
                : $"waiver expiry {first.Expires:yyyy-MM-dd} is more than {maxDays} days ahead";
        }
    }

    private static string? NullIfEmpty(string s) => string.IsNullOrWhiteSpace(s) ? null : s;
}
