using System.Text.Json;
using System.Text.Json.Nodes;
using RateMyWaf.Cli.Estate;

namespace RateMyWaf.Cli.WhatIf;

/// <summary>One predicted resource change from an ARM / Bicep what-if.</summary>
internal sealed class WhatIfChange
{
    public required string ResourceId { get; init; }

    /// <summary>Create, Delete, Ignore, Deploy, NoChange, Modify or Unsupported.</summary>
    public required string ChangeType { get; init; }
    public JsonObject? Before { get; init; }
    public JsonObject? After { get; init; }
    public string? UnsupportedReason { get; init; }

    /// <summary>True for entries from potentialChanges: what-if was not sure they will happen.</summary>
    public bool IsPotential { get; init; }

    /// <summary>Which what-if file this change came from (for messages).</summary>
    public string Source { get; init; } = string.Empty;

    public string ResourceType => ResourceIds.TypeOf(ResourceId);
    public string ResourceName => ResourceIds.LastSegment(ResourceId);

    public bool Is(string changeType) => ChangeType.Equals(changeType, StringComparison.OrdinalIgnoreCase);
}

/// <summary>
/// The JSON of <c>az deployment group|sub|mg|tenant what-if --result-format FullResourcePayloads
/// --no-pretty-print --output json</c>, or the REST response (where the lists sit under
/// <c>properties</c>). Property names are matched case-insensitively.
/// </summary>
internal sealed class WhatIfResult
{
    public string Status { get; init; } = string.Empty;
    public string? Error { get; init; }
    public List<WhatIfChange> Changes { get; } = new();
    public List<WhatIfChange> PotentialChanges { get; } = new();

    /// <summary>Warning and error diagnostics what-if reported (for example a module it skipped).</summary>
    public List<string> Diagnostics { get; } = new();

    public IEnumerable<WhatIfChange> All => Changes.Concat(PotentialChanges);

    public static WhatIfResult Load(string path)
    {
        var text = File.ReadAllText(path);
        return Parse(text, Path.GetFileName(path));
    }

    public static WhatIfResult Parse(string json, string source = "what-if")
    {
        JsonNode? root;
        try
        {
            root = JsonNode.Parse(json, documentOptions: new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip });
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"{source} is not valid JSON: {ex.Message}", ex);
        }
        if (root is not JsonObject obj)
            throw new InvalidDataException($"{source} is not a what-if result: expected a JSON object.");

        var props = Get(obj, "properties") as JsonObject;
        var changes = Get(obj, "changes") as JsonArray ?? Get(props, "changes") as JsonArray;
        if (changes is null)
            throw new InvalidDataException(
                $"{source} has no 'changes' list. Run what-if with --result-format FullResourcePayloads --no-pretty-print --output json.");

        var result = new WhatIfResult
        {
            Status = Str(obj, "status"),
            Error = Get(obj, "error") is JsonNode e && e.GetValueKind() != JsonValueKind.Null ? e.ToJsonString() : null,
        };

        foreach (var c in changes.OfType<JsonObject>())
            result.Changes.Add(ToChange(c, source, potential: false));
        foreach (var c in (Get(obj, "potentialChanges") as JsonArray ?? Get(props, "potentialChanges") as JsonArray ?? new JsonArray()).OfType<JsonObject>())
            result.PotentialChanges.Add(ToChange(c, source, potential: true));

        foreach (var d in (Get(obj, "diagnostics") as JsonArray ?? Get(props, "diagnostics") as JsonArray ?? new JsonArray()).OfType<JsonObject>())
        {
            var level = Str(d, "level");
            if (level.Equals("Info", StringComparison.OrdinalIgnoreCase)) continue;
            var code = Str(d, "code");
            var target = Str(d, "target");
            result.Diagnostics.Add($"{(string.IsNullOrEmpty(level) ? "Warning" : level)} {code}: {Str(d, "message")}{(string.IsNullOrEmpty(target) ? "" : $" (target {target})")}".Trim());
        }
        return result;
    }

    private static WhatIfChange ToChange(JsonObject c, string source, bool potential)
    {
        var id = Str(c, "resourceId");
        if (string.IsNullOrEmpty(id))
            id = Str(Get(c, "after") as JsonObject, "id");
        if (string.IsNullOrEmpty(id))
            id = Str(Get(c, "before") as JsonObject, "id");

        return new WhatIfChange
        {
            ResourceId = ResourceIds.Normalize(id),
            ChangeType = Str(c, "changeType"),
            Before = Get(c, "before")?.DeepClone() as JsonObject,
            After = Get(c, "after")?.DeepClone() as JsonObject,
            UnsupportedReason = NullIfEmpty(Str(c, "unsupportedReason")),
            IsPotential = potential,
            Source = source,
        };
    }

    /// <summary>Case-insensitive property lookup.</summary>
    internal static JsonNode? Get(JsonObject? obj, string name)
    {
        if (obj is null) return null;
        if (obj.TryGetPropertyValue(name, out var exact)) return exact;
        foreach (var (key, value) in obj)
            if (key.Equals(name, StringComparison.OrdinalIgnoreCase)) return value;
        return null;
    }

    internal static string Str(JsonObject? obj, string name) =>
        Get(obj, name) is JsonValue v && v.TryGetValue<string>(out var s) ? s : string.Empty;

    private static string? NullIfEmpty(string s) => string.IsNullOrWhiteSpace(s) ? null : s;
}
