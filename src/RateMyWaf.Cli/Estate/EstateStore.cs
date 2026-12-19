using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using RateMyWaf.Cli.WhatIf;

namespace RateMyWaf.Cli.Estate;

/// <summary>
/// An in-memory copy of exactly what a scan read from Azure: the Resource Graph rows and the ARM
/// list results. It can answer the same questions again without Azure, which gives two things:
/// an offline snapshot (save it, load it later), and the "after" view of a change (apply a
/// what-if to a copy, then run the unchanged discovery and rating engine against it).
/// </summary>
internal sealed partial class EstateStore
{
    public const string SchemaName = "ratemywaf-estate-snapshot";
    public const int SchemaVersion = 1;

    private readonly Dictionary<string, JsonObject> _resources = new(StringComparer.Ordinal);
    private readonly Dictionary<string, ListRecord> _lists = new(StringComparer.Ordinal);

    public string? TenantId { get; set; }
    public List<string> SubscriptionIds { get; } = new();
    public DateTimeOffset CapturedAt { get; set; } = DateTimeOffset.UtcNow;

    public int ResourceCount => _resources.Count;
    public IEnumerable<JsonObject> Resources => _resources.Values;

    private sealed class ListRecord
    {
        public string Path { get; init; } = string.Empty;
        public string? Error { get; set; }

        /// <summary>List items without an "id" (they cannot be stored as resources).</summary>
        public List<JsonObject> LooseItems { get; } = new();

        /// <summary>Keys of the resources the list returned, for items whose ID is not under the list path.</summary>
        public HashSet<string> MemberKeys { get; } = new(StringComparer.Ordinal);
    }

    // ── Recording ───────────────────────────────────────────────────────────

    public void RecordRows(IEnumerable<JsonElement> rows)
    {
        foreach (var row in rows)
            if (JsonNode.Parse(row.GetRawText()) is JsonObject obj)
                Upsert(obj, idOverride: null);
    }

    public void RecordList(string url, IEnumerable<JsonElement> items)
    {
        var record = ListFor(url);
        record.Error = null;
        foreach (var item in items)
        {
            if (JsonNode.Parse(item.GetRawText()) is not JsonObject obj) continue;
            var id = WhatIfResult.Str(obj, "id");
            if (string.IsNullOrEmpty(id)) { record.LooseItems.Add(obj); continue; }
            Upsert(obj, idOverride: null);
            record.MemberKeys.Add(ResourceIds.Key(id));
        }
    }

    public void RecordListError(string url, string error) => ListFor(url).Error = error;

    // ── Answering ───────────────────────────────────────────────────────────

    /// <summary>
    /// Answers one of RateMyWAF's Resource Graph queries from the store: the resource types named
    /// in the query, the Front Door SKU filter when present, and the subscriptions asked for.
    /// </summary>
    public List<JsonObject> QueryRows(string query, IReadOnlyCollection<string> subscriptionIds)
    {
        var lower = query.ToLowerInvariant();
        if (lower.Contains("summarize"))
            throw new NotSupportedException("An estate snapshot cannot answer an aggregate Resource Graph query.");

        var types = TypeLiteral().Matches(lower).Select(m => m.Groups[1].Value).ToHashSet(StringComparer.Ordinal);
        if (types.Count == 0)
            throw new NotSupportedException($"An estate snapshot cannot answer this Resource Graph query: {query}");

        var frontDoorSkuOnly = lower.Contains("standard_azurefrontdoor");
        var subs = subscriptionIds.Select(s => s.ToLowerInvariant()).ToHashSet(StringComparer.Ordinal);

        return _resources.Values
            .Where(r => types.Contains(TypeOfRow(r)))
            .Where(r => subs.Count == 0 || subs.Contains(WhatIfResult.Str(r, "subscriptionId").ToLowerInvariant()))
            .Where(r => !frontDoorSkuOnly || !TypeOfRow(r).Equals("microsoft.cdn/profiles", StringComparison.Ordinal) || IsFrontDoorSku(r))
            .OrderBy(r => WhatIfResult.Str(r, "id"), StringComparer.OrdinalIgnoreCase)
            .Select(r => (JsonObject)r.DeepClone())
            .ToList();
    }

    /// <summary>
    /// Answers an ARM list GET: the recorded error, or the resources the list returned when it was
    /// recorded plus any resource now stored under the URL's path (created by an applied what-if).
    /// </summary>
    public List<JsonObject> ListItems(string url)
    {
        var path = ResourceIds.Key(ResourceIds.PathOf(url));
        if (_lists.TryGetValue(path, out var record) && record.Error is not null)
            throw new InvalidOperationException(record.Error);

        var items = _resources.Values
            .Where(r => ResourceIds.Key(ResourceIds.CollectionOf(WhatIfResult.Str(r, "id"))) == path
                        || (record?.MemberKeys.Contains(ResourceIds.Key(WhatIfResult.Str(r, "id"))) ?? false))
            .OrderBy(r => WhatIfResult.Str(r, "id"), StringComparer.OrdinalIgnoreCase)
            .Select(r => (JsonObject)r.DeepClone())
            .ToList();
        if (record is not null) items.AddRange(record.LooseItems.Select(i => (JsonObject)i.DeepClone()));
        return items;
    }

    /// <summary>True when this ARM list was read during the scan (with or without an error).</summary>
    public bool HasList(string url) => _lists.ContainsKey(ResourceIds.Key(ResourceIds.PathOf(url)));

    public JsonObject? Get(string id) =>
        _resources.TryGetValue(ResourceIds.Key(id), out var r) ? r : null;

    // ── Applying a what-if ──────────────────────────────────────────────────

    /// <summary>
    /// Applies one predicted change the way ARM would: Create, Modify and Deploy replace the resource
    /// with the template's version (PUT semantics: what the template leaves out is gone), keeping only
    /// the read-only properties the service fills in itself; Delete removes the resource and its
    /// children. Returns false when the change cannot be applied (no "after" payload).
    /// </summary>
    public bool Apply(WhatIfChange change)
    {
        if (string.IsNullOrEmpty(change.ResourceId)) return false;
        var key = ResourceIds.Key(change.ResourceId);

        if (change.Is("Delete"))
        {
            foreach (var k in _resources.Keys.Where(k => k == key || k.StartsWith(key + "/", StringComparison.Ordinal)).ToList())
                _resources.Remove(k);
            return true;
        }

        if (change.Is("Create") || change.Is("Modify") || change.Is("Deploy"))
        {
            if (change.After is null) return false;
            var row = (JsonObject)change.After.DeepClone();
            if (_resources.TryGetValue(key, out var existing)) RestoreReadOnly(existing, row, ResourceIds.TypeOf(change.ResourceId));
            Upsert(row, change.ResourceId);
            return true;
        }

        // NoChange and Ignore leave the resource as it is; Unsupported is the caller's to report.
        return !change.Is("Unsupported");
    }

    public EstateStore Clone()
    {
        var copy = new EstateStore { TenantId = TenantId, CapturedAt = CapturedAt };
        copy.SubscriptionIds.AddRange(SubscriptionIds);
        foreach (var (k, v) in _resources) copy._resources[k] = (JsonObject)v.DeepClone();
        foreach (var (k, v) in _lists)
        {
            var record = new ListRecord { Path = v.Path, Error = v.Error };
            record.LooseItems.AddRange(v.LooseItems.Select(i => (JsonObject)i.DeepClone()));
            record.MemberKeys.UnionWith(v.MemberKeys);
            copy._lists[k] = record;
        }
        return copy;
    }

    // ── Snapshot files ──────────────────────────────────────────────────────

    public void Save(string path)
    {
        var doc = new JsonObject
        {
            ["schema"] = SchemaName,
            ["version"] = SchemaVersion,
            ["capturedAt"] = CapturedAt.ToString("O"),
            ["tenantId"] = TenantId,
            ["subscriptionIds"] = new JsonArray(SubscriptionIds.Select(s => (JsonNode)JsonValue.Create(s)!).ToArray()),
            ["resources"] = new JsonArray(_resources.Values
                .OrderBy(r => WhatIfResult.Str(r, "id"), StringComparer.OrdinalIgnoreCase)
                .Select(r => (JsonNode)r.DeepClone()).ToArray()),
            ["lists"] = new JsonArray(_lists.Values
                .OrderBy(l => l.Path, StringComparer.OrdinalIgnoreCase)
                .Select(l => (JsonNode)new JsonObject
                {
                    ["path"] = l.Path,
                    ["error"] = l.Error,
                    ["members"] = new JsonArray(l.MemberKeys.Order(StringComparer.Ordinal).Select(k => (JsonNode)JsonValue.Create(k)!).ToArray()),
                    ["items"] = new JsonArray(l.LooseItems.Select(i => (JsonNode)i.DeepClone()).ToArray())
                }).ToArray()),
        };
        File.WriteAllText(path, doc.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
    }

    public static EstateStore Load(string path)
    {
        JsonObject doc;
        try
        {
            doc = JsonNode.Parse(File.ReadAllText(path)) as JsonObject
                  ?? throw new InvalidDataException($"{path} is not a JSON object.");
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"{path} is not valid JSON: {ex.Message}", ex);
        }

        if (!WhatIfResult.Str(doc, "schema").Equals(SchemaName, StringComparison.Ordinal))
            throw new InvalidDataException($"{path} is not a RateMyWAF estate snapshot (schema '{SchemaName}'). Create one with: ratemywaf scan --save-snapshot <file>.");
        var version = WhatIfResult.Get(doc, "version") is JsonValue v && v.TryGetValue<int>(out var n) ? n : 0;
        if (version != SchemaVersion)
            throw new InvalidDataException($"{path} is snapshot version {version}; this build reads version {SchemaVersion}. Take a new snapshot.");

        var store = new EstateStore { TenantId = NullIfEmpty(WhatIfResult.Str(doc, "tenantId")) };
        if (DateTimeOffset.TryParse(WhatIfResult.Str(doc, "capturedAt"), out var at)) store.CapturedAt = at;
        foreach (var s in (WhatIfResult.Get(doc, "subscriptionIds") as JsonArray ?? new JsonArray()))
            if (s is JsonValue sv && sv.TryGetValue<string>(out var sub)) store.SubscriptionIds.Add(sub);
        foreach (var r in (WhatIfResult.Get(doc, "resources") as JsonArray ?? new JsonArray()).OfType<JsonObject>())
            store.Upsert((JsonObject)r.DeepClone(), idOverride: null);
        foreach (var l in (WhatIfResult.Get(doc, "lists") as JsonArray ?? new JsonArray()).OfType<JsonObject>())
        {
            var listPath = WhatIfResult.Str(l, "path");
            if (string.IsNullOrEmpty(listPath)) continue;
            var record = store.ListFor(listPath);
            record.Error = NullIfEmpty(WhatIfResult.Str(l, "error"));
            foreach (var item in (WhatIfResult.Get(l, "items") as JsonArray ?? new JsonArray()).OfType<JsonObject>())
                record.LooseItems.Add((JsonObject)item.DeepClone());
            foreach (var member in (WhatIfResult.Get(l, "members") as JsonArray ?? new JsonArray()).OfType<JsonValue>())
                if (member.TryGetValue<string>(out var key)) record.MemberKeys.Add(ResourceIds.Key(key));
        }
        return store;
    }

    // ── Internals ───────────────────────────────────────────────────────────

    private ListRecord ListFor(string urlOrPath)
    {
        var path = ResourceIds.PathOf(urlOrPath);
        var key = ResourceIds.Key(path);
        if (!_lists.TryGetValue(key, out var record))
            _lists[key] = record = new ListRecord { Path = path };
        return record;
    }

    /// <summary>Stores a resource in Resource Graph row shape: id, name, type, resourceGroup, subscriptionId filled in.</summary>
    private void Upsert(JsonObject obj, string? idOverride)
    {
        var id = ResourceIds.Normalize(idOverride ?? WhatIfResult.Str(obj, "id"));
        if (string.IsNullOrEmpty(id)) return;

        obj["id"] = id;
        obj["name"] = ResourceIds.LastSegment(id);
        var type = ResourceIds.TypeOf(id);
        if (!string.IsNullOrEmpty(type)) obj["type"] = type;
        if (string.IsNullOrEmpty(WhatIfResult.Str(obj, "resourceGroup")) && ResourceIds.ResourceGroupOf(id) is { } rg)
            obj["resourceGroup"] = rg;
        if (string.IsNullOrEmpty(WhatIfResult.Str(obj, "subscriptionId")) && ResourceIds.SubscriptionOf(id) is { } sub)
            obj["subscriptionId"] = sub;

        _resources[ResourceIds.Key(id)] = obj;
    }

    private static string TypeOfRow(JsonObject row)
    {
        var type = WhatIfResult.Str(row, "type");
        return (string.IsNullOrEmpty(type) ? ResourceIds.TypeOf(WhatIfResult.Str(row, "id")) : type).ToLowerInvariant();
    }

    private static bool IsFrontDoorSku(JsonObject row)
    {
        var sku = WhatIfResult.Str(WhatIfResult.Get(row, "sku") as JsonObject, "name");
        return sku.Equals("Standard_AzureFrontDoor", StringComparison.OrdinalIgnoreCase)
            || sku.Equals("Premium_AzureFrontDoor", StringComparison.OrdinalIgnoreCase);
    }

    private static readonly string[] AlwaysReadOnly = ["provisioningState", "resourceState", "deploymentStatus"];

    private static readonly string[] WafPolicyLinks =
    [
        "frontendEndpointLinks", "routingRuleLinks", "securityPolicyLinks",  // Front Door
        "applicationGateways", "httpListeners", "pathBasedRules",            // Application Gateway
        "endpointLinks",                                                     // CDN
    ];

    /// <summary>Properties the service fills in itself, by resource type. A template never declares them.</summary>
    private static IEnumerable<string> ReadOnlyKeys(string type) => type switch
    {
        "microsoft.network/frontdoorwebapplicationfirewallpolicies" or
        "microsoft.network/applicationgatewaywebapplicationfirewallpolicies" or
        "microsoft.cdn/cdnwebapplicationfirewallpolicies" => AlwaysReadOnly.Concat(WafPolicyLinks),
        "microsoft.cdn/profiles/afdendpoints" => AlwaysReadOnly.Append("hostName"),
        "microsoft.cdn/profiles/customdomains" => AlwaysReadOnly.Concat(["domainValidationState", "validationProperties"]),
        "microsoft.cdn/profiles" => AlwaysReadOnly.Concat(["frontDoorId", "extendedProperties"]),
        _ => AlwaysReadOnly,
    };

    private static void RestoreReadOnly(JsonObject existing, JsonObject row, string type)
    {
        if (WhatIfResult.Get(row, "location") is null && WhatIfResult.Get(existing, "location") is JsonNode location)
            row["location"] = location.DeepClone();

        if (WhatIfResult.Get(existing, "properties") is not JsonObject oldProps) return;
        if (WhatIfResult.Get(row, "properties") is not JsonObject newProps)
            row["properties"] = newProps = new JsonObject();

        foreach (var key in ReadOnlyKeys(type))
            if (WhatIfResult.Get(newProps, key) is null && WhatIfResult.Get(oldProps, key) is JsonNode value)
                newProps[key] = value.DeepClone();
    }

    private static string? NullIfEmpty(string s) => string.IsNullOrWhiteSpace(s) ? null : s;

    [GeneratedRegex(@"'(microsoft\.[a-z0-9]+(?:/[a-z0-9]+)+)'")]
    private static partial Regex TypeLiteral();
}
