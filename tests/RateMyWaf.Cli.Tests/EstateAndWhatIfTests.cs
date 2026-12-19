using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Abstractions;
using RateMyWaf.Cli.Estate;
using RateMyWaf.Cli.Scanning;
using RateMyWaf.Cli.WhatIf;
using Xunit;
using static RateMyWaf.Cli.Tests.Changes;

namespace RateMyWaf.Cli.Tests;

public class ResourceIdsTests
{
    [Theory]
    [InlineData("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Cdn/profiles/p/securityPolicies/sp", "microsoft.cdn/profiles/securitypolicies")]
    [InlineData("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Cdn/profiles/p/providers/Microsoft.Insights/diagnosticSettings/d", "microsoft.insights/diagnosticsettings")]
    [InlineData("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/applicationGateways/agw/", "microsoft.network/applicationgateways")]
    [InlineData("/subscriptions/s/resourceGroups/rg", "")]
    public void TypeOf_reads_the_last_provider(string id, string expected) => Assert.Equal(expected, ResourceIds.TypeOf(id));

    [Fact]
    public void Ids_are_compared_without_case_and_trailing_slash()
    {
        Assert.Equal("s1", ResourceIds.SubscriptionOf("/SUBSCRIPTIONS/s1/resourceGroups/rg"));
        Assert.Equal("rg", ResourceIds.ResourceGroupOf("/subscriptions/s1/resourcegroups/rg/providers/x/y/z"));
        Assert.True(ResourceIds.IsSameOrUnder("/subscriptions/S/a/B/c", "/subscriptions/s/a/b/"));
        Assert.False(ResourceIds.IsSameOrUnder("/subscriptions/s/a/bc", "/subscriptions/s/a/b"));
    }

    [Fact]
    public void PathOf_drops_host_and_query()
    {
        Assert.Equal("/subscriptions/s/providers/Microsoft.Cdn/profiles/p/afdEndpoints",
            ResourceIds.PathOf("https://management.azure.com/subscriptions/s/providers/Microsoft.Cdn/profiles/p/afdEndpoints?api-version=2024-02-01"));
    }
}

public class WhatIfParsingTests
{
    [Fact]
    public void Reads_the_cli_shape_with_changes_at_the_root()
    {
        var result = WhatIfResult.Load(Samples.Path("whatif-allow-bypass.json"));
        Assert.Equal("Succeeded", result.Status);
        Assert.Equal(2, result.Changes.Count);
        Assert.Equal("Modify", result.Changes[0].ChangeType);
        Assert.Equal("microsoft.network/frontdoorwebapplicationfirewallpolicies", result.Changes[0].ResourceType);
    }

    [Fact]
    public void Reads_the_rest_shape_with_potential_changes_and_diagnostics()
    {
        var result = WhatIfResult.Parse($$"""
            { "status": "Succeeded",
              "properties": {
                "changes": [ { "resourceId": "{{FdPolicyId}}", "changeType": "NoChange" } ],
                "potentialChanges": [ { "resourceId": "{{FdPolicyId}}", "changeType": "Modify", "before": {}, "after": {} } ],
                "diagnostics": [
                  { "level": "Warning", "code": "NestedDeploymentShortCircuited", "message": "A nested deployment was not evaluated." },
                  { "level": "Info", "code": "Ignored", "message": "noise" } ] } }
            """);
        Assert.Single(result.Changes);
        Assert.True(Assert.Single(result.PotentialChanges).IsPotential);
        Assert.Contains("NestedDeploymentShortCircuited", Assert.Single(result.Diagnostics));
    }

    [Fact]
    public void Rejects_pretty_printed_or_non_json_output()
    {
        Assert.Throws<InvalidDataException>(() => WhatIfResult.Parse("Resource and property changes are indicated with these symbols:"));
        Assert.Throws<InvalidDataException>(() => WhatIfResult.Parse("""{ "status": "Succeeded" }"""));
    }
}

public class EstateStoreTests
{
    [Fact]
    public void Snapshot_round_trips()
    {
        var store = EstateStore.Load(Samples.Estate);
        var path = Path.GetTempFileName();
        try
        {
            store.Save(path);
            var again = EstateStore.Load(path);
            Assert.Equal(store.ResourceCount, again.ResourceCount);
            Assert.Equal(store.SubscriptionIds, again.SubscriptionIds);
            Assert.Equal(
                store.ListItems($"{ProfileId}/afdEndpoints").Select(r => r["id"]!.ToString()),
                again.ListItems($"{ProfileId}/afdEndpoints").Select(r => r["id"]!.ToString()));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Rejects_files_that_are_not_snapshots()
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, """{ "changes": [] }""");
            Assert.Throws<InvalidDataException>(() => EstateStore.Load(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Resource_graph_answers_honour_type_and_front_door_sku()
    {
        var store = new EstateStore();
        store.Apply(Create($"{Rg}/providers/Microsoft.Cdn/profiles/cdn-classic", Json("""{ "sku": { "name": "Standard_Microsoft" }, "properties": {} }""")));
        store.Apply(Create(ProfileId, Json("""{ "sku": { "name": "Premium_AzureFrontDoor" }, "properties": {} }""")));
        var rows = store.QueryRows(
            "Resources | where type in~ ('microsoft.network/frontdoors','microsoft.cdn/profiles') | where type !~ 'microsoft.cdn/profiles' or tostring(sku.name) in~ ('Standard_AzureFrontDoor','Premium_AzureFrontDoor')",
            [Sub]);
        Assert.Equal("fd-contoso", Assert.Single(rows)["name"]!.ToString());
        Assert.Empty(store.QueryRows("Resources | where type =~ 'microsoft.cdn/profiles'", ["another-subscription"]));
        Assert.Throws<NotSupportedException>(() => store.QueryRows("Resources | summarize count() by type", [Sub]));
    }

    [Fact]
    public void Modify_keeps_read_only_links_the_template_does_not_declare()
    {
        var store = EstateStore.Load(Samples.Estate);
        var policyId = $"{Rg}/providers/Microsoft.Network/FrontDoorWebApplicationFirewallPolicies/wafcontoso";
        var after = (JsonObject)store.Get(policyId)!.DeepClone();
        ((JsonObject)after["properties"]!).Remove("securityPolicyLinks");
        after["properties"]!["policySettings"]!["mode"] = "Detection";

        Assert.True(store.Apply(Modify(policyId, store.Get(policyId)!, after)));
        var stored = store.Get(policyId)!;
        Assert.Equal("Detection", stored["properties"]!["policySettings"]!["mode"]!.ToString());
        Assert.NotNull(stored["properties"]!["securityPolicyLinks"]);
    }

    [Fact]
    public void Delete_removes_the_resource_and_its_children_from_lists()
    {
        var store = EstateStore.Load(Samples.Estate);
        Assert.Single(store.ListItems($"{ProfileId}/afdEndpoints"));
        store.Apply(Delete($"{ProfileId}/afdEndpoints/ep-contoso", Json("{}")));
        Assert.Empty(store.ListItems($"{ProfileId}/afdEndpoints"));

        store.Apply(Delete(ProfileId, Json("{}")));
        Assert.Null(store.Get($"{ProfileId}/securityPolicies/sp-contoso"));
    }

    [Fact]
    public void Recorded_list_errors_are_replayed()
    {
        var store = new EstateStore();
        store.RecordListError("https://management.azure.com/x/providers/Microsoft.Insights/diagnosticSettings?api-version=1", "403 Forbidden");
        Assert.Throws<InvalidOperationException>(() => store.ListItems("https://management.azure.com/x/providers/Microsoft.Insights/diagnosticSettings?api-version=2"));
    }

    [Fact]
    public async Task Replaying_the_sample_snapshot_grades_both_targets_A()
    {
        var store = EstateStore.Load(Samples.Estate);
        var scan = await EstateScanner.ScanAsync(new StoreAzureApi(store), store.SubscriptionIds, null, EstateScanner.AllFlows, NullLoggerFactory.Instance, CancellationToken.None);
        Assert.Empty(scan.Warnings);
        Assert.Equal(2, scan.Ratings.Count);
        Assert.All(scan.Ratings, r => Assert.Equal(("A", 100), (r.Grade, r.Score)));
    }

    [Fact]
    public async Task Recording_captures_what_the_scan_read()
    {
        var source = EstateStore.Load(Samples.Estate);
        var recorded = new EstateStore();
        var recorder = new RecordingAzureApi(new StoreAzureApi(source), recorded);
        await EstateScanner.ScanAsync(recorder, source.SubscriptionIds, null, EstateScanner.AllFlows, NullLoggerFactory.Instance, CancellationToken.None);

        var replay = await EstateScanner.ScanAsync(new StoreAzureApi(recorded), source.SubscriptionIds, null, EstateScanner.AllFlows, NullLoggerFactory.Instance, CancellationToken.None);
        Assert.Equal(2, replay.Ratings.Count);
        Assert.All(replay.Ratings, r => Assert.Equal("A", r.Grade));
    }
}
