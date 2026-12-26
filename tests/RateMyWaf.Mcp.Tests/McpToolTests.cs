using System.Reflection;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using RateMyWaf.Models;
using RateMyWaf.Services;
using Xunit;

namespace RateMyWaf.Mcp.Tests;

public class McpToolTests
{
    private static RateMyWafTools SampleTools() =>
        new(new WafAuditService(
            new ThrowingCatalog(),
            new WafDiscoveryService(new ThrowingAzureApi(), NullLogger<WafDiscoveryService>.Instance),
            new WafLogAnalysisService(new ThrowingAzureApi(), NullLogger<WafLogAnalysisService>.Instance)));

    private static RateMyWafTools LiveTools(FakeAzureApi api, FakeCatalog catalog) =>
        new(new WafAuditService(
            catalog,
            new WafDiscoveryService(api, NullLogger<WafDiscoveryService>.Instance),
            new WafLogAnalysisService(api, NullLogger<WafLogAnalysisService>.Instance)));

    private static JsonElement Structured(CallToolResult result)
    {
        Assert.NotEqual(true, result.IsError);
        Assert.NotNull(result.StructuredContent);
        Assert.NotEmpty(result.Content.OfType<TextContentBlock>());
        return result.StructuredContent!.Value;
    }

    [Fact]
    public void EveryTool_IsReadOnlyIdempotentNonDestructive()
    {
        var methods = typeof(RateMyWafTools).GetMethods(BindingFlags.Instance | BindingFlags.Public)
            .Select(m => m.GetCustomAttribute<McpServerToolAttribute>())
            .Where(a => a is not null)
            .Cast<McpServerToolAttribute>()
            .ToList();

        Assert.Equal(5, methods.Count);
        foreach (var tool in methods)
        {
            Assert.True(tool.ReadOnly, tool.Name);
            Assert.False(tool.Destructive, tool.Name);
            Assert.True(tool.Idempotent, tool.Name);
            if (tool.Name == "ratemywaf_scoring_model")
                Assert.False(tool.OpenWorld, tool.Name);
            else
                Assert.True(tool.OpenWorld, tool.Name);
        }

        Assert.Contains(methods, t => t.Name == "ratemywaf_list_scope");
        Assert.Contains(methods, t => t.Name == "ratemywaf_scan");
        Assert.Contains(methods, t => t.Name == "ratemywaf_get_resource");
        Assert.Contains(methods, t => t.Name == "ratemywaf_analyze_logs");
        Assert.Contains(methods, t => t.Name == "ratemywaf_scoring_model");
    }

    [Fact]
    public async Task ScoringModel_ReturnsCategoriesWeightsCapsAndLabels()
    {
        var result = await SampleTools().ScoringModel();
        var json = Structured(result);
        Assert.Equal(6, json.GetProperty("categories").GetArrayLength());
        Assert.Equal(100, json.GetProperty("categories").EnumerateArray().Sum(c => c.GetProperty("points").GetInt32()));
        Assert.Equal(6, json.GetProperty("gradeBands").GetArrayLength());
        Assert.Equal("A", json.GetProperty("gradeBands")[0].GetProperty("grade").GetString());
        Assert.True(json.GetProperty("hardCaps").GetArrayLength() >= 5);
        Assert.Contains("A–F", result.Content.OfType<TextContentBlock>().Single().Text);
    }

    [Fact]
    public async Task Scan_SampleData_DoesNotCallAzure_AndMatchesDemoGrades()
    {
        var tools = SampleTools();
        var result = await tools.Scan("both", sampleData: true);
        var json = Structured(result);

        Assert.True(json.GetProperty("sampleData").GetBoolean());
        Assert.True(json.GetProperty("ratings").GetArrayLength() >= 6);
        Assert.False(string.IsNullOrEmpty(json.GetProperty("overallWorstGrade").GetString()));

        var expected = new List<WafRating>();
        foreach (var flow in new[] { WafFlowKind.FrontDoor, WafFlowKind.ApplicationGateway })
        {
            var scan = DemoDataService.Scan(flow, [DemoDataService.SubProd, DemoDataService.SubShared]);
            expected.AddRange(scan.Ratings);
        }

        foreach (var rating in json.GetProperty("ratings").EnumerateArray())
        {
            var id = rating.GetProperty("targetId").GetString();
            var match = expected.Single(r => r.TargetId.Equals(id, StringComparison.OrdinalIgnoreCase));
            Assert.Equal(match.Score, rating.GetProperty("score").GetInt32());
            Assert.Equal(match.Grade, rating.GetProperty("grade").GetString());
        }
    }

    [Fact]
    public async Task Scan_RequiresSubscriptionIds_UnlessSampleData()
    {
        var result = await SampleTools().Scan("frontDoor");
        Assert.True(result.IsError);
        Assert.Contains("subscriptionIds", result.Content.OfType<TextContentBlock>().Single().Text);
    }

    [Fact]
    public async Task Scan_IncludeFindingsFalse_OmitsFindings()
    {
        var result = await SampleTools().Scan("frontDoor", sampleData: true, includeFindings: false);
        var json = Structured(result);
        Assert.True(json.GetProperty("findings").ValueKind is JsonValueKind.Null or JsonValueKind.Undefined
                    || !json.TryGetProperty("findings", out _));
    }

    [Fact]
    public async Task GetResource_SampleData_ByName()
    {
        var result = await SampleTools().GetResource(name: "afd-contoso-prod", sampleData: true);
        var json = Structured(result);
        Assert.Equal("frontDoor", json.GetProperty("flow").GetString());
        Assert.Equal("A", json.GetProperty("rating").GetProperty("grade").GetString());
        Assert.True(json.GetProperty("surfaces").GetArrayLength() > 0);
        Assert.True(json.GetProperty("linkedPolicies").GetArrayLength() > 0);
    }

    [Fact]
    public async Task AnalyzeLogs_SampleData_ClassifiesRules()
    {
        var scan = DemoDataService.Scan(WafFlowKind.FrontDoor, [DemoDataService.SubProd]);
        var fd = scan.FrontDoors.Single(f => f.Name == "afd-contoso-prod");
        var result = await SampleTools().AnalyzeLogs(fd.Id, "frontDoor", sampleData: true);
        var json = Structured(result);
        var analysis = json.GetProperty("analysis");
        Assert.True(analysis.GetProperty("totalEvents").GetInt32() > 0);
        Assert.Contains(analysis.GetProperty("ruleActivities").EnumerateArray(),
            a => a.GetProperty("classification").GetString() == "Likely real attack");
        Assert.Contains(analysis.GetProperty("ruleActivities").EnumerateArray(),
            a => a.GetProperty("classification").GetString() == "Possible false positive");
    }

    [Fact]
    public async Task ListScope_UsesCatalogAndSummaries()
    {
        var api = new FakeAzureApi();
        var catalog = new FakeCatalog();
        var result = await LiveTools(api, catalog).ListScope();
        var json = Structured(result);
        Assert.Equal(1, json.GetProperty("subscriptions").GetArrayLength());
        Assert.Equal("sub-1", json.GetProperty("subscriptions")[0].GetProperty("subscriptionId").GetString());
        Assert.True(api.Calls > 0);
    }

    [Fact]
    public async Task ListScope_AuthFailure_AsksForAzLogin_AndRedactsTokens()
    {
        var catalog = new FakeCatalog
        {
            ThrowOnCall = new InvalidOperationException(
                "Could not acquire an Azure token. Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aaa.bbb")
        };
        var result = await LiveTools(new FakeAzureApi(), catalog).ListScope();
        Assert.True(result.IsError);
        var text = result.Content.OfType<TextContentBlock>().Single().Text;
        Assert.Contains("az login", text);
        Assert.DoesNotContain("eyJ", text);
        Assert.DoesNotContain("Bearer eyJ", text);
    }

    [Fact]
    public async Task Scan_Forbidden_ExplainsReaderRole()
    {
        var api = new FakeAzureApi
        {
            ThrowOnCall = new InvalidOperationException("Azure Resource Graph query failed (403): AuthorizationFailed")
        };
        var result = await LiveTools(api, new FakeCatalog()).Scan("frontDoor", ["sub-1"]);
        Assert.True(result.IsError);
        var text = result.Content.OfType<TextContentBlock>().Single().Text;
        Assert.Contains("Reader", text);
        Assert.Contains("403", text);
    }

    [Fact]
    public void SafeErrors_RedactsJwtAndAccessTokenFields()
    {
        var sanitized = SafeErrors.Sanitize("token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig and \"access_token\":\"secret-value\"");
        Assert.DoesNotContain("eyJ", sanitized);
        Assert.DoesNotContain("secret-value", sanitized);
    }

    [Fact]
    public void McpAssembly_DoesNotReferenceFixScriptService()
    {
        var refs = typeof(RateMyWafTools).Assembly.GetReferencedAssemblies().Select(a => a.Name).ToList();
        Assert.DoesNotContain("RateMyWaf", refs);
        var sourceHasFix = typeof(RateMyWafTools).Assembly.GetTypes().Any(t => t.Name.Contains("FixScript", StringComparison.OrdinalIgnoreCase));
        Assert.False(sourceHasFix);
    }
}
