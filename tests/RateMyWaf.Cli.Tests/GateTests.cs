using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using RateMyWaf.Cli.Estate;
using RateMyWaf.Cli.Gate;
using RateMyWaf.Cli.Reporting;
using RateMyWaf.Cli.Scanning;
using RateMyWaf.Cli.WhatIf;
using Xunit;

namespace RateMyWaf.Cli.Tests;

public class GateEvaluatorTests
{
    private static readonly DateOnly Today = new(2026, 12, 1);

    private static async Task<GateResult> Evaluate(string whatIf, GateOptions? options = null, IReadOnlyList<Waiver>? waivers = null)
    {
        var current = EstateStore.Load(Samples.Estate);
        var changes = WhatIfResult.Load(Samples.Path(whatIf)).All.ToList();
        var proposed = current.Clone();
        foreach (var c in changes) proposed.Apply(c);

        var before = await EstateScanner.ScanAsync(new StoreAzureApi(current), current.SubscriptionIds, null, EstateScanner.AllFlows, NullLoggerFactory.Instance, CancellationToken.None);
        var after = await EstateScanner.ScanAsync(new StoreAzureApi(proposed), current.SubscriptionIds, null, EstateScanner.AllFlows, NullLoggerFactory.Instance, CancellationToken.None);
        return GateEvaluator.Evaluate(before, after, changes, [], waivers ?? [], options ?? new GateOptions { Today = Today }, "test estate");
    }

    private static Waiver AllowWaiver(DateOnly expires) => new()
    {
        Risk = "RMW009", Resource = "waf*", Reason = "test", Expires = expires, ApprovedBy = "security",
    };

    [Fact]
    public async Task Safe_change_passes_and_only_the_changed_front_door_is_affected()
    {
        var result = await Evaluate("whatif-safe.json");
        Assert.True(result.Passed, string.Join("; ", result.Failures));
        Assert.Empty(result.Risks);
        var fd = result.Targets.Single(t => t.Name == "fd-contoso");
        var agw = result.Targets.Single(t => t.Name == "agw-contoso");
        Assert.True(fd.Affected);
        Assert.False(agw.Affected);
    }

    [Fact]
    public async Task Detection_mode_drops_the_grade_and_raises_RMW002()
    {
        var result = await Evaluate("whatif-detection.json");
        Assert.False(result.Passed);
        var fd = result.Targets.Single(t => t.Name == "fd-contoso");
        Assert.True(fd.GradeDropped);
        Assert.Equal("C", fd.After!.Grade);
        Assert.Contains(result.Risks, r => r.Id == "RMW002");
    }

    [Fact]
    public async Task Allow_bypass_keeps_grade_A_but_the_gate_still_blocks()
    {
        var result = await Evaluate("whatif-allow-bypass.json");
        var fd = result.Targets.Single(t => t.Name == "fd-contoso");
        Assert.Equal("A", fd.After!.Grade);
        Assert.False(fd.GradeDropped);
        Assert.False(result.Passed);
        Assert.Contains(result.Failures, f => f.StartsWith("RMW009"));
    }

    [Fact]
    public async Task A_valid_waiver_lets_the_allow_rule_through()
    {
        var result = await Evaluate("whatif-allow-bypass.json", waivers: [AllowWaiver(Today.AddDays(30))]);
        Assert.True(result.Passed, string.Join("; ", result.Failures));
        Assert.True(Assert.Single(result.Risks).IsWaived);
    }

    [Fact]
    public async Task An_expired_waiver_does_not_apply()
    {
        var result = await Evaluate("whatif-allow-bypass.json", waivers: [AllowWaiver(Today.AddDays(-1))]);
        Assert.False(result.Passed);
        Assert.Contains("expired", Assert.Single(result.Risks).WaiverNote);
    }

    [Fact]
    public async Task A_waiver_further_ahead_than_the_limit_does_not_apply()
    {
        var result = await Evaluate("whatif-allow-bypass.json",
            new GateOptions { Today = Today, MaxWaiverDays = 30 }, [AllowWaiver(Today.AddDays(365))]);
        Assert.False(result.Passed);
        Assert.Contains("more than 30 days", Assert.Single(result.Risks).WaiverNote);
    }

    [Fact]
    public async Task Whole_group_disable_barely_moves_the_score_but_blocks()
    {
        var result = await Evaluate("whatif-group-disabled.json");
        var fd = result.Targets.Single(t => t.Name == "fd-contoso");
        Assert.Equal("A", fd.After!.Grade);
        Assert.False(result.Passed);
        Assert.Contains(result.Risks, r => r.Id == "RMW005" && r.Severity == RiskSeverity.High);
        Assert.Contains(result.Risks, r => r.Id == "RMW006" && r.Severity == RiskSeverity.Medium);
    }

    [Fact]
    public async Task Block_on_medium_also_fails_on_medium_risks()
    {
        var waivers = new List<Waiver> { new() { Risk = "RMW005", Resource = "wafcontoso", Reason = "test", Expires = Today.AddDays(10) } };
        var high = await Evaluate("whatif-group-disabled.json", new GateOptions { Today = Today }, waivers);
        Assert.True(high.Passed, string.Join("; ", high.Failures));
        var medium = await Evaluate("whatif-group-disabled.json", new GateOptions { Today = Today, BlockOn = RiskSeverity.Medium }, waivers);
        Assert.False(medium.Passed);
    }

    [Fact]
    public async Task Removing_a_domain_from_the_security_policy_caps_coverage_and_raises_RMW012()
    {
        var result = await Evaluate("whatif-domain-removed.json", new GateOptions { Today = Today, MinGrade = "B" });
        var fd = result.Targets.Single(t => t.Name == "fd-contoso");
        Assert.Equal("D", fd.After!.Grade);
        Assert.True(fd.BelowMinimum);
        Assert.Contains(result.Risks, r => r.Id == "RMW012");
        Assert.Single(result.Failures, f => f.StartsWith("fd-contoso"));
    }

    [Fact]
    public async Task Allow_grade_drop_still_enforces_the_minimum()
    {
        var result = await Evaluate("whatif-detection.json", new GateOptions { Today = Today, AllowGradeDrop = true, MinGrade = "B" });
        Assert.Contains(result.Failures, f => f.Contains("below the minimum B"));
    }

    [Fact]
    public async Task Minimum_grade_applies_to_unchanged_resources_only_when_asked()
    {
        var degraded = EstateStore.Load(Samples.Estate);
        var agwPolicyId = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-edge/providers/Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/wafagw-contoso";
        var policy = degraded.Get(agwPolicyId)!;
        policy["properties"]!["policySettings"]!["mode"] = "Detection";

        var changes = WhatIfResult.Load(Samples.Path("whatif-safe.json")).All.ToList();
        var proposed = degraded.Clone();
        foreach (var c in changes) proposed.Apply(c);
        var before = await EstateScanner.ScanAsync(new StoreAzureApi(degraded), degraded.SubscriptionIds, null, EstateScanner.AllFlows, NullLoggerFactory.Instance, CancellationToken.None);
        var after = await EstateScanner.ScanAsync(new StoreAzureApi(proposed), degraded.SubscriptionIds, null, EstateScanner.AllFlows, NullLoggerFactory.Instance, CancellationToken.None);

        var affectedOnly = GateEvaluator.Evaluate(before, after, changes, [], [], new GateOptions { Today = Today, MinGrade = "B" }, "test");
        Assert.True(affectedOnly.Passed, string.Join("; ", affectedOnly.Failures));
        var all = GateEvaluator.Evaluate(before, after, changes, [], [], new GateOptions { Today = Today, MinGrade = "B", MinGradeAllTargets = true }, "test");
        Assert.Contains(all.Failures, f => f.StartsWith("agw-contoso"));
    }

    [Fact]
    public async Task Warnings_fail_the_gate_unless_allowed()
    {
        var current = EstateStore.Load(Samples.Estate);
        current.RecordListError(
            "https://management.azure.com/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-edge/providers/Microsoft.Cdn/profiles/fd-contoso/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview",
            "403 Forbidden");
        var changes = WhatIfResult.Load(Samples.Path("whatif-safe.json")).All.ToList();
        var proposed = current.Clone();
        foreach (var c in changes) proposed.Apply(c);
        var before = await EstateScanner.ScanAsync(new StoreAzureApi(current), current.SubscriptionIds, null, EstateScanner.AllFlows, NullLoggerFactory.Instance, CancellationToken.None);
        var after = await EstateScanner.ScanAsync(new StoreAzureApi(proposed), current.SubscriptionIds, null, EstateScanner.AllFlows, NullLoggerFactory.Instance, CancellationToken.None);

        var strict = GateEvaluator.Evaluate(before, after, changes, [], [], new GateOptions { Today = Today }, "test");
        Assert.False(strict.Passed);
        Assert.NotEmpty(strict.Warnings);
        var lenient = GateEvaluator.Evaluate(before, after, changes, [], [], new GateOptions { Today = Today, AllowWarnings = true }, "test");
        Assert.True(lenient.Passed, string.Join("; ", lenient.Failures));
    }

    [Fact]
    public async Task What_if_diagnostics_count_as_warnings()
    {
        var current = EstateStore.Load(Samples.Estate);
        var before = await EstateScanner.ScanAsync(new StoreAzureApi(current), current.SubscriptionIds, null, EstateScanner.AllFlows, NullLoggerFactory.Instance, CancellationToken.None);
        var result = GateEvaluator.Evaluate(before, before, [], ["Warning NestedDeploymentShortCircuited: not evaluated"], [], new GateOptions { Today = Today }, "test");
        Assert.False(result.Passed);
        Assert.Contains(result.Warnings, w => w.StartsWith("what-if:"));
    }

    [Fact]
    public async Task Reports_render_without_emoji_and_with_the_verdict()
    {
        var result = await Evaluate("whatif-allow-bypass.json");
        result.WhatIfFiles.Add("whatif-allow-bypass.json");
        var markdown = Reports.GateMarkdown(result);
        Assert.Contains("## RateMyWAF gate: FAILED", markdown);
        Assert.Contains("| BLOCKS | RMW009", markdown);
        Assert.DoesNotContain(markdown, c => char.IsSurrogate(c));

        using var json = JsonDocument.Parse(Reports.GateJson(result));
        Assert.False(json.RootElement.GetProperty("passed").GetBoolean());
        Assert.Equal("RMW009", json.RootElement.GetProperty("risks")[0].GetProperty("id").GetString());
    }
}

public class WaiverFileTests
{
    private static string Write(string json)
    {
        var path = Path.GetTempFileName();
        File.WriteAllText(path, json);
        return path;
    }

    [Fact]
    public void Loads_the_sample_waiver_file()
    {
        var waiver = Assert.Single(Waivers.Load(Samples.Path("waivers.json")));
        Assert.Equal("RMW009", waiver.Risk);
        Assert.Equal("security-architecture", waiver.ApprovedBy);
    }

    [Theory]
    [InlineData("""[ { "risk": "RMW009", "resource": "x", "reason": "r" } ]""", "expires")]
    [InlineData("""[ { "risk": "RMW009", "resource": "x", "expires": "2027-01-01" } ]""", "reason")]
    [InlineData("""[ { "risk": "RMW009", "resource": "x", "reason": "r", "expires": "01/01/2027" } ]""", "yyyy-MM-dd")]
    [InlineData("""{ "nope": [] }""", "array")]
    public void Rejects_incomplete_waivers(string json, string message)
    {
        var path = Write(json);
        try
        {
            var ex = Assert.Throws<InvalidDataException>(() => Waivers.Load(path));
            Assert.Contains(message, ex.Message);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Resource_patterns_match_name_or_id()
    {
        var risk = new ChangeRisk { Id = "RMW008", Severity = RiskSeverity.Medium, ResourceId = Changes.FdPolicyId, Detail = "d" };
        Assert.True(new Waiver { Risk = "RMW008", Resource = "wafcontoso", Reason = "r", Expires = new DateOnly(2027, 1, 1) }.Matches(risk));
        Assert.True(new Waiver { Risk = "*", Resource = "*/rg-edge/*", Reason = "r", Expires = new DateOnly(2027, 1, 1) }.Matches(risk));
        Assert.False(new Waiver { Risk = "RMW009", Resource = "*", Reason = "r", Expires = new DateOnly(2027, 1, 1) }.Matches(risk));
    }
}
