using System.Text.Json;
using Xunit;

namespace RateMyWaf.Cli.Tests;

public class CliTests
{
    private static async Task<(int Exit, string Out, string Err)> Run(params string[] args)
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        var exit = await CliProgram.RunAsync(args, stdout, stderr);
        return (exit, stdout.ToString(), stderr.ToString());
    }

    [Theory]
    [InlineData("whatif-safe.json", 0)]
    [InlineData("whatif-detection.json", 1)]
    [InlineData("whatif-allow-bypass.json", 1)]
    [InlineData("whatif-group-disabled.json", 1)]
    [InlineData("whatif-domain-removed.json", 1)]
    public async Task Gate_exit_codes_for_the_samples(string whatIf, int expected)
    {
        var (exit, output, error) = await Run("gate", "--whatif", Samples.Path(whatIf), "--snapshot", Samples.Estate, "--min-grade", "B");
        Assert.True(expected == exit, $"exit {exit}\n{output}\n{error}");
    }

    [Fact]
    public async Task Gate_writes_markdown_and_json()
    {
        var markdown = Path.GetTempFileName();
        var json = Path.GetTempFileName();
        try
        {
            var (exit, _, _) = await Run("gate", "--whatif", Samples.Path("whatif-allow-bypass.json"), "--snapshot", Samples.Estate,
                "--markdown", markdown, "--json", json);
            Assert.Equal(1, exit);
            Assert.Contains("RMW009", File.ReadAllText(markdown));
            using var doc = JsonDocument.Parse(File.ReadAllText(json));
            Assert.False(doc.RootElement.GetProperty("passed").GetBoolean());
        }
        finally
        {
            File.Delete(markdown);
            File.Delete(json);
        }
    }

    [Fact]
    public async Task Gate_accepts_several_what_if_files()
    {
        var (exit, output, _) = await Run("gate", "--whatif", Samples.Path("whatif-safe.json"), "--whatif", Samples.Path("whatif-detection.json"), "--snapshot", Samples.Estate);
        Assert.Equal(1, exit);
        Assert.Contains("RMW002", output);
    }

    [Fact]
    public async Task No_live_mode_grades_a_greenfield_estate_from_the_what_if_alone()
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, $$"""
                { "status": "Succeeded", "changes": [
                  { "resourceId": "{{Changes.GatewayId}}", "changeType": "Create",
                    "after": { "location": "westeurope", "properties": { "sku": { "name": "Standard_v2", "tier": "Standard_v2" },
                      "httpListeners": [ { "id": "{{Changes.GatewayId}}/httpListeners/http", "name": "http", "properties": { "protocol": "Http" } } ] } } } ] }
                """);
            var (exit, output, _) = await Run("gate", "--whatif", path, "--no-live", "--min-grade", "C");
            Assert.Equal(1, exit);
            Assert.Contains("agw-contoso", output);
            Assert.Contains("none", output);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task Scan_of_a_snapshot_with_minimum_grade()
    {
        Assert.Equal(0, (await Run("scan", "--snapshot", Samples.Estate, "--min-grade", "A")).Exit);
    }

    [Fact]
    public async Task Demo_runs_without_azure()
    {
        var (exit, output, _) = await Run("demo");
        Assert.Equal(0, exit);
        Assert.Contains("Front Door", output);
        Assert.Contains("Application Gateway", output);
    }

    [Fact]
    public async Task Rules_lists_every_risk()
    {
        var (_, output, _) = await Run("rules");
        for (var i = 1; i <= 15; i++) Assert.Contains($"RMW{i:000}", output);
    }

    [Theory]
    [InlineData("gate")]
    [InlineData("gate", "--whatif")]
    [InlineData("gate", "--whatif", "x.json", "--no-live", "--snapshot", "y.json")]
    [InlineData("gate", "--whatif", "x.json", "--mingrade", "B")]
    [InlineData("scan", "--snapshot", "x.json", "--min-grade", "Z")]
    [InlineData("frobnicate")]
    public async Task Usage_errors_exit_2(params string[] args)
    {
        Assert.Equal(2, (await Run(args)).Exit);
    }

    [Fact]
    public async Task Unreadable_what_if_fails_closed_with_exit_3()
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, "Resource and property changes are indicated with these symbols:");
            Assert.Equal(3, (await Run("gate", "--whatif", path, "--snapshot", Samples.Estate)).Exit);
            Assert.Equal(3, (await Run("gate", "--whatif", Path.Combine(Path.GetTempPath(), "does-not-exist.json"), "--snapshot", Samples.Estate)).Exit);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task Failed_what_if_fails_closed_with_exit_3()
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, """{ "status": "Failed", "error": { "code": "InvalidTemplate" }, "changes": [] }""");
            Assert.Equal(3, (await Run("gate", "--whatif", path, "--snapshot", Samples.Estate)).Exit);
        }
        finally
        {
            File.Delete(path);
        }
    }
}
