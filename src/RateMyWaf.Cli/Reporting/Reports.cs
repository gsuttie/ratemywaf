using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using RateMyWaf.Cli.Gate;
using RateMyWaf.Models;

namespace RateMyWaf.Cli.Reporting;

/// <summary>Writes gate and scan results as Markdown (pull request comment, job summary), JSON and console text.</summary>
internal static class Reports
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() },
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    // ── Gate ────────────────────────────────────────────────────────────────

    public static string GateMarkdown(GateResult r)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"## RateMyWAF gate: {(r.Passed ? "PASSED" : "FAILED")}");
        sb.AppendLine();
        sb.AppendLine($"{r.ChangeCount} predicted change(s) from {string.Join(", ", r.WhatIfFiles.Select(f => $"`{f}`"))}, graded against {r.EstateSource}.");
        sb.AppendLine();

        if (!r.Passed)
        {
            sb.AppendLine("### Why it failed");
            sb.AppendLine();
            foreach (var f in r.Failures) sb.AppendLine($"- {Md(f)}");
            sb.AppendLine();
        }

        var shown = r.Targets.Where(t => t.Affected || t.Status != "unchanged").ToList();
        sb.AppendLine("### Grades");
        sb.AppendLine();
        if (shown.Count == 0)
        {
            sb.AppendLine(r.Targets.Count == 0
                ? "No Front Door or Application Gateway in scope."
                : $"No change to the {r.Targets.Count} graded resource(s) in scope.");
        }
        else
        {
            sb.AppendLine("| Resource | Type | Before | After | Result |");
            sb.AppendLine("|---|---|---|---|---|");
            foreach (var t in shown)
                sb.AppendLine($"| {Md(t.Name)} | {t.Kind.Label()} | {Grade(t.Before)} | {Grade(t.After)} | {Result(t)} |");
            var capped = shown.Where(t => t.After?.CapReason is not null && t.After.CapReason != t.Before?.CapReason).ToList();
            if (capped.Count > 0)
            {
                sb.AppendLine();
                foreach (var t in capped) sb.AppendLine($"- {Md(t.Name)}: {Md(t.After!.CapReason!)}");
            }
            var unchanged = r.Targets.Count - shown.Count;
            if (unchanged > 0) { sb.AppendLine(); sb.AppendLine($"{unchanged} other resource(s) in scope are unchanged."); }
        }
        sb.AppendLine();

        sb.AppendLine("### Change risks");
        sb.AppendLine();
        if (r.Risks.Count == 0)
        {
            sb.AppendLine("None found.");
        }
        else
        {
            sb.AppendLine("| Gate | Risk | Severity | Resource | What changes |");
            sb.AppendLine("|---|---|---|---|---|");
            foreach (var risk in r.Risks)
                sb.AppendLine($"| {Verdict(risk, r.Options)} | {risk.Id} {Md(risk.Title)} | {risk.Severity} | {Md(risk.ResourceName)} | {Md(risk.Detail)}{(risk.WaiverNote is null ? "" : $" ({Md(risk.WaiverNote)})")} |");
            sb.AppendLine();
            sb.AppendLine("How to fix:");
            sb.AppendLine();
            foreach (var id in r.Risks.Select(x => x.Id).Distinct())
                sb.AppendLine($"- **{id} {Md(RiskCatalog.Title(id))}**: {Md(RiskCatalog.Fix(id))}");
            var waived = r.Risks.Where(x => x.IsWaived).ToList();
            if (waived.Count > 0)
            {
                sb.AppendLine();
                sb.AppendLine("Waivers applied:");
                sb.AppendLine();
                foreach (var w in waived)
                    sb.AppendLine($"- {w.Id} on {Md(w.ResourceName)}: {Md(w.Waiver!.Reason)} (expires {w.Waiver.Expires:yyyy-MM-dd}{(w.Waiver.ApprovedBy is null ? "" : $", approved by {Md(w.Waiver.ApprovedBy)}")}{(w.Waiver.Reference is null ? "" : $", {Md(w.Waiver.Reference)}")})");
            }
        }
        sb.AppendLine();

        if (r.Warnings.Count > 0)
        {
            sb.AppendLine("### Warnings");
            sb.AppendLine();
            foreach (var w in r.Warnings) sb.AppendLine($"- {Md(w)}");
            sb.AppendLine();
        }
        if (r.Notes.Count > 0)
        {
            sb.AppendLine("### Notes");
            sb.AppendLine();
            foreach (var n in r.Notes) sb.AppendLine($"- {Md(n)}");
            sb.AppendLine();
        }

        sb.AppendLine($"<sub>Gate settings: minimum grade {r.Options.MinGrade?.ToUpperInvariant() ?? "none"} ({(r.Options.MinGradeAllTargets ? "all resources" : "changed resources")}), " +
                      $"grade drops {(r.Options.AllowGradeDrop ? "allowed" : "blocked")}, risks blocked at {r.Options.BlockOn} and above, " +
                      $"warnings {(r.Options.AllowWarnings ? "allowed" : "blocked")}.</sub>");
        return sb.ToString();
    }

    public static string GateConsole(GateResult r)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"RateMyWAF gate: {(r.Passed ? "PASSED" : "FAILED")}");
        sb.AppendLine($"  {r.ChangeCount} predicted change(s) from {string.Join(", ", r.WhatIfFiles)}; estate: {r.EstateSource}");
        sb.AppendLine();
        foreach (var t in r.Targets.Where(t => t.Affected || t.Status != "unchanged"))
            sb.AppendLine($"  {t.Kind.Label(),-20} {t.Name,-32} {Grade(t.Before),-8} -> {Grade(t.After),-8} {Result(t)}");
        if (r.Risks.Count > 0)
        {
            sb.AppendLine();
            foreach (var risk in r.Risks)
                sb.AppendLine($"  [{Verdict(risk, r.Options)}] {risk.Id} {risk.Severity,-6} {risk.ResourceName}: {risk.Detail}{(risk.WaiverNote is null ? "" : $" ({risk.WaiverNote})")}");
        }
        if (r.Warnings.Count > 0)
        {
            sb.AppendLine();
            foreach (var w in r.Warnings) sb.AppendLine($"  warning: {w}");
        }
        foreach (var n in r.Notes) sb.AppendLine($"  note: {n}");
        if (!r.Passed)
        {
            sb.AppendLine();
            sb.AppendLine("  Failed because:");
            foreach (var f in r.Failures) sb.AppendLine($"    - {f}");
        }
        return sb.ToString();
    }

    public static string GateJson(GateResult r) => JsonSerializer.Serialize(new
    {
        tool = "ratemywaf",
        kind = "gate",
        passed = r.Passed,
        estate = r.EstateSource,
        whatIfFiles = r.WhatIfFiles,
        changeCount = r.ChangeCount,
        settings = new
        {
            minGrade = r.Options.MinGrade?.ToUpperInvariant(),
            minGradeScope = r.Options.MinGradeAllTargets ? "all" : "affected",
            allowGradeDrop = r.Options.AllowGradeDrop,
            blockOn = r.Options.BlockOn.ToString(),
            allowWarnings = r.Options.AllowWarnings,
            maxWaiverDays = r.Options.MaxWaiverDays,
        },
        failures = r.Failures,
        targets = r.Targets.Select(t => new
        {
            id = t.TargetId,
            name = t.Name,
            kind = t.Kind.ToString(),
            affected = t.Affected,
            status = t.Status,
            before = t.Before is null ? null : new { grade = t.Before.Grade, score = t.Before.Score, cap = t.Before.CapReason },
            after = t.After is null ? null : new { grade = t.After.Grade, score = t.After.Score, cap = t.After.CapReason },
            gradeDropped = t.GradeDropped,
            belowMinimum = t.BelowMinimum,
        }),
        risks = r.Risks.Select(x => new
        {
            id = x.Id,
            title = x.Title,
            severity = x.Severity.ToString(),
            resourceId = x.ResourceId,
            detail = x.Detail,
            fix = x.Fix,
            blocks = !x.IsWaived && x.Severity >= r.Options.BlockOn,
            waiver = x.Waiver is null ? null : new { reason = x.Waiver.Reason, expires = x.Waiver.Expires.ToString("yyyy-MM-dd"), approvedBy = x.Waiver.ApprovedBy, reference = x.Waiver.Reference },
            waiverNote = x.WaiverNote,
        }),
        warnings = r.Warnings,
        notes = r.Notes,
    }, JsonOptions);

    /// <summary>One line per failure in the CI system's own format, so it shows on the run and the pull request.</summary>
    public static IEnumerable<string> Annotations(GateResult r)
    {
        var github = string.Equals(Environment.GetEnvironmentVariable("GITHUB_ACTIONS"), "true", StringComparison.OrdinalIgnoreCase);
        var azdo = string.Equals(Environment.GetEnvironmentVariable("TF_BUILD"), "true", StringComparison.OrdinalIgnoreCase);
        if (!github && !azdo) yield break;

        foreach (var failure in r.Failures)
            yield return github
                ? $"::error title=RateMyWAF gate::{EscapeGitHub(failure)}"
                : $"##vso[task.logissue type=error]RateMyWAF gate: {EscapeAzdo(failure)}";
        foreach (var warning in r.Risks.Where(x => !x.IsWaived && x.Severity < r.Options.BlockOn))
            yield return github
                ? $"::warning title=RateMyWAF {warning.Id}::{EscapeGitHub($"{warning.ResourceName}: {warning.Detail}")}"
                : $"##vso[task.logissue type=warning]RateMyWAF {warning.Id}: {EscapeAzdo($"{warning.ResourceName}: {warning.Detail}")}";
    }

    // ── Scan ────────────────────────────────────────────────────────────────

    public static string ScanMarkdown(WafScanResult scan, string source, string? minGrade)
    {
        var sb = new StringBuilder();
        List<WafRating> failing = minGrade is null ? [] : scan.Ratings.Where(x => GateEvaluator.Rank(x.Grade) > GateEvaluator.Rank(minGrade)).ToList();
        sb.AppendLine($"## RateMyWAF scan{(minGrade is null ? "" : failing.Count == 0 ? ": PASSED" : ": FAILED")}");
        sb.AppendLine();
        sb.AppendLine($"{scan.Ratings.Count} resource(s) graded from {source}{(minGrade is null ? "." : $", minimum grade {minGrade.ToUpperInvariant()}.")}");
        sb.AppendLine();
        if (scan.Ratings.Count > 0)
        {
            sb.AppendLine("| Resource | Type | Grade | Score | Capped because | Top improvement |");
            sb.AppendLine("|---|---|---|---|---|---|");
            foreach (var x in scan.Ratings.OrderBy(x => GateEvaluator.Rank(x.Grade)).ThenBy(x => x.TargetName, StringComparer.OrdinalIgnoreCase))
            {
                var top = x.Improvements.FirstOrDefault();
                sb.AppendLine($"| {Md(x.TargetName)} | {x.TargetKind.Label()} | {x.Grade} | {x.Score} | {Md(x.CapReason ?? "")} | {(top is null ? "" : $"{Md(top.Action)} (+{top.PointsGained}, to {top.ResultingGrade})")} |");
            }
            sb.AppendLine();
        }
        var high = scan.Findings.Where(f => f.Severity == "High").ToList();
        if (high.Count > 0)
        {
            sb.AppendLine("### High findings");
            sb.AppendLine();
            foreach (var f in high) sb.AppendLine($"- {Md(f.ResourceName)}: {Md(f.Message)}");
            sb.AppendLine();
        }
        if (scan.Warnings.Count > 0)
        {
            sb.AppendLine("### Warnings");
            sb.AppendLine();
            foreach (var w in scan.Warnings) sb.AppendLine($"- {Md(w)}");
        }
        return sb.ToString();
    }

    public static string ScanConsole(WafScanResult scan, string source)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"RateMyWAF scan of {source}: {scan.Ratings.Count} resource(s)");
        foreach (var x in scan.Ratings.OrderBy(x => GateEvaluator.Rank(x.Grade)).ThenBy(x => x.TargetName, StringComparer.OrdinalIgnoreCase))
        {
            sb.AppendLine($"  {x.TargetKind.Label(),-20} {x.TargetName,-32} {x.Grade} ({x.Score}){(x.CapReason is null ? "" : $"  capped: {x.CapReason}")}");
            foreach (var c in x.Categories)
                sb.AppendLine($"      {c.Name,-22} {c.Earned,3}/{c.Possible}");
        }
        foreach (var w in scan.Warnings) sb.AppendLine($"  warning: {w}");
        return sb.ToString();
    }

    public static string ScanJson(WafScanResult scan, string source) => JsonSerializer.Serialize(new
    {
        tool = "ratemywaf",
        kind = "scan",
        source,
        subscriptions = scan.SubscriptionIds,
        ratings = scan.Ratings,
        findings = scan.Findings,
        warnings = scan.Warnings,
    }, JsonOptions);

    // ── Helpers ─────────────────────────────────────────────────────────────

    private static string Verdict(ChangeRisk risk, GateOptions options) =>
        risk.IsWaived ? "WAIVED" : risk.Severity >= options.BlockOn ? "BLOCKS" : "WARNS";

    private static string Grade(WafRating? r) => r is null ? "none" : $"{r.Grade} ({r.Score})";

    private static string Result(TargetResult t) =>
        t.GradeDropped ? "grade drops" + (t.BelowMinimum ? ", below minimum" : "")
        : t.BelowMinimum ? "below minimum"
        : t.Status;

    /// <summary>Keeps text inside a Markdown table cell.</summary>
    private static string Md(string s) => s.Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ");

    private static string EscapeGitHub(string s) => s.Replace("%", "%25").Replace("\r", "%0D").Replace("\n", "%0A");

    private static string EscapeAzdo(string s) => s.Replace("\r", " ").Replace("\n", " ").Replace(";", ",");
}
