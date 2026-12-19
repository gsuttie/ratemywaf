using RateMyWaf.Cli.Estate;
using RateMyWaf.Cli.WhatIf;
using RateMyWaf.Models;
using RateMyWaf.Services;

namespace RateMyWaf.Cli.Gate;

internal sealed class GateOptions
{
    /// <summary>Lowest acceptable grade (A to F), or null for no minimum.</summary>
    public string? MinGrade { get; init; }

    /// <summary>Apply the minimum to every target in scope, not only the ones the change touches.</summary>
    public bool MinGradeAllTargets { get; init; }
    public bool AllowGradeDrop { get; init; }
    public RiskSeverity BlockOn { get; init; } = RiskSeverity.High;
    public bool AllowWarnings { get; init; }

    /// <summary>A waiver whose expiry is further ahead than this does not apply.</summary>
    public int MaxWaiverDays { get; init; } = 90;
    public DateOnly Today { get; init; } = DateOnly.FromDateTime(DateTime.UtcNow);
}

/// <summary>One Front Door or Application Gateway, graded before and after the change.</summary>
internal sealed class TargetResult
{
    public required string TargetId { get; init; }
    public required string Name { get; init; }
    public required WafFlowKind Kind { get; init; }
    public WafRating? Before { get; init; }
    public WafRating? After { get; init; }
    public bool Affected { get; init; }
    public bool GradeDropped { get; set; }
    public bool BelowMinimum { get; set; }

    public string Status => (Before, After) switch
    {
        (null, null) => "unknown",
        (null, _) => "new",
        (_, null) => "removed",
        _ when GradeDropped => "grade drops",
        _ when After!.Score < Before!.Score => "score drops",
        _ when After!.Score > Before!.Score => "improves",
        _ => Affected ? "changed, same grade" : "unchanged",
    };
}

internal sealed class GateResult
{
    public required GateOptions Options { get; init; }
    public required string EstateSource { get; init; }
    public List<string> WhatIfFiles { get; } = new();
    public int ChangeCount { get; set; }
    public List<TargetResult> Targets { get; } = new();
    public List<ChangeRisk> Risks { get; } = new();
    public List<string> Warnings { get; } = new();
    public List<string> Notes { get; } = new();
    public List<string> Failures { get; } = new();

    public bool Passed => Failures.Count == 0;
}

/// <summary>
/// Decides whether a set of what-if changes may deploy: compares the grade of every affected
/// Front Door and Application Gateway before and after, and adds the change risks a grade can hide.
/// </summary>
internal static class GateEvaluator
{
    private const string GradeOrder = "ABCDEF";

    public static GateResult Evaluate(
        WafScanResult before,
        WafScanResult after,
        IReadOnlyList<WhatIfChange> changes,
        IEnumerable<string> whatIfDiagnostics,
        IReadOnlyList<Waiver> waivers,
        GateOptions options,
        string estateSource)
    {
        var result = new GateResult { Options = options, EstateSource = estateSource, ChangeCount = changes.Count };
        var real = changes.Where(c => !c.Is("NoChange") && !c.Is("Ignore")).ToList();
        var changedKeys = real.Select(c => ResourceIds.Key(c.ResourceId)).ToHashSet(StringComparer.Ordinal);

        // 1. Grades before and after, per target.
        var targetIds = before.Ratings.Select(r => r.TargetId)
            .Concat(after.Ratings.Select(r => r.TargetId))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        foreach (var id in targetIds)
        {
            var b = before.Ratings.FirstOrDefault(r => r.TargetId.Equals(id, StringComparison.OrdinalIgnoreCase));
            var a = after.Ratings.FirstOrDefault(r => r.TargetId.Equals(id, StringComparison.OrdinalIgnoreCase));
            var affected =
                real.Any(c => ResourceIds.IsSameOrUnder(c.ResourceId, id)) ||
                WafFlowService.LinkedPolicies(before, id).Concat(WafFlowService.LinkedPolicies(after, id))
                    .Any(p => changedKeys.Contains(ResourceIds.Key(p.Id)));

            var target = new TargetResult
            {
                TargetId = id,
                Name = (a ?? b)!.TargetName,
                Kind = (a ?? b)!.TargetKind,
                Before = b,
                After = a,
                Affected = affected,
            };

            target.GradeDropped = b is not null && a is not null && Rank(a.Grade) > Rank(b.Grade);
            target.BelowMinimum = options.MinGrade is { } min && a is not null && (affected || options.MinGradeAllTargets) && Rank(a.Grade) > Rank(min);
            var minimum = target.BelowMinimum ? $", below the minimum {options.MinGrade!.ToUpperInvariant()}" : "";
            var why = a?.CapReason is null ? "" : $": {a.CapReason}";
            if (target.GradeDropped && !options.AllowGradeDrop)
                result.Failures.Add($"{target.Name} drops from {Describe(b!)} to {Describe(a!)}{minimum}{why}");
            else if (target.BelowMinimum)
                result.Failures.Add($"{target.Name} would be graded {Describe(a!)}{minimum}{why}");
            result.Targets.Add(target);
        }

        result.Targets.Sort((x, y) =>
        {
            var byAffected = y.Affected.CompareTo(x.Affected);
            return byAffected != 0 ? byAffected : string.Compare(x.Name, y.Name, StringComparison.OrdinalIgnoreCase);
        });

        // 2. Change risks, with waivers.
        bool StillCovered(string surfaceId) => after.FrontDoors
            .SelectMany(f => f.Endpoints)
            .Any(e => e.Id.Equals(surfaceId, StringComparison.OrdinalIgnoreCase) && e.WafPolicyId is not null &&
                      after.WafPolicies.Any(p => p.Id.Equals(e.WafPolicyId, StringComparison.OrdinalIgnoreCase) &&
                                                 !p.EnabledState.Equals("Disabled", StringComparison.OrdinalIgnoreCase)));

        result.Risks.AddRange(ChangeRiskAnalyzer.Analyze(changes, StillCovered));
        Waivers.Apply(result.Risks, waivers, options.Today, options.MaxWaiverDays);

        foreach (var risk in result.Risks.Where(r => !r.IsWaived && r.Severity >= options.BlockOn))
            result.Failures.Add($"{risk.Id} {risk.Title} ({risk.Severity}) on {risk.ResourceName}: {risk.Detail}" +
                                (risk.WaiverNote is null ? "" : $" [{risk.WaiverNote}]"));

        var unusedWaivers = waivers.Where(w => !result.Risks.Any(r => r.Waiver == w)).ToList();
        foreach (var w in unusedWaivers.Where(w => w.Expires < options.Today))
            result.Notes.Add($"Waiver for {w.Risk} on '{w.Resource}' expired on {w.Expires:yyyy-MM-dd}; remove it from the waiver file.");

        // 3. Scan warnings and what-if diagnostics: a grade built on missing data is not a pass.
        result.Warnings.AddRange(before.Warnings.Concat(after.Warnings).Distinct(StringComparer.Ordinal));
        result.Warnings.AddRange(whatIfDiagnostics.Select(d => $"what-if: {d}"));
        if (result.Warnings.Count > 0 && !options.AllowWarnings)
            result.Failures.Add($"{result.Warnings.Count} warning(s) while reading the estate or the what-if: the result may be incomplete. Fix the cause, or pass --allow-warnings to accept it.");

        // 4. Notes for the reader.
        var ignoredUnsupported = real.Count(c => c.Is("Unsupported") && !ChangeRiskAnalyzer.IsWafRelevant(c));
        if (ignoredUnsupported > 0)
            result.Notes.Add($"{ignoredUnsupported} change(s) what-if could not predict are not WAF related and were not evaluated.");
        if (real.Count == 0)
            result.Notes.Add("The what-if predicts no changes.");
        else if (!real.Any(ChangeRiskAnalyzer.IsWafRelevant) && !result.Targets.Any(t => t.Affected))
            result.Notes.Add("None of the changes touch a WAF, a Front Door or an Application Gateway.");

        return result;
    }

    public static int Rank(string grade)
    {
        var i = GradeOrder.IndexOf(char.ToUpperInvariant(grade.FirstOrDefault('F')));
        return i < 0 ? GradeOrder.Length : i;
    }

    public static bool IsGrade(string value) => value.Length == 1 && GradeOrder.Contains(char.ToUpperInvariant(value[0]));

    public static string Describe(WafRating r) => $"{r.Grade} ({r.Score})";
}
