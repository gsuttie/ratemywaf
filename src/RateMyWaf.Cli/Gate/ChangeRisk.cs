using RateMyWaf.Cli.Estate;

namespace RateMyWaf.Cli.Gate;

internal enum RiskSeverity { Info = 0, Medium = 1, High = 2 }

/// <summary>
/// Something a change does to a WAF that a grade alone can hide. A policy can keep its A while one
/// Allow rule lets every request with a chosen header skip the managed rules; the gate looks at the
/// change itself, not only at where the grade lands.
/// </summary>
internal sealed class ChangeRisk
{
    public required string Id { get; init; }
    public required RiskSeverity Severity { get; init; }
    public required string ResourceId { get; init; }
    public required string Detail { get; init; }

    public string Title => RiskCatalog.Title(Id);
    public string Fix => RiskCatalog.Fix(Id);
    public string ResourceName => ResourceIds.LastSegment(ResourceId);

    /// <summary>The waiver that accepts this risk, when one applies.</summary>
    public Waiver? Waiver { get; set; }

    /// <summary>Why a waiver that names this risk did not apply (expired, expiry too far ahead).</summary>
    public string? WaiverNote { get; set; }

    public bool IsWaived => Waiver is not null;
}

/// <summary>The risks the gate knows, with a title and the fix to suggest.</summary>
internal static class RiskCatalog
{
    private static readonly Dictionary<string, (string Title, string Fix)> Entries = new(StringComparer.OrdinalIgnoreCase)
    {
        ["RMW001"] = ("WAF policy disabled",
            "Keep the policy enabled. To stop blocking while you investigate, use a short, waived switch to Detection rather than turning inspection off."),
        ["RMW002"] = ("Prevention switched to Detection",
            "Keep Prevention mode. Fix the false positive with a narrowly scoped exclusion or rule override; if Detection is really needed, record a waiver with an expiry."),
        ["RMW003"] = ("Managed rule set removed",
            "Keep the Default Rule Set (or OWASP CRS) and Bot Manager attached, and tune individual rules instead of removing the set."),
        ["RMW004"] = ("Managed rule set downgraded",
            "Stay on the current or a newer supported version. Microsoft supports only the newest versions of each rule set."),
        ["RMW005"] = ("Whole managed rule group disabled",
            "Override individual rules instead. A rule group override that lists no rules disables every rule in the group."),
        ["RMW006"] = ("Managed rule disabled",
            "Prefer an exclusion scoped to the field that causes the false positive. If you only meant to change the action, set the rule's state to Enabled: when state is left out it defaults to Disabled."),
        ["RMW007"] = ("Managed rule action loosened",
            "Keep Block or AnomalyScoring. Use Log only for a short tuning window under an expiring waiver; Allow stops all further inspection of matching requests."),
        ["RMW008"] = ("Exclusion added",
            "Scope each exclusion to one rule or rule group and one named field (selector operator Equals). Avoid EqualsAny and policy-wide exclusions."),
        ["RMW009"] = ("Allow custom rule added or widened",
            "An Allow rule skips every later rule, managed rules included, for matching requests. Never allow on something a client can set (header, cookie, query string, body); use Log, or a narrow IP rule with a waiver."),
        ["RMW010"] = ("Blocking custom rule removed or weakened",
            "Keep blocking and rate-limit rules, or replace them in the same change and say why in the pull request."),
        ["RMW011"] = ("Request body inspection turned off",
            "Keep request body inspection on so payloads are checked, not only headers and URLs."),
        ["RMW012"] = ("WAF coverage removed",
            "Every endpoint, domain and listener must stay linked to an enabled WAF policy. Link the replacement in the same change."),
        ["RMW013"] = ("WAF logging removed",
            "Keep a diagnostic setting that sends the WAF firewall log category to Log Analytics."),
        ["RMW014"] = ("WAF policy deleted",
            "Move every domain or listener to a replacement policy in the same change before deleting the old one."),
        ["RMW015"] = ("Change could not be evaluated",
            "Run what-if with --result-format FullResourcePayloads on Azure CLI 2.75 or later, and keep reference() out of WAF properties so what-if can predict them. Otherwise review this change by hand and waive it explicitly."),
    };

    public static IEnumerable<string> Ids => Entries.Keys.Order(StringComparer.Ordinal);

    public static string Title(string id) => Entries.TryGetValue(id, out var e) ? e.Title : id;

    public static string Fix(string id) => Entries.TryGetValue(id, out var e) ? e.Fix : "Review this change by hand.";
}
