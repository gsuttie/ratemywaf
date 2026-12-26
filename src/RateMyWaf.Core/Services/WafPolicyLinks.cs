using RateMyWaf.Models;

namespace RateMyWaf.Services;

/// <summary>Policies linked to an edge resource, as the rating engine sees them.</summary>
public static class WafPolicyLinks
{
    public static List<WafPolicyInfo> LinkedPolicies(WafScanResult scan, string targetId)
    {
        var fd = scan.FrontDoors.FirstOrDefault(f => f.Id.Equals(targetId, StringComparison.OrdinalIgnoreCase));
        if (fd is not null)
            return scan.WafPolicies.Where(p =>
                    p.AssociationIds.Any(id => WafRatingService.MatchesResource(id, fd.Id)) ||
                    fd.AssociatedPolicyIds.Contains(p.Id, StringComparer.OrdinalIgnoreCase) ||
                    fd.Endpoints.Any(e => p.Id.Equals(e.WafPolicyId, StringComparison.OrdinalIgnoreCase)))
                .OrderBy(p => p.Name).ToList();

        var gw = scan.AppGateways.FirstOrDefault(g => g.Id.Equals(targetId, StringComparison.OrdinalIgnoreCase));
        if (gw is not null)
            return scan.WafPolicies.Where(p =>
                    p.AssociationIds.Any(id => WafRatingService.MatchesResource(id, gw.Id)) ||
                    p.Id.Equals(gw.FirewallPolicyId, StringComparison.OrdinalIgnoreCase) ||
                    gw.Listeners.Any(l => p.Id.Equals(l.WafPolicyId, StringComparison.OrdinalIgnoreCase)))
                .OrderBy(p => p.Name).ToList();

        return [];
    }
}
