using System.Collections.Immutable;
using HostsGuardian.Core.Models;
namespace HostsGuardian.Core.Services;

public sealed record IdentityReconciliationSuggestion(string State, Guid? DeviceId, string[] Matches, string[] Conflicts);

/// <summary>Proposals and explicit administrative replacement, never physical authentication or binding publication.</summary>
public static class IdentityReconciliation
{
    public const string ReplacementProvenance = "Admin physical MAC check; retired identifier; inactive history";
    public static bool UnicastMac(string? mac) => DevicePolicyIdentity.NormalizeMac(mac) is { Length:17 } normalized &&
        byte.TryParse(normalized[..2],System.Globalization.NumberStyles.HexNumber,null,out var first) && (first & 1)==0;

    public static IdentityReconciliationSuggestion Suggest(FullDnsPolicy policy, LanDeviceObservation observation, DateTimeOffset now)
    {
        var macs=observation.Evidence.Select(e=>DevicePolicyIdentity.NormalizeMac(e.Mac)).Where(m=>m!="").Distinct().ToArray();
        if(observation.EvidenceOmitted!=0 || macs.Length!=1 || !UnicastMac(macs[0]) || observation.Evidence.Any(e=>e.ObservedAtUtc>now || e.ObservedAtUtc<now.AddMinutes(-5)))
            return new("UNKNOWN",null,[],["Missing, incomplete or expired network evidence"]);
        if(policy.Devices.Any(d=>DevicePolicyIdentity.NormalizeMac(d.Mac)==macs[0]))
            return new("CONFLICTED",null,[],["MAC already registered; use normal correlation"]);
        if(policy.Devices.Any(d=>d.AcceptedNetworkIdentities?.Any(i=>DevicePolicyIdentity.NormalizeMac(i.Mac)==macs[0])==true))
            return new("CONFLICTED",null,[],["Retired MAC reappeared; explicit review required"]);
        var hosts=observation.Evidence.Select(e=>(e.Hostname ?? "").Trim()).Where(h=>h.Length>0).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var candidates=policy.Devices.Where(d=>hosts.Any(h=>string.Equals(h,d.Name,StringComparison.OrdinalIgnoreCase) ||
            string.Equals(h,d.Metadata?.Alias,StringComparison.OrdinalIgnoreCase))).ToArray();
        if(hosts.Length>1 || candidates.Length>1)return new("CONFLICTED",null,[],["Multiple names or matching registrations"]);
        if(candidates.Length!=1)return new("UNKNOWN",null,[],[]);
        var target=candidates[0];
        if(observation.Classification is {ConflictingEvidence:true})return new("CONFLICTED",null,[],["Contradictory classification"]);
        return new("SUGGESTED",target.DeviceId,["Observed hostname equals stored name/alias; weak, user-editable evidence"],
            ["Different MAC; physical identity is not authenticated. Check the physical device network settings."]);
    }

    public static FullDnsPolicy ReplaceMac(FullDnsPolicy policy, Guid deviceId, string newMac, bool physicalCheckConfirmed, DateTimeOffset now)
    {
        if(!physicalCheckConfirmed)throw new ArgumentException("Physical MAC check must be explicitly confirmed");
        if(policy.SchemaVersion<3)throw new ArgumentException("Identity history requires schema 3 or 4");
        var device=policy.Devices.SingleOrDefault(d=>d.DeviceId==deviceId) ?? throw new ArgumentException("Registration missing");
        var mac=DevicePolicyIdentity.NormalizeMac(newMac);
        if(!UnicastMac(mac) || !UnicastMac(device.Mac) || mac==DevicePolicyIdentity.NormalizeMac(device.Mac))throw new ArgumentException("A different unicast MAC is required");
        if(policy.Devices.Any(d=>DevicePolicyIdentity.NormalizeMac(d.Mac)==mac || d.AcceptedNetworkIdentities?.Any(i=>DevicePolicyIdentity.NormalizeMac(i.Mac)==mac)==true))
            throw new ArgumentException("MAC already current or historical; resolve identity conflict first");
        var history=device.AcceptedNetworkIdentities ?? [];
        if(history.Length>=8)throw new ArgumentException("Identity history full; explicit maintenance required");
        if(history.Any(i=>DevicePolicyIdentity.NormalizeMac(i.Mac)==DevicePolicyIdentity.NormalizeMac(device.Mac)))throw new ArgumentException("Current MAC also appears in history");
        var updated=device with {Mac=mac,AcceptedNetworkIdentities=[..history,new(device.Mac!,device.Scope,ReplacementProvenance,now)]};
        return PolicyCanonicalization.Canonicalize(policy with {Devices=policy.Devices.Select(d=>d.DeviceId==deviceId?updated:d).ToImmutableArray()});
    }

    public static bool HasIdentityChange(FullDnsPolicy before, FullDnsPolicy after) => before.Devices.Any(old=>after.Devices.Any(d=>d.DeviceId==old.DeviceId &&
        (d.Mac!=old.Mac || !(d.AcceptedNetworkIdentities ?? []).SequenceEqual(old.AcceptedNetworkIdentities ?? []))));

    /// <summary>Reject legacy clients dropping history and policy writes bypassing the reviewed replacement shape.</summary>
    public static string? TransitionFailure(FullDnsPolicy before, FullDnsPolicy after, bool adminApproved, DateTimeOffset now)
    {
        foreach(var introduced in after.Devices.Where(d=>d.Mac is not null && !before.Devices.Any(old=>old.DeviceId==d.DeviceId && old.Mac==d.Mac)))
        {
            if(after.Devices.Any(d=>d.DeviceId!=introduced.DeviceId && (d.Mac==introduced.Mac || d.AcceptedNetworkIdentities?.Any(i=>i.Mac==introduced.Mac)==true)) ||
                before.Devices.Any(d=>d.DeviceId!=introduced.DeviceId && (d.Mac==introduced.Mac || d.AcceptedNetworkIdentities?.Any(i=>i.Mac==introduced.Mac)==true)))
                return "New active MAC conflicts with another current or retired identifier";
        }
        foreach(var old in before.Devices)
        {
            var next=after.Devices.SingleOrDefault(d=>d.DeviceId==old.DeviceId);if(next is null)continue; // Explicit forget remains supported.
            var history=old.AcceptedNetworkIdentities ?? [];var nextHistory=next.AcceptedNetworkIdentities ?? [];
            if(!history.All(nextHistory.Contains))return "Retired identity history cannot be discarded or rewritten; refresh with a compatible client";
            if(next.Mac==old.Mac)
            {
                if(!history.SequenceEqual(nextHistory))return "Identity history changes require a reviewed MAC replacement";
                continue;
            }
            if(!adminApproved)return "Administrator session and physical MAC confirmation required";
            if(!UnicastMac(next.Mac) || !UnicastMac(old.Mac))return "Replacement requires unicast MAC evidence";
            if(after.Devices.Any(d=>d.DeviceId!=old.DeviceId && (d.Mac==next.Mac || d.AcceptedNetworkIdentities?.Any(i=>i.Mac==next.Mac)==true)) || history.Any(i=>i.Mac==next.Mac))
                return "Replacement MAC conflicts with a current or retired identifier";
            if(nextHistory.Length!=history.Length+1 || !nextHistory.Take(history.Length).SequenceEqual(history))return "Replacement must append exactly one inactive previous MAC";
            var added=nextHistory[^1];
            if(added.Mac!=old.Mac || added.Scope!=old.Scope || added.Provenance!=ReplacementProvenance || added.AcceptedAtUtc>now || now-added.AcceptedAtUtc>TimeSpan.FromMinutes(5))
                return "Missing recent physical-check approval for the retired MAC";
            if(next.Name!=old.Name || next.Metadata!=old.Metadata || next.Scope!=old.Scope || next.Provenance!=old.Provenance)return "MAC replacement must preserve user metadata and scope";
            if(!(before.SavedDomains ?? []).SequenceEqual(after.SavedDomains ?? []))return "MAC replacement must preserve saved domain memberships";
            if(!before.Overrides.Where(r=>r.DeviceId==old.DeviceId).SequenceEqual(after.Overrides.Where(r=>r.DeviceId==old.DeviceId)) ||
                System.Text.Json.JsonSerializer.Serialize(before.Program)!=System.Text.Json.JsonSerializer.Serialize(after.Program))return "MAC replacement must preserve device rules and program memberships";
        }
        return null;
    }
}
