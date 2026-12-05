using System.Collections.Frozen;
using System.Collections.Immutable;
using HostsGuardian.Core.Models;

namespace HostsGuardian.Core.Services;

/// <summary>Immutable registration metadata, never an address binding or enforcement authority.</summary>
public sealed class IdentityProjectionIndex
{
    private sealed record Registration(Guid DeviceId, string Name, string Type, ImmutableArray<string> Groups);
    private readonly FrozenDictionary<string, ImmutableArray<Registration>> _byMac;

    public IdentityProjectionIndex(FullDnsPolicy policy)
    {
        var groups = (policy.Program?.Groups ?? []).SelectMany(g => g.DeviceIds.Distinct().Select(id => (id, g.Name)))
            .ToLookup(x => x.id, x => x.Name);
        _byMac = policy.Devices.Select(d => (Mac: DevicePolicyIdentity.NormalizeMac(d.Mac), Value:
                new Registration(d.DeviceId, DeviceIdentityProjection.FriendlyName(d), d.Metadata?.Type ?? "", groups[d.DeviceId].ToImmutableArray())))
            .Where(x => x.Mac != "").GroupBy(x => x.Mac, StringComparer.Ordinal)
            .ToFrozenDictionary(g => g.Key, g => g.Select(x => x.Value).ToImmutableArray(), StringComparer.Ordinal);
    }

    public LanDeviceObservation[] Apply(LanDeviceObservation[] observations, DateTimeOffset now)
    {
        // Observation ownership is scoped to THIS read. No cached row, TTL, capture epoch or
        // previously successful association survives into another call.
        var index = new ObservationProjectionIndex(observations);
        var macs = index.Macs;
        return observations.Select((observation, i) =>
        {
            Registration? registration = null;
            if (observation.EvidenceOmitted == 0 && macs[i].Length == 1 && index.MacOwners(macs[i][0]) == 1 &&
                _byMac.TryGetValue(macs[i][0], out var candidates) && candidates.Length == 1)
                registration = candidates[0];
            var conflict = registration is null && macs[i].Any(_byMac.ContainsKey);
            var hostname = DeviceIdentityProjection.Hostname(observation, now);
            return observation with
            {
                Identity = new DeviceIdentityPresentation(registration?.DeviceId, registration?.Name ?? "", hostname.Name,
                    registration is not null ? "Registered" : conflict ? "Ambiguous" : "Provisional",
                    registration is not null ? "USER-CONFIRMED" : "UNKNOWN", registration is not null ?
                    "User-authored control-plane registration; unique current MAC evidence. Physical continuity and DNS binding not proven." :
                    conflict ? "Conflicting or incomplete registration evidence; association withheld." :
                    "No unambiguous user registration; network observation only.")
                {
                    ObservedHostnameHistorical = hostname.Historical,
                    PrivateMacPossible = observation.Evidence.Any(e => e.PrivateMacPossible),
                    DeviceType = registration?.Type ?? "", Groups = registration?.Groups.ToArray() ?? []
                }
            };
        }).ToArray();
    }
}

/// <summary>Bounded single-entry cache; callers pin one immutable policy/index for their whole read.</summary>
public sealed class IdentityProjectionCache
{
    private sealed record Entry(FullDnsPolicy Policy, string Instance, long? Revision, IdentityProjectionIndex Index);
    private readonly object _gate = new();
    private Entry? _current;

    public IdentityProjectionIndex Get(FullDnsPolicy policy, string instance = "", long? revision = null)
    {
        var current = Volatile.Read(ref _current);
        if (Matches(current)) return current!.Index;
        lock (_gate)
        {
            current = _current;
            if (!Matches(current))
            {
                current = new(policy, instance, revision, new(policy));
                Volatile.Write(ref _current, current);
            }
            return current!.Index;
        }
        bool Matches(Entry? value) => value is not null && ReferenceEquals(value.Policy, policy) &&
            value.Instance == instance && value.Revision == revision;
    }

    public void Invalidate() { lock (_gate) Volatile.Write(ref _current, null); }
}
