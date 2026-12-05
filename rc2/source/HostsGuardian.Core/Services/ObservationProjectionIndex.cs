using System.Collections.Frozen;
using System.Collections.Immutable;
using HostsGuardian.Core.Models;

namespace HostsGuardian.Core.Services;

/// <summary>One read's immutable MAC/address multiplicity. Never retains evidence into another generation.</summary>
public sealed class ObservationProjectionIndex
{
    public ImmutableArray<ImmutableArray<string>> Macs { get; }
    private readonly FrozenDictionary<string, int> _macOwners, _addressOwners;
    public ObservationProjectionIndex(IReadOnlyList<LanDeviceObservation> observations)
    {
        Macs = observations.Select(o => o.Evidence.Select(e => DevicePolicyIdentity.NormalizeMac(e.Mac))
            .Where(m => m != "").Distinct(StringComparer.Ordinal).ToImmutableArray()).ToImmutableArray();
        _macOwners = Macs.SelectMany(m => m).GroupBy(m => m, StringComparer.Ordinal)
            .ToFrozenDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);
        _addressOwners = observations.SelectMany(o => o.Evidence.Select(e => e.Address).Distinct(StringComparer.Ordinal))
            .GroupBy(a => a, StringComparer.Ordinal).ToFrozenDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);
    }
    public int MacOwners(string normalizedMac) => _macOwners.GetValueOrDefault(normalizedMac);
    public int AddressOwners(string address) => _addressOwners.GetValueOrDefault(address);
}
