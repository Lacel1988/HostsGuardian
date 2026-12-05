using HostsGuardian.Core.Models;
using System.Net;
namespace HostsGuardian.Core.Services;

/// <summary>Bounded session correlation, independently of DNS. No policy bindings or identity writes.</summary>
public sealed class LanObservationStore
{
    public static LanObservationStore Shared { get; } = new();
    private readonly ClassificationMemory _classificationMemory=new();
    private readonly Func<DateTimeOffset,FingerprintEvidence[]> _fingerprints;
    public LanObservationStore(Func<DateTimeOffset,FingerprintEvidence[]>? fingerprints=null) => _fingerprints=fingerprints ?? FingerprintDiscovery.Snapshot;
    private readonly object _gate = new();
    private readonly Dictionary<string, LanDeviceObservation> _devices = new();
    private long _generation, _inputTruncated, _evicted;
    private bool _inputTruncationExact = true;
    public sealed record Read(long Generation, LanDeviceObservation[] Observations, ProjectionCompleteness Completeness);
    public LanDeviceObservation[] Observe(IEnumerable<NetworkIdentityEvidence> observations, DateTimeOffset now)
        => ObserveRead(observations, now).Observations;
    public Read ObserveRead(IEnumerable<NetworkIdentityEvidence> observations, DateTimeOffset now)
    {
        lock (_gate)
        {
            var input = observations.Take(128).ToArray();
            if (observations.TryGetNonEnumeratedCount(out var count))
                _inputTruncated = Add(_inputTruncated, Math.Max(0, count - 128));
            else _inputTruncationExact = false; // Do not enumerate an unbounded provider to count its omitted suffix.
            // Read the bounded provider snapshot once. Multicast observations can exist
            // without an ARP/NDP neighbour; they never enter the binding producer.
            var fingerprintInput = _fingerprints(now);
            _inputTruncated = Add(_inputTruncated, Math.Max(0, fingerprintInput.Length - 128));
            var fingerprints = fingerprintInput.Take(128).Where(e =>
                e.ObservedAtUtc >= now.AddMinutes(-5) && e.ObservedAtUtc <= now.AddSeconds(5) &&
                (e.ExpiresAtUtc is null || e.ExpiresAtUtc>now) &&
                e.Provider is "mDNS" or "SSDP" && e.Value.Length <= 256 && !e.Value.Any(char.IsControl) &&
                IPAddress.TryParse(e.Address, out var address) && !IPAddress.IsLoopback(address) &&
                !address.Equals(IPAddress.Any) && !address.Equals(IPAddress.IPv6Any) &&
                !address.Equals(IPAddress.Broadcast) && !address.IsIPv6Multicast &&
                !(address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && address.GetAddressBytes()[0] >= 224)).ToArray();
            foreach (var key in _devices.Where(p => (p.Value.LastReadAtUtc ?? p.Value.LastObservedUtc) < now.AddMinutes(-10)).Select(p => p.Key).ToArray()) _devices.Remove(key);
            foreach (var evidence in input.Take(128))
            {
                if (!IPAddress.TryParse(evidence.Address, out var ip) || IPAddress.IsLoopback(ip) ||
                    (evidence.ReadAtUtc ?? evidence.ObservedAtUtc) < now.AddMinutes(-10) || evidence.ObservedAtUtc > now.AddSeconds(30) ||
                    evidence.NeighborState is "FAILED" or "INCOMPLETE") continue;
                var mac = DevicePolicyIdentity.NormalizeMac(evidence.Mac);
                // Same MAC on the same observed interface is provisional correlation, not physical identity.
                var key = evidence.Interface + "|" + (mac == "" ? "address:" + ip : "mac:" + mac);
                if (!_devices.TryGetValue(key, out var device))
                {
                    if (_devices.Count >= 64) { _devices.Remove(_devices.MinBy(p => p.Value.LastObservedUtc).Key); _evicted = Add(_evicted, 1); }
                    device = new(Guid.NewGuid(), "SESSION / PROVISIONAL", "OBSERVED", evidence.ObservedAtUtc, evidence.ObservedAtUtc, []);
                }
                var retained = device.Evidence.Where(e => (e.ReadAtUtc ?? e.ObservedAtUtc) >= now.AddMinutes(-10) &&
                    !(e.Address == evidence.Address && e.Provenance == evidence.Provenance && e.Mac == evidence.Mac && e.Hostname == evidence.Hostname)).ToList();
                retained.Add(evidence);
                _devices[key] = device with { LastReadAtUtc=evidence.ReadAtUtc ?? evidence.ObservedAtUtc, LastObservedUtc = evidence.ObservedAtUtc > device.LastObservedUtc ? evidence.ObservedAtUtc : device.LastObservedUtc,
                    EvidenceOmitted = (int)Math.Min(int.MaxValue, (long)device.EvidenceOmitted + Math.Max(0,retained.Count-8)),
                    Evidence = retained.OrderByDescending(e => e.ObservedAtUtc).Take(8).ToArray() };
            }
            // Association by address is for display. Ambiguous addresses keep the
            // advertised name on a separate provisional row without a MAC.
            const string fingerprintKeyPrefix = "fingerprint|address:";
            var networkRows = _devices.Where(p => !p.Key.StartsWith(fingerprintKeyPrefix, StringComparison.Ordinal))
                .SelectMany(p => p.Value.Evidence.Select(e => (p.Key, Evidence: e)))
                .ToLookup(p => p.Evidence.Address, StringComparer.Ordinal);
            var hostnameTargets = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var address in networkRows.Select(g => g.Key))
            {
                var matches = networkRows[address].Select(p => p.Key).Distinct().Take(2).ToArray();
                if (matches.Length == 1 && networkRows[address].Any(p => p.Evidence.ObservedAtUtc > now.AddMinutes(-5)
                    && p.Evidence.NeighborState != "LOCAL"))
                    hostnameTargets[address] = matches[0];
            }
            foreach (var group in fingerprints.GroupBy(e => e.Address, StringComparer.Ordinal))
            {
                var key = fingerprintKeyPrefix + group.Key;
                if (networkRows.Contains(group.Key))
                {
                    if (hostnameTargets.ContainsKey(group.Key) || !group.Any(e => e.Kind == "Hostname") ||
                        networkRows[group.Key].Any(p => p.Evidence.NeighborState == "LOCAL"))
                        continue;
                }
                hostnameTargets[group.Key] = key;
                var seen = group.Max(e => e.ObservedAtUtc);
                if (!_devices.TryGetValue(key, out var device))
                {
                    if (_devices.Count >= 64) continue; // Never evict neighbour evidence for advertisements.
                    device = new(Guid.NewGuid(), "SESSION / PROVISIONAL", "OBSERVED", seen, seen, []);
                }
                _devices[key] = device with { LastObservedUtc = seen, LastReadAtUtc = seen,
                    Evidence = [new(group.Key, "", "", "OBSERVED: multicast response; MAC/interface and identity unknown", seen)] };
            }
            foreach (var address in networkRows.Select(g => g.Key))
            {
                var key = fingerprintKeyPrefix + address;
                if (hostnameTargets.GetValueOrDefault(address) != key) _devices.Remove(key);
            }
            var result = _devices.OrderByDescending(p => p.Value.LastObservedUtc).Select(p =>
            {
                var d = p.Value;
                var classificationEvidence = fingerprints
                    .Where(e => e.Kind != "Hostname" && d.EvidenceOmitted == 0 &&
                        d.Evidence.Any(n => n.Address == e.Address && n.ObservedAtUtc >= now.AddMinutes(-5)) &&
                        _devices.Values.Count(other => other.Evidence.Any(n => n.Address == e.Address)) == 1)
                    .Concat(d.Evidence.Where(e => e.Hostname != "").Select(e =>
                        new FingerprintEvidence(e.Address, "Hostname", "Hostname", e.Hostname, e.ObservedAtUtc)))
                    .Concat(d.Evidence.Where(e => e.Mac != "").Select(e =>
                        new FingerprintEvidence(e.Address, "Neighbour/OUI", "MAC scope",
                            e.PrivateMacPossible ? "Locally administered; vendor unavailable" :
                            DeviceDiscoveryService.GuessVendor(e.Mac) is { Length: > 0 } vendor ? "Weak vendor hint: " + vendor :
                            "Globally administered; vendor unavailable", e.ObservedAtUtc)));
                var classification = DeviceClassifier.Classify(classificationEvidence, now);
                var remembered = _classificationMemory.Update(d.ObservationDeviceId, classification, now);
                return d with
                {
                    Evidence = d.Evidence.ToArray(),
                    AdvertisedHostnames = fingerprints.Where(e => e.Provider == "mDNS" && e.Kind == "Hostname" &&
                        hostnameTargets.GetValueOrDefault(e.Address) == p.Key).ToArray(),
                    Classification = CopyClassification(classification),
                    LastReliableClassification = remembered is null ? null : remembered with {
                        Classification = CopyClassification(remembered.Classification), Provenance = remembered.Provenance.ToArray() }
                };
            }).ToArray();
            if (_generation < long.MaxValue) _generation++;
            return new(_generation, result, new()
            {
                InputTruncated = _inputTruncated, InputTruncationExact = _inputTruncationExact, StoreEvictions = _evicted,
                EvidenceOmitted = result.Sum(d => (long)d.EvidenceOmitted),
                RetainedHistory = result.Count(d => d.LastObservedUtc < now.AddMinutes(-5) ||
                    d.LastReliableClassification?.Classification.EvidenceFreshUntilUtc <= now)
            });
        }
    }
    private static long Add(long value, long delta) => delta > long.MaxValue - value ? long.MaxValue : value + delta;
    private static DeviceClassification CopyClassification(DeviceClassification value) => value with {
        Evidence = value.Evidence.ToArray(), RuleIds = value.RuleIds.ToArray() };
    public static LanDeviceObservation[] Correlate(LanDeviceObservation[] lan, DeviceDnsDiagnostic[] dns)
    {
        var index = new ObservationProjectionIndex(lan);
        var active = dns.Where(row => row.Window.Received > 0).Select(row => row.LastObservedAddress).ToHashSet(StringComparer.Ordinal);
        return lan.Select(device =>
        {
            var observed = device.Evidence.Any(e => active.Contains(e.Address) && index.AddressOwners(e.Address) == 1);
            var conflict = device.Evidence.Any(e => index.AddressOwners(e.Address) > 1);
            return device with { DnsActivity = observed ? "OBSERVED" : "NOT OBSERVED", Coverage = observed ? "PARTIAL" : "UNKNOWN",
                Explanation = conflict ? "Conflicting address evidence; DNS correlation withheld for ambiguous bindings." : observed ?
                    "Engine DNS use observed within the retained interval; exclusive coverage remains unconfirmed." :
                    "LAN presence observed, but no Engine DNS activity correlated. Idle state or an alternate path remain possible; bypass is not proven." };
        }).ToArray();
    }
}
