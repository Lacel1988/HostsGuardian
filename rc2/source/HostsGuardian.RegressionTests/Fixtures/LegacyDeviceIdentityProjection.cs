// Test-only preserved P4/A baseline. Git blob 4cc9b1a2d1bd1507b7c630003896a1549dcf77cb; namespace/type renamed only.
using HostsGuardian.Core.Services;
using HostsGuardian.Core.Models;
namespace HostsGuardian.RegressionTests.Reference;

internal static class LegacyDeviceIdentityProjection
{
    public static string FriendlyName(DeviceRegistration registration) =>
        string.IsNullOrWhiteSpace(registration.Metadata?.Alias) ? registration.Name : registration.Metadata.Alias;

    public static DeviceRegistration Rename(DeviceRegistration registration, string name) => registration with
    {
        Name = name.Trim(), Metadata = registration.Metadata is {} metadata ? metadata with { Alias = name.Trim() } : null
    };
    public static DeviceRegistration ConfirmType(DeviceRegistration registration,string type)
    {
        var canonical=type==""?"":DeviceTypes.Find(type)?.Id ?? throw new ArgumentException("Unsupported device type");
        var metadata=registration.Metadata ?? new DeviceMetadata(FriendlyName(registration),"","","");
        return registration with {Metadata=metadata with {Type=canonical}};
    }

    public static string ObservedHostname(LanDeviceObservation observation, DateTimeOffset now) =>
        Hostname(observation, now).Name;

    public static (string Name, bool Historical) Hostname(LanDeviceObservation observation, DateTimeOffset now)
    {
        var earliest = now.AddMinutes(-5);
        var native = (observation.Evidence ?? [])
            .Where(e => e is not null && e.ObservedAtUtc > earliest && e.ObservedAtUtc <= now)
            .Select(e => e.Hostname);
        var advertised = (observation.AdvertisedHostnames ?? [])
            .Where(e => e is { Provider: "mDNS", Kind: "Hostname" } &&
                e.ObservedAtUtc > earliest && e.ObservedAtUtc <= now && e.ExpiresAtUtc > now)
            .Select(e => e.Value);
        var infrastructure = (observation.InfrastructureHostnames ?? [])
            .Where(e => e is not null && e.ObservedAtUtc <= now && e.ObservedAtUtc > earliest && e.DisplayUntilUtc > now)
            .ToArray();
        var names = Usable(native.Concat(advertised).Concat(infrastructure.Where(e => e.IsCurrent(now)).Select(e => e.Hostname)));
        if (names.Length != 0) return (names.Length == 1 ? names[0] : "", false);
        var previous = Usable(infrastructure.Select(e => e.Hostname));
        return previous.Length == 1 ? (previous[0], true) : ("", false);

        static string[] Usable(IEnumerable<string> names) => names
            .Where(h => h is { Length: > 0 and <= 253 } && !h.Any(char.IsControl))
            .Select(h => h.Trim().TrimEnd('.'))
            .Where(h => h.Length > 0 && !System.Net.IPAddress.TryParse(h, out _))
            .Distinct(StringComparer.OrdinalIgnoreCase).Take(2).ToArray();
    }

    public static LanDeviceObservation[] Apply(LanDeviceObservation[] observations, FullDnsPolicy policy) =>
        Apply(observations, policy, DateTimeOffset.UtcNow);

    public static LanDeviceObservation[] Apply(LanDeviceObservation[] observations, FullDnsPolicy policy, DateTimeOffset now)
    {
        return observations.Select(observation =>
        {
            var macs = observation.Evidence.Select(e => DevicePolicyIdentity.NormalizeMac(e.Mac)).Where(m => m != "").Distinct().ToArray();
            var privateMac = observation.Evidence.Any(e => e.PrivateMacPossible);
            var candidates = policy.Devices.Where(d => macs.Contains(DevicePolicyIdentity.NormalizeMac(d.Mac))).ToArray();
            // A registration owns its metadata. MAC provides current, explicit association evidence,
            // never universal physical continuity. IP alone is deliberately not consulted.
            var registration = RegisteredMacCorrelation.Find(policy,macs,
                macs.Length==1 ? observations.Count(o=>o.Evidence.Any(e=>DevicePolicyIdentity.NormalizeMac(e.Mac)==macs[0])) : 0,
                observation.EvidenceOmitted==0);
            var unique=registration!=null;
            var conflict = candidates.Length > 0 && !unique;
            var hostname = Hostname(observation, now);
            var identity = new DeviceIdentityPresentation(registration?.DeviceId, registration == null ? "" : FriendlyName(registration),
                hostname.Name, registration != null ? "Registered" : conflict ? "Ambiguous" : "Provisional",
                registration != null ? "USER-CONFIRMED" : "UNKNOWN", registration != null ?
                "User-authored control-plane registration; unique current MAC evidence. Physical continuity and DNS binding not proven." :
                conflict ? "Conflicting or incomplete registration evidence; association withheld." : "No unambiguous user registration; network observation only.")
            {
                ObservedHostnameHistorical = hostname.Historical,
                PrivateMacPossible = privateMac, DeviceType = registration?.Metadata?.Type ?? "",
                Groups = registration == null ? [] : (policy.Program?.Groups.Where(g => g.DeviceIds.Contains(registration.DeviceId)).Select(g => g.Name).ToArray() ?? [])
            };
            return observation with { Identity = identity };
        }).ToArray();
    }
}
