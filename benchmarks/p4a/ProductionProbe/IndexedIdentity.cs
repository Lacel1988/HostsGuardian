// Research-only normalized-MAC index. Does NOT produce validated bindings.
using HostsGuardian.Core.Models;
using HostsGuardian.Core.Services;

sealed class IndexedIdentity
{
    readonly FullDnsPolicy policy;
    readonly Dictionary<string,DeviceRegistration[]> byMac;
    public IndexedIdentity(FullDnsPolicy value)
    {
        policy=value;
        byMac=value.Devices.Select(d=>(Mac:DevicePolicyIdentity.NormalizeMac(d.Mac),Registration:d))
            .Where(x=>x.Mac!="").GroupBy(x=>x.Mac).ToDictionary(g=>g.Key,g=>g.Select(x=>x.Registration).ToArray());
    }
    public LanDeviceObservation[] Apply(LanDeviceObservation[] observations,DateTimeOffset now)
    {
        var macs=observations.Select(o=>o.Evidence.Select(e=>DevicePolicyIdentity.NormalizeMac(e.Mac)).Where(m=>m!="").Distinct().ToArray()).ToArray();
        var owners=macs.SelectMany(m=>m).GroupBy(m=>m).ToDictionary(g=>g.Key,g=>g.Count());
        return observations.Select((o,i)=>
        {
            DeviceRegistration? registration=null;
            if(o.EvidenceOmitted==0 && macs[i].Length==1 && owners[macs[i][0]]==1 && byMac.TryGetValue(macs[i][0],out var candidates) && candidates.Length==1)registration=candidates[0];
            var conflict=registration==null && macs[i].Any(m=>byMac.ContainsKey(m));
            var hostname=DeviceIdentityProjection.Hostname(o,now);
            return o with{Identity=new DeviceIdentityPresentation(registration?.DeviceId,registration==null?"":DeviceIdentityProjection.FriendlyName(registration),
                hostname.Name,registration!=null?"Registered":conflict?"Ambiguous":"Provisional",registration!=null?"USER-CONFIRMED":"UNKNOWN",registration!=null?
                "User-authored control-plane registration; unique current MAC evidence. Physical continuity and DNS binding not proven.":
                conflict?"Conflicting or incomplete registration evidence; association withheld.":"No unambiguous user registration; network observation only.")
            {ObservedHostnameHistorical=hostname.Historical,PrivateMacPossible=o.Evidence.Any(e=>e.PrivateMacPossible),DeviceType=registration?.Metadata?.Type ?? "",
                Groups=registration==null?[]:(policy.Program?.Groups.Where(g=>g.DeviceIds.Contains(registration.DeviceId)).Select(g=>g.Name).ToArray() ?? [])}};
        }).ToArray();
    }
}
