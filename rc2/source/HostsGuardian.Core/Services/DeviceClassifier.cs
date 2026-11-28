using HostsGuardian.Core.Models;
namespace HostsGuardian.Core.Services;

public static class DeviceClassifier
{
    public static DeviceClassification Classify(IEnumerable<FingerprintEvidence> input,DateTimeOffset now, FingerprintRuleProfile? profile=null)
    {
        profile ??= FingerprintRuleProfile.Default;
        profile.Validate();
        var bounded=input.Take(129).ToArray();
        if(bounded.Length>128)return new("Unknown","Unknown","INFERRED","Fingerprint input limit exceeded; classification withheld.",now,[]) {
            RuleVersion=profile.Version,RuleIds=["BOUND-INPUT"],EvidenceFreshUntilUtc=now };
        var evidence=bounded.Where(e=>e.ObservedAtUtc>now.AddMinutes(-5) && e.ObservedAtUtc<=now.AddSeconds(5)
            && (e.ExpiresAtUtc is null || e.ExpiresAtUtc>now)
            && e.Value.Length<=256 && !e.Value.Any(char.IsControl))
            .OrderByDescending(e=>e.ObservedAtUtc).ThenBy(e=>e.Address,StringComparer.Ordinal)
            .ThenBy(e=>e.Provider,StringComparer.Ordinal).ThenBy(e=>e.Kind,StringComparer.Ordinal).ThenBy(e=>e.Value,StringComparer.Ordinal)
            .ThenBy(e=>e.ExpiresAtUtc ?? e.ObservedAtUtc.AddMinutes(5))
            .DistinctBy(e=>(e.Address,e.Provider,e.Kind,e.Value)).Take(33).ToArray();
        DeviceClassification Result(string type,string confidence,string reason,string[] rules,int score=0,bool conflict=false) =>
            new(type,confidence,"INFERRED",reason,now,evidence.Take(32).ToArray()) {
                RuleVersion=profile.Version,RuleIds=rules.Order(StringComparer.Ordinal).Distinct().ToArray(),SupportScore=score,
                ConflictingEvidence=conflict,EvidenceFreshUntilUtc=evidence.Length==0?now:evidence.Min(e=>
                    e.ExpiresAtUtc is {} expiry && expiry<e.ObservedAtUtc.AddMinutes(5)?expiry:e.ObservedAtUtc.AddMinutes(5)) };
        if(evidence.Length>32)return Result("Unknown","Unknown","Fingerprint evidence limit exceeded; classification withheld, evidence truncated.",["BOUND-EVIDENCE"]);
        var votes=new List<(string Type,string Provider,bool Strong,string Rule)>();
        foreach(var e in evidence)
        {
            var value=e.Value.ToLowerInvariant();
            if(e.Provider=="mDNS" && e.Kind=="Service")
            {
                if(value is "_ipp._tcp.local" or "_ipps._tcp.local" or "_printer._tcp.local")votes.Add(("Printer",e.Provider,true,"MDNS-PRINT"));
                // Android-TV/casting services occur on TVs and streaming boxes: capability only.
            }
            if(e.Provider=="SSDP" && e.Kind=="DeviceRole")
            {
                if(value=="urn:schemas-upnp-org:device:printer:1")votes.Add(("Printer",e.Provider,true,"SSDP-PRINT"));
                if(value is "urn:schemas-upnp-org:device:internetgatewaydevice:1" or "urn:schemas-upnp-org:device:wanconnectiondevice:1" or
                    "urn:schemas-upnp-org:device:internetgatewaydevice:2" or "urn:schemas-upnp-org:device:wanconnectiondevice:2")votes.Add(("Network",e.Provider,true,"SSDP-GATEWAY"));
                if(value=="urn:schemas-upnp-org:device:wlanaccesspointdevice:1")votes.Add(("Network",e.Provider,true,"SSDP-WLAN-AP"));
            }
            if(e.Kind is "Hostname" or "Advertised friendlyName")
            {
                var hint=DeviceTypes.Assess("",[e.Value]);
                if(hint.Type.Id!="Unknown")votes.Add((hint.Type.Id,e.Provider,false,"NAME-"+hint.Type.Id));
            }
        }
        var categories=votes.Select(v=>v.Type).Distinct().ToArray();
        if(categories.Length!=1)return Result("Unknown","Unknown",categories.Length>1?
            "Conflicting classification evidence retained; no category selected.":
            "No class-specific evidence; generic media capabilities and vendor alone do not establish a device class.",votes.Select(v=>v.Rule).Append(categories.Length>1?"CONFLICT":"INSUFFICIENT").ToArray(),conflict:categories.Length>1);
        var sources=votes.Where(v=>v.Strong).Select(v=>v.Provider).Distinct().Count();
        var mediaSupport=categories[0] is "TV" or "Streaming" or "Speaker" && evidence.Any(e=>
            e.Provider=="SSDP" && e.Kind=="DeviceRole" && e.Value.Equals("urn:schemas-upnp-org:device:MediaRenderer:1",StringComparison.OrdinalIgnoreCase));
        if(sources==0 && mediaSupport)votes.Add((categories[0],"SSDP",true,"SSDP-MEDIA-NAME"));
        // A header, XML description and repeated services from one provider share
        // one support budget. Distinct protocols are agreement of claims, not
        // statistically independent or authenticated physical-device evidence.
        var score=votes.GroupBy(v=>v.Provider).Sum(g=>g.Max(v=>v.Strong?profile.RoleWeight:profile.NameWeight));
        var confidence=sources>=2 && score>=profile.HighThreshold?"High":
            (sources>0 || mediaSupport) && score>=profile.MediumThreshold?"Medium":"Low";
        return Result(categories[0],confidence,
            confidence=="High"?"Distinct protocol roles agree; correlated claims are not verified physical identity.":
            mediaSupport && sources==0?"Advertised category name agrees with media-renderer capability; untrusted claims, not physical identity proof.":
            sources==1?"Class-specific advertised protocol role; inferred, not user-confirmed.":"Weak observed hostname hint only; device class is uncertain.",votes.Select(v=>v.Rule).ToArray(),score);
    }
}
