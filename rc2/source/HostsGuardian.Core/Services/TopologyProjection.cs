using HostsGuardian.Core.Models;
namespace HostsGuardian.Core.Services;

/// <summary>Background evidence projection; never guesses a remote client's access technology.</summary>
public static class TopologyProjection
{
    public static TopologySnapshot Build(FullDnsPolicy policy,LanDeviceObservation[] observations,
        BindingRead bindings,DateTimeOffset now,string engineId="engine",string[]? gateways=null,AccessTopologyEvidence[]? access=null,ResolverDiagnostics[]? resolvers=null)
    {
        // Candidate ordering preserves the old registered/provisional priority. Apply all
        // output budgets together, after evidence resolution, so references stay closed.
        var nodes = new List<TopologyNode>(); var links = new List<TopologyLink>();
        var nodePositions = new Dictionary<string, int>(StringComparer.Ordinal);
        var observationsByDevice = observations.Where(o => o.Identity?.DeviceId is not null).ToLookup(o => o.Identity!.DeviceId!.Value);
        var observationsById = observations.ToLookup(o => o.ObservationDeviceId);
        var bindingAddresses = bindings.Observations.Where(b => b.Validated && b.ExpiresAtUtc > now && b.ObservedAtUtc <= now)
            .Select(b => (b.DeviceId, b.Address)).ToHashSet();
        Add(new(engineId,"Engine","HostsGuardian Engine",null,"Computer","Observed","Unknown",[],[],"OBSERVED","UNKNOWN","Unknown","Unknown",
            [new("Engine","OBSERVED","Local Engine diagnostic publication; not a remote access claim",now,now,null)]));
        foreach (var registration in policy.Devices)
        {
            var matches = observationsByDevice[registration.DeviceId].Take(2).ToArray();
            Add(Node("registered:"+registration.DeviceId,"Registered",DeviceIdentityProjection.FriendlyName(registration),registration.DeviceId,
                registration.Metadata?.Type ?? "",matches.Length == 1 ? matches[0] : null));
        }
        foreach (var observation in observations.Where(o => o.Identity?.DeviceId is null && !o.Evidence.Any(e => e.NeighborState == "LOCAL")))
            Add(Node("observation:"+observation.ObservationDeviceId,"Provisional",observation.Identity?.ObservedHostname is {Length:>0} name ? name : "Unknown device",null,"",observation));
        var networks = new List<TopologyNetwork> { new("network:unknown","Network membership unknown","UNKNOWN") };
        var networkIds = new HashSet<string>(StringComparer.Ordinal) { "network:unknown" };
        var gatewayCandidates = (gateways ?? []).Where(g => System.Net.IPAddress.TryParse(g,out var ip) && !System.Net.IPAddress.IsLoopback(ip)).Distinct().ToArray();
        foreach (var gateway in gatewayCandidates.Take(8))
        {
            var node = nodes.FirstOrDefault(n => n.Addresses.Contains(gateway));
            if (node is null)
            {
                node = new("gateway:"+gateway,"Gateway","Gateway "+gateway,null,"Network","Configured; reachability unknown","Unknown",[gateway],[],"NOT OBSERVED","UNKNOWN","Unknown","Unknown",[]);
                Add(node);
            }
            if (node.Kind == "Provisional") nodes[nodePositions[node.Id]] = node with { Kind = "Gateway" };
            links.Add(new("gateway-path:"+gateway,engineId,node.Id,"Configured gateway path","INFERRED","Local OS gateway configuration; not proof of every client's route",now));
        }
        var resolverCandidates = (resolvers ?? []).Where(r => System.Net.IPAddress.TryParse(r.Address,out _)).DistinctBy(r => r.Address).ToArray();
        foreach (var resolver in resolverCandidates.Take(8))
        {
            var id = "resolver:"+resolver.Address;
            Add(new(id,"Resolver","Upstream DNS "+resolver.Address,null,"Network","Configured; health "+resolver.State,"Unknown",[resolver.Address],[],resolver.Attempts>0?"OBSERVED":"NOT OBSERVED","UNKNOWN","Unknown","Unknown",[]));
            links.Add(new("upstream:"+resolver.Address,engineId,id,"Upstream DNS",resolver.Attempts>0?"OBSERVED":"INFERRED",resolver.Attempts>0?"Engine aggregate upstream attempts; not proof of exclusive client resolver path":"Configured Engine upstream; no observed attempts",null));
        }
        foreach (var group in (access ?? []).Take(128).Where(e => e.ObservedAtUtc<=now && e.ExpiresAtUtc>now && e.ExpiresAtUtc<=e.ObservedAtUtc.AddMinutes(10) && e.Technology is "Ethernet" or "Wi-Fi" && e.Confidence is "PROVEN" or "OBSERVED" or "INFERRED").GroupBy(e => e.ObservationId))
        {
            var observation = observationsById[group.Key].FirstOrDefault();
            if (observation is null) continue;
            var id = observation.Identity?.DeviceId is {} device ? "registered:"+device : "observation:"+group.Key;
            if (!nodePositions.TryGetValue(id,out var position)) continue;
            var node = nodes[position];
            if (group.Select(e => (e.Technology,e.ParentId,e.NetworkId)).Distinct().Count()!=1)
            {
                nodes[position] = node with { Evidence = node.Evidence.Concat(group.Take(2).Select(e => new TopologyEvidence(e.Provider,"UNKNOWN","Conflicting access evidence: "+e.Technology+" via "+e.ParentId,e.ObservedAtUtc,null,null))).Take(8).ToArray() };
                continue;
            }
            var e = group.First();
            if (e.ParentId==id || !Safe(e.ParentId,128) || !Safe(e.NetworkId,128) || !Safe(e.NetworkName,128) || !Safe(e.Provider,128) || !Safe(e.Explanation,256)) continue;
            nodes[position] = node with { Access=e.Technology,NetworkId=e.NetworkId,Evidence=node.Evidence.Append(new(e.Provider,e.Confidence,e.Explanation,e.ObservedAtUtc,null,null)).Take(8).ToArray() };
            if (!nodePositions.ContainsKey(e.ParentId)) Add(new(e.ParentId,"Infrastructure",e.ParentId,null,"Network","Evidence available","Unknown",[],[],"NOT OBSERVED","UNKNOWN","Unknown","Unknown",[]));
            links.Add(new("access:"+id,id,e.ParentId,e.Technology,e.Confidence,e.Explanation,e.ObservedAtUtc));
            if (networkIds.Add(e.NetworkId)) networks.Add(new(e.NetworkId,e.NetworkName,e.Confidence));
        }
        var retainedNetworks = networks.Take(64).ToArray();
        var retainedNetworkIds = retainedNetworks.Select(n => n.Id).ToHashSet(StringComparer.Ordinal);
        var retainedNodes = nodes.Take(128).Select(n => n.NetworkId is not null && !retainedNetworkIds.Contains(n.NetworkId) ? n with { NetworkId=null } : n).ToArray();
        var retainedIds = retainedNodes.Select(n => n.Id).ToHashSet(StringComparer.Ordinal);
        var retainedLinks = links.GroupBy(e => e.Id,StringComparer.Ordinal).Where(g => g.Count()==1).Select(g => g.Single())
            .Where(e => retainedIds.Contains(e.From) && retainedIds.Contains(e.To)).Take(256).ToArray();
        var omittedNodes = nodes.Count-retainedNodes.Length; var omittedLinks = links.Count-retainedLinks.Length;
        return new(1,now,retainedNodes,retainedLinks,retainedNetworks,omittedNodes,omittedLinks)
        {
            Completeness = new()
            {
                InputTruncated = Math.Max(0,(access?.Length ?? 0)-128)+Math.Max(0,gatewayCandidates.Length-8)+Math.Max(0,resolverCandidates.Length-8),
                OmittedNodes=omittedNodes,OmittedLinks=omittedLinks,OmittedNetworks=networks.Count-retainedNetworks.Length,
                EvidenceOmitted=observations.Sum(o => (long)o.EvidenceOmitted),
                RetainedHistory=observations.Count(o => o.Identity?.ObservedHostnameHistorical==true || o.LastObservedUtc<now.AddMinutes(-5))
            }
        };

        void Add(TopologyNode node)
        {
            if (nodePositions.ContainsKey(node.Id)) throw new ArgumentException("Duplicate topology node identity");
            nodePositions.Add(node.Id,nodes.Count); nodes.Add(node);
        }

        static bool Safe(string value,int maximum)=>!string.IsNullOrWhiteSpace(value) && value.Length<=maximum && !value.Any(char.IsControl);

        TopologyNode Node(string id,string kind,string name,Guid? device,string type,LanDeviceObservation? observation)
        {
            var evidence=observation?.Evidence ?? [];
            var addresses=evidence.Select(e=>e.Address).Distinct().Take(8).ToArray();
            var macs=evidence.Select(e=>e.Mac).Where(m=>m!="").Distinct().Take(8).ToArray();
            var binding=device is {} deviceId && addresses.Any(address => bindingAddresses.Contains((deviceId,address)));
            var dns=observation?.DnsActivity ?? "NOT OBSERVED";
            if(dns=="OBSERVED")links.Add(new("dns:"+id,id,engineId,"DNS activity","OBSERVED","Engine received DNS from uniquely correlated source address; exclusive coverage and identity of every request remain unproven",observation?.LastObservedUtc));
            if(type=="" && observation?.LastReliableClassification is {} inferred && inferred.RetainUntilUtc>now)type=inferred.Classification.DeviceType;
            var proof=evidence.Take(2).Select(e=>new TopologyEvidence(e.Provenance,e.NeighborState=="LOCAL"?"OBSERVED":"OBSERVED",
                "State "+e.NeighborState+" on observing interface "+e.Interface+"; remote Ethernet/Wi-Fi/SSID unknown",e.EvidenceTimeKnown?e.ObservedAtUtc:null,e.ReadAtUtc ?? e.ObservedAtUtc,e.ConfirmedAtUtc)).ToList();
            if(device is not null)proof.Add(new("User registration","USER-CONFIRMED","Persistent identity; no current presence or physical continuity implied",null,null,null));
            return new(id,kind,name,device,type,observation is null?"Not currently correlated":evidence.Any(e=>e.NeighborState is "STALE" or "PROBE" or "DELAY" or "CACHED")?"Cached; online unknown":"Observed; online unknown",
                "Unknown",addresses,macs,dns,observation?.Coverage ?? "UNKNOWN",binding?"Validated":"Unknown / unvalidated",binding?"Device identity available":"Global fallback / identity unvalidated",proof.ToArray());
        }
    }
}
