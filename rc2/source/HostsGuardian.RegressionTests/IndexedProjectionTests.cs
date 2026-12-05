using System.Collections.Immutable;
using System.Text.Json;
using HostsGuardian.Core.Models;
using HostsGuardian.Core.Services;
using HostsGuardian.DnsEngine;
using HostsGuardian.RegressionTests.Reference;

internal static class IndexedProjectionTests
{
    public static void Run(Action<string, Action> test)
    {
        var now = new DateTimeOffset(2026,12,5,0,0,0,TimeSpan.Zero);
        var options = new JsonSerializerOptions { PropertyNamingPolicy=JsonNamingPolicy.CamelCase };
        void Check(bool value,string reason) { if(!value)throw new Exception(reason); }
        string Json(object value) => JsonSerializer.Serialize(value,options);
        Guid Id(int n) => new(n,0,0,new byte[]{0x80,0,0,0,0,0,0,1});
        string Mac(int n) => $"02:00:00:00:{n/256:X2}:{n%256:X2}";
        FullDnsPolicy Policy(int n) => new(4,[],Enumerable.Range(0,n).Select(i=>new DeviceRegistration(Id(i+1000),"Synthetic "+i,Mac(i),"fixture","Synthetic")
            {Metadata=new("Synthetic "+i,"","Laptop","")}).ToImmutableArray(),[]);
        LanDeviceObservation[] Rows(int n) => Enumerable.Range(0,n).Select(i=>new LanDeviceObservation(Id(i),"SESSION / PROVISIONAL","OBSERVED",now,now,
            [new($"198.18.{i/250}.{i%250+1}",Mac(i),"fixture.invalid","Synthetic",now){Interface="fixture0",NeighborState="REACHABLE",ReadAtUtc=now}]){DnsActivity="OBSERVED"}).ToArray();
        AccessTopologyEvidence[] Access(int n,bool uniqueNetwork=false) => Enumerable.Range(0,n).Select(i=>new AccessTopologyEvidence(Id(i),"Ethernet","engine",uniqueNetwork?"network:"+i:"network:fixture","Synthetic network","OBSERVED","Synthetic","Fixture access",now,now.AddMinutes(1))).ToArray();
        void Closed(TopologySnapshot graph)
        {
            var ids=graph.Nodes.Select(n=>n.Id).ToHashSet();var nets=graph.Networks.Select(n=>n.Id).ToHashSet();
            Check(ids.Count==graph.Nodes.Length && graph.Nodes.Length<=128 && graph.Links.Length<=256 && graph.Networks.Length<=64,"Output bounds/uniqueness changed");
            Check(graph.Links.All(e=>ids.Contains(e.From)&&ids.Contains(e.To)),"Dangling edge");
            Check(graph.Nodes.All(n=>n.NetworkId is null || nets.Contains(n.NetworkId)),"Dangling network membership");
        }
        test("P4AI index matches preserved baseline across 60 synthetic inputs and conflict variants",()=>
        {
            foreach(var size in new[]{10,50,100,250,500,1000})
            {
                var p=Policy(size);var rows=Rows(Math.Min(size,64));
                var variants=new[]{rows,rows.Reverse().ToArray(),rows.Take(1).ToArray(),Array.Empty<LanDeviceObservation>(),
                    rows.Select(o=>o with{EvidenceOmitted=1}).ToArray(),rows.Select(o=>o with{Evidence=o.Evidence.Select(e=>e with{Mac=""}).ToArray()}).ToArray(),
                    rows.Concat(rows.Take(1).Select(o=>o with{ObservationDeviceId=Id(99999)})).ToArray(),
                    rows.Select(o=>o with{Evidence=o.Evidence.Concat(rows[0].Evidence).ToArray()}).ToArray(),
                    rows.Select(o=>o with{InfrastructureHostnames=[new(o.Evidence[0].Address,"fixture0","198.18.255.1","history.invalid",now,0,now.AddMinutes(1))]}).ToArray(),
                    rows.Select(o=>o with{Evidence=o.Evidence.Select(e=>e with{PrivateMacPossible=true}).ToArray()}).ToArray()};
                foreach(var input in variants)
                    Check(Json(new IdentityProjectionIndex(p).Apply(input,now))==Json(LegacyDeviceIdentityProjection.Apply(input,p,now)),"Index changed legacy projection semantics");
                var duplicate=p with{Devices=p.Devices.Add(p.Devices[0] with{DeviceId=Id(99998)})};
                Check(Json(DeviceIdentityProjection.Apply(rows,duplicate,now))==Json(LegacyDeviceIdentityProjection.Apply(rows,duplicate,now)),"Duplicate MAC silently won");
            }
        });
        test("P4AI policy instance revision registration and alias invalidation remain pinned",()=>
        {
            var p=Policy(1);var cache=new IdentityProjectionCache();var index=cache.Get(p,"one",1);
            Check(ReferenceEquals(index,cache.Get(p,"one",1)),"Warm read rebuilt policy index");
            Check(!ReferenceEquals(index,cache.Get(p,"one",2)),"Revision ignored");
            Check(!ReferenceEquals(index,cache.Get(p,"two",1)),"Instance ignored");
            var renamed=p with{Devices=[p.Devices[0] with{Metadata=new("Changed","","","")} ]};
            Check(cache.Get(renamed,"two",1).Apply(Rows(1),now)[0].Identity!.FriendlyName=="Changed","Same revision/reference replacement stale");
            Check(index.Apply(Rows(1),now)[0].Identity!.FriendlyName=="Synthetic 0","Pinned old index was mutated");
            Check(cache.Get(p with{Devices=[]},"two",2).Apply(Rows(1),now)[0].Identity!.DeviceId is null,"Deleted registration survived");
            Check(cache.Get(p,"two",3).Apply(Rows(1),now)[0].Identity!.DeviceId==p.Devices[0].DeviceId,"Re-added registration missing");
            var output=index.Apply(Rows(1),now);output[0]=output[0] with{Identity=output[0].Identity! with{FriendlyName="Caller mutation"}};
            Check(index.Apply(Rows(1),now)[0].Identity!.FriendlyName=="Synthetic 0","Caller changed cached index");
        });
        test("P4AI observation generation expiry and hostname TTL never cache an old association",()=>
        {
            var p=Policy(1);var index=new IdentityProjectionCache().Get(p,"fixture",1);var store=new LanObservationStore(_=>[]);
            var first=store.ObserveRead(Rows(1)[0].Evidence,now);var empty=store.ObserveRead([],now.AddMinutes(11));
            Check(empty.Generation>first.Generation && index.Apply(empty.Observations,now.AddMinutes(11)).Length==0,"Expired observation survived");
            var replaced=store.ObserveRead(Rows(1)[0].Evidence.Select(e=>e with{ObservedAtUtc=now.AddMinutes(12),ReadAtUtc=now.AddMinutes(12)}),now.AddMinutes(12));
            Check(replaced.Observations[0].ObservationDeviceId!=first.Observations[0].ObservationDeviceId,"New session reused old identity");
            Check(index.Apply(Rows(1),now.AddMinutes(6))[0].Identity!.ObservedHostname=="","Cached hostname TTL extended");
            Check(index.Apply([Rows(1)[0] with{EvidenceOmitted=1}],now)[0].Identity!.DeviceId is null,"Incomplete generation promoted");
        });
        test("P4AI concurrent cache invalidation and immutable readers return their own policy",()=>
        {
            var cache=new IdentityProjectionCache();var a=Policy(1);var b=a with{Devices=[a.Devices[0] with{Metadata=new("Other","","Phone","")} ]};
            Parallel.For(0,200,i=>
            {
                if(i%7==0)cache.Invalidate();var policy=i%2==0?a:b;
                var output=cache.Get(policy,i%2==0?"a":"b",i%3).Apply(Rows(1),now)[0].Identity!;
                Check(output.FriendlyName==(i%2==0?"Synthetic 0":"Other"),"Cross-policy cache contamination");
                Check(output.Groups.Length==0,"Unexpected group");
            });
        });
        test("P4AI address reverse index preserves DNS conflict withholding",()=>
        {
            var rows=Rows(2);var same=rows[1] with{Evidence=rows[1].Evidence.Select(e=>e with{Address=rows[0].Evidence[0].Address}).ToArray()};
            var dns=new DeviceDnsDiagnostic("fixture",null,"Unknown","Fixture","UNKNOWN",rows[0].Evidence[0].Address,now,now,now,1,new(1,1,0,0,0,0,0,0,0));
            Check(LanObservationStore.Correlate(rows,[dns])[0].DnsActivity=="OBSERVED","Unique address lost");
            Check(LanObservationStore.Correlate([rows[0],same],[dns]).All(r=>r.DnsActivity=="NOT OBSERVED"),"Duplicate address promoted");
        });
        test("P4AI reproduces legacy network dangling references then closes the corrected snapshot",()=>
        {
            var p=Policy(100);var rows=DeviceIdentityProjection.Apply(Rows(100),p,now);var access=Access(100,true);
            var old=LegacyTopologyProjection.Build(p,rows,new(0,[]),now,access:access);var oldNets=old.Networks.Select(n=>n.Id).ToHashSet();
            Check(old.Nodes.Count(n=>n.NetworkId is not null&&!oldNets.Contains(n.NetworkId))==37,"Legacy defect no longer reproduced");
            var fixedGraph=TopologyProjection.Build(p,rows,new(0,[]),now,access:access);Closed(fixedGraph);
            Check(fixedGraph.Completeness!.OmittedNetworks==37 && fixedGraph.Nodes.Count(n=>n.NetworkId is null)==38,"Network loss not reported");
        });
        test("P4AI gateway loss and existing-parent access at the node ceiling are correctly counted",()=>
        {
            var p=Policy(127);var rows=DeviceIdentityProjection.Apply(Rows(127),p,now);var access=Access(1);
            var old=LegacyTopologyProjection.Build(p,rows,new(0,[]),now,gateways:["198.19.255.1"],access:access);
            Check(old.OmittedNodes==0 && old.Links.All(e=>e.Relationship!="Ethernet"),"Legacy gateway/access defects not reproduced");
            var graph=TopologyProjection.Build(p,rows,new(0,[]),now,gateways:["198.19.255.1"],access:access);Closed(graph);
            Check(graph.OmittedNodes==1 && graph.OmittedLinks==1 && graph.Links.Any(e=>e.Relationship=="Ethernet"),"Existing parent lost access or gateway omission");
        });
        test("P4AI omitted DNS edges and networks remain explicit under all graph budgets",()=>
        {
            foreach(var size in new[]{10,50,100,250,500,1000})
            {
                var p=Policy(size);var rows=DeviceIdentityProjection.Apply(Rows(Math.Min(size,128)),p,now);
                var graph=TopologyProjection.Build(p,rows,new(0,[]),now,access:Access(size,true));Closed(graph);
                Check(graph.Completeness!.OmittedNodes==graph.OmittedNodes && graph.Completeness.OmittedLinks==graph.OmittedLinks,"Counter mismatch");
            }
            var q=Policy(126);var r=DeviceIdentityProjection.Apply(Rows(126),q,now);
            var g=TopologyProjection.Build(q,r,new(0,[]),now,gateways:r.Take(8).Select(x=>x.Evidence[0].Address).ToArray(),access:Access(126));
            Check(g.Links.Length==256 && g.OmittedLinks==4,"256 link cap changed");Closed(g);
        });
        test("P4AI store input truncation eviction evidence omission and history are distinct",()=>
        {
            var store=new LanObservationStore(_=>[]);var first=store.ObserveRead(Rows(200).SelectMany(o=>o.Evidence).ToArray(),now);
            Check(first.Observations.Length==64 && first.Completeness.InputTruncated==72 && first.Completeness.StoreEvictions==64,"Store cap accounting wrong");
            IEnumerable<NetworkIdentityEvidence> BoundedProvider()
            {
                for(var i=0;i<128;i++)yield return Rows(1)[0].Evidence[0];
                throw new Exception("Store enumerated beyond its bounded provider prefix");
            }
            var bounded=store.ObserveRead(BoundedProvider(),now);
            Check(!bounded.Completeness.InputTruncationExact,"Unknown iterator claimed exact truncation");
            Check(first.Completeness.InputTruncated==72,"Previously published counters mutated");
            var safe=new LanObservationStore(_=>[]);var published=safe.ObserveRead(Rows(1)[0].Evidence,now);
            published.Observations[0].Evidence[0]=published.Observations[0].Evidence[0] with{Mac=Mac(999)};
            Check(safe.ObserveRead([],now).Observations[0].Evidence[0].Mac==Mac(0),"Published mutable array changed store-owned state");
        });
        test("P4AI legacy-shaped topology JSON remains schema one with an optional completeness extension",()=>
        {
            var p=Policy(1);var r=DeviceIdentityProjection.Apply(Rows(1),p,now);var graph=TopologyProjection.Build(p,r,new(0,[]),now);
            using var document=JsonDocument.Parse(Json(graph));Check(document.RootElement.GetProperty("schemaVersion").GetInt32()==1,"Uncoordinated schema switch");
            var extension=document.RootElement.GetProperty("completeness");Check(extension.GetProperty("wholeGraphUnavailable").GetBoolean()==false,"Present graph marked unavailable");
            var legacy=JsonSerializer.Deserialize<TopologySnapshot>(Json(LegacyTopologyProjection.Build(p,r,new(0,[]),now)),options)!;
            Check(legacy.Completeness is null,"Absent legacy metrics became proved zero");
        });
        test("P4AI status byte budget distinguishes whole graph unavailable from empty and counts compaction",()=>
        {
            var rows=Rows(64).Select(o=>o with{Evidence=Enumerable.Range(0,8).Select(i=>o.Evidence[0] with{
                Hostname=new string('h',128),Provenance=new string('p',160),Interface=new string('i',64)}).ToArray()}).ToArray();
            var deviceRead=new DeviceDiagnosticsSnapshot(1,"fixture",now,0,600,64,0,[]){LanDevices=rows,Completeness=new()};
            var latency=new LatencySummary(0,null,null,null,0);
            var diagnostic=new EngineDiagnosticsSnapshot(1,"fixture",now,new(0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0),
                new(0,0,0,16,0,0,16,0),latency,latency,[],new(0,null,null,1,now,"fixture"),"Healthy",[]){Devices=deviceRead};
            var baseGraph=TopologyProjection.Build(Policy(100),DeviceIdentityProjection.Apply(Rows(100),Policy(100),now),new(0,[]),now);
            var large=baseGraph with{Nodes=baseGraph.Nodes.Select(n=>n with{Evidence=Enumerable.Range(0,8).Select(i=>new TopologyEvidence("Synthetic","OBSERVED",new string('x',256),now,now,now)).ToArray()}).ToArray()};
            var local=new LocalMonitorSnapshot(1,now,1,now,new DnsServiceStatus(),[]){Topology=large,Diagnostics=diagnostic};
            var bytes=LocalMonitorStatusPublisher.SerializeBounded(local);using var read=JsonDocument.Parse(bytes);
            Check(bytes.Length<=131072,"Status byte limit changed");
            Check(read.RootElement.GetProperty("topology").ValueKind==JsonValueKind.Null,"Oversized graph was not removed");
            var complete=read.RootElement.GetProperty("completeness");Check(complete.GetProperty("wholeGraphUnavailable").GetBoolean() && complete.GetProperty("reason").GetString()=="StatusByteBudget","Missing graph presented as complete empty graph");
            var devices=read.RootElement.GetProperty("diagnostics").GetProperty("devices");
            Check(devices.GetProperty("completeness").GetProperty("evidenceOmitted").GetInt64()==448,"Compacted evidence count missing");
            Check(devices.GetProperty("lanDevices").EnumerateArray().All(o=>o.GetProperty("evidence").GetArrayLength()<=1),"Evidence compaction missing");
        });
    }
}
