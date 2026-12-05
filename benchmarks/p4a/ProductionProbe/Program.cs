// Research executable only. No listener, discovery, Shared store, environment config or credentials.
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Collections.Immutable;
using HostsGuardian.Core.Models;
using HostsGuardian.Core.Services;
using HostsGuardian.DnsEngine;
using HostsGuardian.RegressionTests.Reference;

var output = args.Length > 0 ? args[0] : throw new ArgumentException("Output directory required");
Directory.CreateDirectory(output);
var samples = args.Length > 1 ? int.Parse(args[1]) : 200;
var indexedOnly = args.Length > 2 && args[2] == "index";
var auditOnly = args.Length > 2 && args[2] == "audit";
var implementationOnly = args.Length > 2 && args[2] == "implementation";
if(args.Length>2 && !indexedOnly && !auditOnly && !implementationOnly)throw new ArgumentException("Mode must be index, audit or implementation");
if (samples < 2) throw new ArgumentException("At least two samples required");
const int warmup = 5, seed = 20261201;
var now = new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
var json = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
var prefix=implementationOnly?"implementation":auditOnly?"audit":indexedOnly?"index":"production";
using var raw = new StreamWriter(Path.Combine(output, prefix+"-samples.jsonl"));
using var summary = new StreamWriter(Path.Combine(output, prefix+"-summary.jsonl"));
using var budget = new StreamWriter(Path.Combine(output,"policy-budget.jsonl"));
var environment = new { seed, samples, warmup, runtime=RuntimeInformation.FrameworkDescription,
    os=RuntimeInformation.OSDescription, architecture=RuntimeInformation.ProcessArchitecture.ToString(),
    processors=Environment.ProcessorCount, stopwatchFrequency=Stopwatch.Frequency,
    gcServer=System.Runtime.GCSettings.IsServerGC, inputClock=now, scope="in-memory exact Core methods; no network I/O" };
File.WriteAllText(Path.Combine(output,prefix+"-environment.json"),JsonSerializer.Serialize(environment,json));
var names = new[] {"star","hierarchy","multi_network","isolated","cycle_conflict","expiry","join_leave","relink","large_delta","small_delta"};
foreach (var n in new[] {10,50,100,250,500,1000}) foreach(var scenario in names)
{
    var (policy,evidence,access)=Fixture(n,scenario);
    string? policyRejected=null;
    try { PolicyCanonicalization.Canonicalize(policy); }
    catch(ArgumentException error) { policyRejected=error.Message; }
    budget.WriteLine(JsonSerializer.Serialize(new{n,scenario,canonicalAdmission=policyRejected==null,reason=policyRejected,
        directInputPolicyBytes=JsonSerializer.SerializeToUtf8Bytes(policy,json).Length,projectionSeamOnly=policyRejected!=null},json));
    if(auditOnly)continue;
    var store=new LanObservationStore(_=>[]); // Explicit empty provider prevents multicast/OS I/O.
    var indices=evidence.Select((e,i)=>(e.Mac,i)).ToDictionary(x=>x.Mac,x=>x.i);
    // Normalize only random session IDs in this synthetic fixture; never a runtime store mutation.
    var observed=store.Observe(evidence,now).Select(o=>o with {ObservationDeviceId=Id(indices[o.Evidence[0].Mac])}).ToArray();
    var dns=evidence.Take(64).Select((e,i)=>new DeviceDnsDiagnostic("synthetic-"+i,null,"Unknown","Synthetic","UNKNOWN",e.Address,now,now,now,1,new(1,1,0,0,0,0,0,0,0))).ToArray();
    var correlated=LanObservationStore.Correlate(observed,dns);
    var projected=DeviceIdentityProjection.Apply(correlated,policy,now);
    var bindings=new BindingRead(0,[]);
    var topology=TopologyProjection.Build(policy,projected,bindings,now,access:access);
    var publisherShape=TopologyProjection.Build(policy,projected,bindings,now); // Real publisher passes no access.
    if(implementationOnly)
    {
        var cache=new IdentityProjectionCache();var index=cache.Get(policy,"fixture",1);
        if(JsonSerializer.Serialize(projected,json)!=JsonSerializer.Serialize(LegacyDeviceIdentityProjection.Apply(correlated,policy,now),json))throw new Exception("Legacy identity semantics changed");
        Measure("cold_index_build",()=>new IdentityProjectionIndex(policy));
        Measure("warm_index_lookup",()=>cache.Get(policy,"fixture",1));
        Measure("invalidation_rebuild",()=>{cache.Invalidate();return cache.Get(policy,"fixture",1);});
        Measure("full_identity_projection",()=>DeviceIdentityProjection.Apply(correlated,policy,now));
        Measure("warm_identity_projection",()=>cache.Get(policy,"fixture",1).Apply(correlated,now));
        Measure("full_topology_snapshot",()=>TopologyProjection.Build(policy,projected,bindings,now,access:access));
        Measure("topology_serialization",()=>JsonSerializer.SerializeToUtf8Bytes(topology,json));
        var latency=new LatencySummary(0,null,null,null,0);
        var diagnostic=new EngineDiagnosticsSnapshot(1,"fixture",now,new(0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0),new(0,0,0,16,0,0,16,0),latency,latency,[],new(0,null,null,1,now,"fixture"),"Healthy",[])
            {Devices=new(1,"fixture",now,1,600,64,0,dns){LanDevices=projected}};
        var local=new LocalMonitorSnapshot(1,now,1,now,new DnsServiceStatus(),[]){Topology=topology,Diagnostics=diagnostic};
        Measure("publisher_serialization",()=>LocalMonitorStatusPublisher.SerializeBounded(local));
        if(scenario=="star")
        {
            Measure("legacy_identity_projection",()=>LegacyDeviceIdentityProjection.Apply(correlated,policy,now));
            Measure("legacy_topology_snapshot",()=>LegacyTopologyProjection.Build(policy,projected,bindings,now,access:access));
            Measure("concurrent_eight_readers_invalidation",()=>Parallel.For(0,8,i=>{if(i==0)cache.Invalidate();cache.Get(policy,"fixture",1).Apply(correlated,now);}));
        }
        File.WriteAllText(Path.Combine(output,$"topology-{scenario}-{n}.json"),JsonSerializer.Serialize(topology,json));
        summary.WriteLine(JsonSerializer.Serialize(new{kind="coverage",n,scenario,topology.OmittedNodes,topology.OmittedLinks,topology.Completeness,
            bytes=JsonSerializer.SerializeToUtf8Bytes(topology,json).Length,publisherBytes=LocalMonitorStatusPublisher.SerializeBounded(local).Length,
            referentialIntegrity=topology.Links.All(e=>topology.Nodes.Any(v=>v.Id==e.From)&&topology.Nodes.Any(v=>v.Id==e.To)) && topology.Nodes.All(v=>v.NetworkId is null||topology.Networks.Any(k=>k.Id==v.NetworkId))},json));
        Console.WriteLine($"IMPLEMENTATION_PROBE {scenario} n={n}");
        continue;
    }
    if(indexedOnly)
    {
        var index=new IndexedIdentity(policy);
        if(JsonSerializer.Serialize(index.Apply(correlated,now),json)!=JsonSerializer.Serialize(projected,json))
            throw new Exception("Indexed identity diverged from actual product projection");
        Measure("identity_index_build",()=>new IndexedIdentity(policy));
        Measure("identity_indexed_projection",()=>index.Apply(correlated,now));
        Console.WriteLine($"INDEX_COMPATIBILITY_PASS {scenario} n={n}");
        continue;
    }
    Measure("store_cold_batch",()=>new LanObservationStore(_=>[]).Observe(evidence,now));
    Measure("dns_correlation",()=>LanObservationStore.Correlate(observed,dns));
    Measure("identity_projection",()=>DeviceIdentityProjection.Apply(correlated,policy,now));
    Measure("topology_access_seam",()=>TopologyProjection.Build(policy,projected,bindings,now,access:access));
    Measure("topology_publisher_shape",()=>TopologyProjection.Build(policy,projected,bindings,now));
    Measure("topology_json",()=>JsonSerializer.SerializeToUtf8Bytes(topology,json));
    // Export one deterministic all-synthetic output for the actual Python validator/layout probe.
    File.WriteAllText(Path.Combine(output,$"topology-{scenario}-{n}.json"),JsonSerializer.Serialize(topology,json));
    var nodeIds=topology.Nodes.Select(x=>x.Id).ToHashSet();var networkIds=topology.Networks.Select(x=>x.Id).ToHashSet();
    var retained=projected.Select(x=>x.ObservationDeviceId).ToHashSet();
    var accessGroups=access.Take(128).Where(e=>e.ObservedAtUtc<=now && e.ExpiresAtUtc>now)
        .GroupBy(e=>e.ObservationId).Where(g=>g.Select(x=>(x.Technology,x.ParentId,x.NetworkId)).Distinct().Count()==1 && retained.Contains(g.Key)).Count();
    var expectedDns=projected.Count(x=>x.DnsActivity=="OBSERVED");
    summary.WriteLine(JsonSerializer.Serialize(new {kind="coverage",n,scenario,rawEvidence=evidence.Length,
        storeRows=observed.Length,storeBatchTruncated=Math.Max(0,evidence.Length-128),
        coldStoreCapacityOrExpiryMissing=evidence.Take(128).Select(x=>x.Mac).Distinct().Count()-observed.Length,
        correlated=projected.Count(x=>x.Identity?.DeviceId!=null),nodes=topology.Nodes.Length,links=topology.Links.Length,
        networks=topology.Networks.Length,topology.OmittedNodes,topology.OmittedLinks,
        missingRegistered=policy.Devices.Count(d=>!nodeIds.Contains("registered:"+d.DeviceId)),
        dnsEdgesExpectedFromRetained=expectedDns,dnsEdges=topology.Links.Count(x=>x.Relationship=="DNS activity"),
        accessGroupsEligible=accessGroups,accessEdges=topology.Links.Count(x=>x.Relationship is "Ethernet" or "Wi-Fi"),
        danglingEdges=topology.Links.Count(x=>!nodeIds.Contains(x.From)||!nodeIds.Contains(x.To)),
        danglingNetworkReferences=topology.Nodes.Count(x=>x.NetworkId!=null&&!networkIds.Contains(x.NetworkId)),
        publisherAccessEdges=publisherShape.Links.Count(x=>x.Relationship is "Ethernet" or "Wi-Fi"),
        modelQueries=0,allInputsSynthetic=true},json));
    Console.WriteLine($"PRODUCTION_PROBE {scenario} n={n}");

    void Measure(string stage,Func<object> operation)
    {
        object? sink=null;
        for(var i=0;i<warmup;i++)sink=operation();
        var times=new double[samples];var allocations=new long[samples];
        GC.Collect();GC.WaitForPendingFinalizers();GC.Collect();
        var retainedBefore=GC.GetTotalMemory(false);var cpu=Process.GetCurrentProcess().TotalProcessorTime;
        for(var i=0;i<samples;i++)
        {
            var before=implementationOnly?GC.GetTotalAllocatedBytes(true):GC.GetAllocatedBytesForCurrentThread();var start=Stopwatch.GetTimestamp();
            sink=operation();times[i]=Stopwatch.GetElapsedTime(start).TotalMilliseconds;
            allocations[i]=(implementationOnly?GC.GetTotalAllocatedBytes(true):GC.GetAllocatedBytesForCurrentThread())-before;
            raw.WriteLine(JsonSerializer.Serialize(new {n,scenario,stage,sample=i,ms=times[i],allocatedBytes=allocations[i]},json));
        }
        var cpuMs=(Process.GetCurrentProcess().TotalProcessorTime-cpu).TotalMilliseconds;
        // CPU block includes JSONL recording overhead; wall times and thread allocation exclude it.
        var heapAfter=GC.GetTotalMemory(false);GC.KeepAlive(sink);
        Array.Sort(times);summary.WriteLine(JsonSerializer.Serialize(new {kind="timing",n,scenario,stage,samples,
            p50Ms=Quantile(.5),p95Ms=Quantile(.95),p99Ms=samples>=200?(double?)Quantile(.99):null,
            meanMs=times.Average(),allocatedBytesMean=allocations.Average(),cpuBlockMs=cpuMs,
            heapBeforeBytes=retainedBefore,heapAfterBytes=heapAfter,workingSetBytes=Environment.WorkingSet,
            allocationScope=implementationOnly?"process all threads including concurrent readers":"current thread"},json));
        double Quantile(double q)=>times[(int)Math.Ceiling(q*samples)-1];
    }
}
// Reproduce the network cap defect at the Core seam without bypassing product guards.
var boundary=Fixture(100,"multi_network");
var direct=boundary.Item2.Select((e,i)=>new LanDeviceObservation(Id(i),"SESSION","OBSERVED",now,now,[e])
    {Identity=new DeviceIdentityPresentation(boundary.Item1.Devices[i].DeviceId,"Synthetic "+i,"","Registered","USER-CONFIRMED","Synthetic fixture")}).ToArray();
var networkBoundary=TopologyProjection.Build(boundary.Item1,direct,new BindingRead(0,[]),now,access:boundary.Item3);
var networksSet=networkBoundary.Networks.Select(x=>x.Id).ToHashSet();
var dangling=networkBoundary.Nodes.Count(x=>x.NetworkId!=null&&!networksSet.Contains(x.NetworkId));
if(dangling!=(implementationOnly?0:37))throw new Exception("Network-cap reproduction changed; inspect expectation");
File.WriteAllText(Path.Combine(output,"boundary-network.json"),JsonSerializer.Serialize(networkBoundary,json));
Console.WriteLine("BOUNDARY_REPRODUCED danglingNetworkReferences="+dangling);
var linksCase=Fixture(126,"star");
var linksObserved=linksCase.Item2.Select((e,i)=>new LanDeviceObservation(Id(i),"SESSION","OBSERVED",now,now,[e])
    {Identity=new DeviceIdentityPresentation(linksCase.Item1.Devices[i].DeviceId,"Synthetic "+i,"","Registered","USER-CONFIRMED","Synthetic fixture"),DnsActivity="OBSERVED"}).ToArray();
var linksBoundary=TopologyProjection.Build(linksCase.Item1,linksObserved,new BindingRead(0,[]),now,
    gateways:linksCase.Item2.Take(8).Select(e=>e.Address).ToArray(),access:linksCase.Item3.Select(e=>e with{ParentId="engine"}).ToArray());
if(linksBoundary.Links.Length!=256 || linksBoundary.OmittedLinks!=4)throw new Exception("Link boundary reproduction changed");
var gatewayCase=Fixture(127,"star");
var gatewayBoundary=TopologyProjection.Build(gatewayCase.Item1,[],new BindingRead(0,[]),now,gateways:["198.19.255.1"]);
if(gatewayBoundary.Nodes.Length!=128 || gatewayBoundary.OmittedNodes!=(implementationOnly?1:0) || gatewayBoundary.Nodes.Any(n=>n.Kind=="Gateway"))throw new Exception("Gateway omission reproduction changed");
File.WriteAllText(Path.Combine(output,"capacity-boundaries.json"),JsonSerializer.Serialize(new{networkDangling=dangling,networkCount=networkBoundary.Networks.Length,
    links=linksBoundary.Links.Length,omittedLinks=linksBoundary.OmittedLinks,gatewayMissing=1,gatewayReportedOmittedNodes=gatewayBoundary.OmittedNodes},json));
if(indexedOnly)
{
    var (p,e,_)=Fixture(10,"star");
    var obs=e.Select((item,i)=>new LanDeviceObservation(Id(i),"SESSION","OBSERVED",now,now,[item])).ToArray();
    var cases=new List<(FullDnsPolicy,LanDeviceObservation[])>
    {
        (p,obs.Concat([obs[0] with{ObservationDeviceId=Id(999)}]).ToArray()),
        (p with{Devices=p.Devices.Add(p.Devices[0] with{DeviceId=Id(999)})},obs),
        (p,[obs[0] with{EvidenceOmitted=1}]),
        (p,[obs[0] with{Evidence=[e[0],e[1]]}]),
        (p,[obs[0] with{Evidence=[e[0] with{Mac="invalid"}]}]),
        (p with{Devices=p.Devices.Select(d=>d with{Metadata=new DeviceMetadata("Alias synthetic","","","")}).ToImmutableArray()},obs),
        (p,[obs[0] with{InfrastructureHostnames=[new(e[0].Address,"synthetic0","198.18.255.1","history.invalid",now,0,now.AddMinutes(1))]}])
    };
    foreach(var item in cases)
        if(JsonSerializer.Serialize(new IndexedIdentity(item.Item1).Apply(item.Item2,now),json)!=JsonSerializer.Serialize(DeviceIdentityProjection.Apply(item.Item2,item.Item1,now),json))throw new Exception("Indexed adversarial compatibility failed");
    File.WriteAllText(Path.Combine(output,"index-compatibility.json"),JsonSerializer.Serialize(new{syntheticCases=60,adversarialCases=cases.Count,pass_=true,cachedByPolicyRevisionRequired=true},json));
}

(FullDnsPolicy,NetworkIdentityEvidence[],AccessTopologyEvidence[]) Fixture(int n,string scenario)
{
    var registrations=Enumerable.Range(0,n).Select(i=>new DeviceRegistration(Id(i+10000),"Synthetic "+i,Mac(i),"benchmark","Synthetic ground truth")
        {Metadata=new DeviceMetadata("Synthetic "+i,"","Laptop","")}).ToImmutableArray();
    var evidence=Enumerable.Range(0,n).Select(i=>new NetworkIdentityEvidence(Address(i),Mac(i),"synthetic-"+i+".invalid","Synthetic fixture",scenario=="expiry"&&i%5==0?now.AddMinutes(-11):now)
        {Interface="synthetic0",NeighborState="REACHABLE",ReadAtUtc=scenario=="expiry"&&i%5==0?now.AddMinutes(-11):now,EvidenceTimeKnown=true}).ToArray();
    var edges=new List<AccessTopologyEvidence>();
    for(var i=0;i<n;i++)
    {
        if(scenario=="isolated"&&i%3!=0)continue;
        var parent=scenario switch {"hierarchy"=>"switch:"+(i/16),"multi_network"=>"engine","cycle_conflict"=>"registered:"+Id((i+1)%n+10000),_=>"hub:0"};
        var network=scenario=="multi_network"?"network:"+i:"network:0";
        edges.Add(new(Id(i),i%2==0?"Ethernet":"Wi-Fi",parent,network,network,"OBSERVED","synthetic","Synthetic access evidence",now,scenario=="expiry"&&i%7==0?now:now.AddMinutes(1)));
        if(scenario=="cycle_conflict"&&i%5==0)edges.Add(edges[^1] with {ParentId="conflict:other"});
    }
    return (new FullDnsPolicy(4,[],registrations,[]),evidence,edges.ToArray());
}
static Guid Id(int i)=>new(i,0,0,new byte[]{0x80,0,0,0,0,0,0,1});
static string Mac(int i)=>$"02:00:00:{(i>>16)&255:X2}:{(i>>8)&255:X2}:{i&255:X2}";
static string Address(int i)=>$"198.18.{i/250}.{i%250+1}";
