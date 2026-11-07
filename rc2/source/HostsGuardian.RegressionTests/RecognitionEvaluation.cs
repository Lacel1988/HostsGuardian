using System.Diagnostics;
using System.Text;
using System.Text.Json;
using HostsGuardian.Core.Models;
using HostsGuardian.Core.Services;

internal static class RecognitionEvaluation
{
    internal static readonly DateTimeOffset Clock=DateTimeOffset.Parse("2026-11-04T12:00:00Z");
    internal sealed record Case(string Id,string Actual,string Expected,FingerprintEvidence[] Evidence);
    internal static byte[] Ptr(string owner,string target,uint ttl=60,int dnsClass=1)
    {
        using var stream=new MemoryStream();stream.Write(new byte[]{0,0,128,0,0,0,0,1,0,0,0,0});
        void Name(Stream output,string name){foreach(var label in name.Split('.')){var bytes=Encoding.UTF8.GetBytes(label);output.WriteByte((byte)bytes.Length);output.Write(bytes);}output.WriteByte(0);}
        Name(stream,owner);using var data=new MemoryStream();Name(data,target);
        stream.Write(new byte[]{0,12,(byte)(dnsClass>>8),(byte)dnsClass,(byte)(ttl>>24),(byte)(ttl>>16),(byte)(ttl>>8),(byte)ttl,(byte)(data.Length>>8),(byte)data.Length});
        stream.Write(data.ToArray());return stream.ToArray();
    }
    internal static Case[] Cases()
    {
        FingerprintEvidence E(string provider,string kind,string value)=>new("192.0.2.10",provider,kind,value,Clock);
        FingerprintEvidence Role(string role)=>E("SSDP","DeviceRole","urn:schemas-upnp-org:device:"+role);
        return [
            new("laptop-neighbour-only","Laptop","Unknown",[E("Neighbour/OUI","MAC scope","Locally administered; vendor unavailable")]),
            new("laptop-generic-workstation","Laptop","Unknown",[E("mDNS","Service","_workstation._tcp.local")]),
            new("laptop-name","Laptop","Laptop",[E("Hostname","Hostname","fixture-ACMELaptop-123")]),
            new("desktop-name","Computer","Computer",[E("Hostname","Hostname","fixture-desktop")]),
            new("tv-renderer-name","TV","TV",[Role("MediaRenderer:1"),E("SSDP","Advertised friendlyName","fixture-tv")]),
            new("streaming-renderer-name","Streaming","Streaming",[Role("MediaRenderer:1"),E("SSDP","Advertised friendlyName","fixture-settop")]),
            new("console-name","Console","Console",[E("Hostname","Hostname","fixture-PlayStation")]),
            new("printer-service-instance","Printer","Printer",FingerprintDiscovery.ParseMdns(Ptr("_ipp._tcp.local","Office._ipp._tcp.local"),"192.0.2.10",Clock)),
            new("gateway-v2","Network","Network",[Role("InternetGatewayDevice:2")]),
            new("access-point","Network","Network",[Role("WLANAccessPointDevice:1")]),
            new("printer-role","Printer","Printer",[Role("Printer:1")]),
            new("private-phone-no-name","Phone","Unknown",[E("Neighbour/OUI","MAC scope","Locally administered; vendor unavailable")]),
            new("tablet-name","Tablet","Tablet",[E("Hostname","Hostname","fixture-tablet")]),
            new("expired-printer","Printer","Unknown",[Role("Printer:1") with {ExpiresAtUtc=Clock.AddSeconds(-1)}]),
            new("conflicting-printer-phone","Printer","Unknown",[Role("Printer:1"),E("Hostname","Hostname","fixture-phone")]),
            new("generic-renderer","Unknown","Unknown",[Role("MediaRenderer:1")]),
            new("tv-vendor-only","TV","Unknown",[E("SSDP","Advertised manufacturer","Fixture vendor")]),
            new("unsupported-role-version","Unknown","Unknown",[Role("InternetGatewayDevice:999")]),
            new("empty","Unknown","Unknown",[]),
            // A print-server PC can make the very same printer-role claim as a printer.
            // Keep this known limitation visible in physical-category precision.
            new("pc-print-server-advertisement","Computer","Printer",FingerprintDiscovery.ParseMdns(Ptr("_services._dns-sd._udp.local","_ipp._tcp.local"),"192.0.2.10",Clock))
        ];
    }
    internal static void Run()
    {
        var cases=Cases();var predictions=cases.Select(c=>DeviceClassifier.Classify(c.Evidence,Clock)).ToArray();
        var categories=DeviceTypes.All.Where(t=>t.Id!="Unknown").Select(t=>new {
            category=t.Id,tp=cases.Zip(predictions).Count(p=>p.First.Actual==t.Id&&p.Second.DeviceType==t.Id),
            predicted=predictions.Count(p=>p.DeviceType==t.Id),actual=cases.Count(c=>c.Actual==t.Id)}).ToArray();
        for(var i=0;i<100;i++)foreach(var c in cases)DeviceClassifier.Classify(c.Evidence,Clock);
        var cpu=Process.GetCurrentProcess().TotalProcessorTime;var allocation=GC.GetAllocatedBytesForCurrentThread();var timer=Stopwatch.StartNew();
        for(var i=0;i<300;i++)foreach(var c in cases)DeviceClassifier.Classify(c.Evidence,Clock);
        timer.Stop();var bytes=GC.GetAllocatedBytesForCurrentThread()-allocation;using var process=Process.GetCurrentProcess();
        Console.WriteLine(JsonSerializer.Serialize(new {
            dataset="synthetic-recognition-v3-20; not real LAN or calibrated accuracy",ruleVersion=FingerprintRuleProfile.Default.Version,count=cases.Length,
            expectedDecisions=cases.Zip(predictions).Count(p=>p.First.Expected==p.Second.DeviceType),
            physicalLabelMatches=cases.Zip(predictions).Count(p=>p.First.Actual==p.Second.DeviceType),
            unknown=predictions.Count(p=>p.DeviceType=="Unknown"),
            highConfidencePredictions=predictions.Count(p=>p.Confidence=="High"),
            wrongHighConfidence=cases.Zip(predictions).Count(p=>p.Second.Confidence=="High"&&p.First.Actual!=p.Second.DeviceType),
            perCategory=categories.Select(c=>new {c.category,c.tp,c.predicted,c.actual,precision=c.predicted==0?(double?)null:(double)c.tp/c.predicted,recall=c.actual==0?(double?)null:(double)c.tp/c.actual}),
            performance=new {iterations=300*cases.Length,elapsedMs=timer.Elapsed.TotalMilliseconds,meanMs=timer.Elapsed.TotalMilliseconds/(300*cases.Length),cpuMs=(process.TotalProcessorTime-cpu).TotalMilliseconds,allocatedBytes=bytes,processWorkingSetBytes=process.WorkingSet64,vram="NOT USED; no ML/GPU inference"},
            cases=cases.Zip(predictions).Select(p=>new {p.First.Id,p.First.Actual,p.First.Expected,predicted=p.Second.DeviceType,p.Second.Confidence,p.Second.RuleIds})
        }));
    }
    internal static void Tests(Action<string,Action> test)
    {
        test("v3 standard DNS-SD service instance PTR survives parser and discovery DTO",()=>{
            var evidence=FingerprintDiscovery.ParseMdns(Ptr("_ipp._tcp.local","Office._ipp._tcp.local"),"192.0.2.10",Clock);
            if(evidence.Length!=1||evidence[0].Value!="_ipp._tcp.local")throw new Exception("Normal DNS-SD PTR role lost");
            var rows=new LanObservationStore(_=>evidence).Observe([],Clock);
            var read=JsonSerializer.Deserialize<LanDeviceObservation[]>(JsonSerializer.Serialize(rows))!.Single();
            if(read.Classification?.DeviceType!="Printer"||read.Identity?.DeviceId!=null)throw new Exception("Provisional classification readback failed");
        });
        test("v3 labeled recognition contract retains abstentions and explicit role suggestions",()=>{
            foreach(var c in Cases())if(DeviceClassifier.Classify(c.Evidence,Clock).DeviceType!=c.Expected)throw new Exception("Mismatch: "+c.Id);
        });
        test("v3 DNS-SD class suffix lifetime and provider boundaries",()=>{
            foreach(var packet in new[]{Ptr("_ipp._tcp.local","Office._http._tcp.local"),Ptr("_ipp._tcp.local","_ipp._tcp.local"),Ptr("_ipp._tcp.local","Office._ipp._tcp.local",0),Ptr("_ipp._tcp.local","Office._ipp._tcp.local",60,3)})
                if(FingerprintDiscovery.ParseMdns(packet,"192.0.2.10",Clock).Length!=0)throw new Exception("Invalid PTR admitted");
            var old=FingerprintDiscovery.ParseMdns(Ptr("_ipp._tcp.local","Office._ipp._tcp.local",1),"192.0.2.10",Clock);
            if(DeviceClassifier.Classify(old,Clock.AddSeconds(2)).DeviceType!="Unknown")throw new Exception("PTR TTL ignored");
            var same=FingerprintDiscovery.ParseMdns(Ptr("_ipp._tcp.local","Office._ipp._tcp.local"),"192.0.2.10",Clock)
                .Concat(FingerprintDiscovery.ParseMdns(Ptr("_services._dns-sd._udp.local","_ipp._tcp.local"),"192.0.2.10",Clock));
            if(DeviceClassifier.Classify(same,Clock).Confidence!="Medium")throw new Exception("Same-provider evidence inflated confidence");
        });
    }
}
