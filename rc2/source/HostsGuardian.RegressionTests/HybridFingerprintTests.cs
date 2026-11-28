using System.Diagnostics;
using System.Text.Json;
using HostsGuardian.Core.Models;
using HostsGuardian.Core.Services;

internal static class HybridFingerprintTests
{
    public static void Run(Action<string, Action> test)
    {
        var now = DateTimeOffset.Parse("2026-11-04T12:00:00Z");
        void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
        FingerprintEvidence Role(string address, string role) => new(address, "SSDP", "DeviceRole", role, now);
        test("a silent refresh preserves an advertised hostname and duplicates do not crowd out names", () =>
        {
            var host = new FingerprintEvidence("192.0.2.10", "mDNS", "Hostname", "fixture.local", now) { ExpiresAtUtc = now.AddMinutes(2) };
            var repeated = Role("192.0.2.20", "urn:schemas-upnp-org:device:Printer:1");
            var after = now.AddMinutes(1);
            var rows = FingerprintDiscovery.BeginObservationWindow([host, repeated], after);
            Check(rows.SequenceEqual([host]), "Silent refresh discarded the name, renewed its TTL or retained unrelated classification data");
            for (var i = 0; i < 160; i++) FingerprintDiscovery.RecordObservation(rows, repeated with { ObservedAtUtc = after.AddTicks(i) });
            var secondHost = host with { Address = "192.0.2.11", ObservedAtUtc = after };
            FingerprintDiscovery.RecordObservation(rows, secondHost);
            Check(rows.Count == 3 && rows.Contains(host) && rows.Contains(secondHost), "Duplicates consumed the hostname capacity");
            var store = new LanObservationStore(_ => rows.ToArray());
            var projection = DeviceIdentityProjection.Apply(store.Observe([], after), FullDnsPolicy.Empty, after);
            Check(projection.Count(row => row.Identity?.ObservedHostname == "fixture.local") == 2, "Fresh retained hostnames did not reach the discovery projection");
            FingerprintDiscovery.RecordObservation(rows, host with { Value = "FIXTURE.local", ObservedAtUtc = after, ExpiresAtUtc = after });
            Check(!rows.Contains(host) && rows.Contains(secondHost), "TTL-zero withdrawal hit the wrong hostname or failed to clear the retained record");
            Check(FingerprintDiscovery.BeginObservationWindow(rows, now.AddMinutes(2)).Count == 0, "Expired name survived a refresh");
        });
        test("an uncorroborated hostname is displayed without device type, registration or binding", () =>
        {
            var store = new LanObservationStore(_ => []);
            var policy = FullDnsPolicy.Empty with { Devices = [new(Guid.NewGuid(), "LELALAC.home", "02:00:00:00:00:01", "fixture", "manual")] };
            var evidence = new NetworkIdentityEvidence("192.0.2.1", "", "LELALAC.home", "fixture", now);
            var rows = store.Observe([evidence, evidence with { Address = "192.0.2.2" }], now);
            var names = DeviceIdentityProjection.Apply(rows, policy, now);
            Check(names.Length == 2 && names.All(r => r.Identity is { ObservedHostname: "LELALAC.home", DeviceId: null } &&
                r.Classification?.DeviceType == "Unknown"), "Hostname caused a merge, registration or invented category");
            Check(DeviceIdentityProjection.Apply(rows, policy, now.AddMinutes(5)).All(r => r.Identity?.ObservedHostname == "" &&
                r.Evidence.Single().Hostname == "LELALAC.home"), "Expired hostname was displayed or discarded from diagnostics");
        });
        test("mDNS host address records display names only for the responding address and TTL", () =>
        {
            byte[] Packet(string address, byte ttl, string[] owner)
            {
                var bytes = System.Net.IPAddress.Parse(address).GetAddressBytes();
                using var packet = new MemoryStream();
                packet.Write([0, 0, 128, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
                foreach (var label in owner)
                {
                    packet.WriteByte((byte)label.Length);
                    packet.Write(System.Text.Encoding.ASCII.GetBytes(label));
                }
                packet.Write([0, 0, bytes.Length == 4 ? (byte)1 : (byte)28, 128, 1, 0, 0, 0, ttl, 0, (byte)bytes.Length]);
                packet.Write(bytes);
                return packet.ToArray();
            }
            var address = "192.0.2.10";
            var packet = Packet(address, 2, ["laptop", "local"]);
            var advertised = FingerprintDiscovery.ParseMdns(packet, address, now).Single();
            Check(advertised is { Kind: "Hostname", Value: "laptop.local" } && advertised.ExpiresAtUtc == now.AddSeconds(2), "A record or TTL lost");
            Check(FingerprintDiscovery.ParseMdns(Packet("2001:db8::1", 2, ["host", "local"]), "2001:db8::1", now)
                .Single().Value == "host.local", "AAAA record lost");
            Check(FingerprintDiscovery.ParseMdns(packet, "192.0.2.20", now).Length == 0, "Proxied answer was accepted");
            Check(FingerprintDiscovery.ParseMdns(Packet(address, 2, ["laptop.local"]), address, now).Length == 0, "Literal dot accepted as label separator");
            var goodbye = FingerprintDiscovery.ParseMdns(Packet(address, 0, ["laptop", "local"]), address, now).Single();
            Check(new LanObservationStore(_ => [goodbye]).Observe([], now).Length == 0, "TTL zero created an observation");
            var store = new LanObservationStore(_ => [advertised]);
            var rows = store.Observe([], now);
            var result = DeviceIdentityProjection.Apply(rows, FullDnsPolicy.Empty, now).Single();
            Check(result.Identity is { ObservedHostname: "laptop.local", DeviceId: null } &&
                result.Classification?.DeviceType == "Unknown", "Address record was lost or became identity or category evidence");
            Check(DeviceIdentityProjection.ObservedHostname(result, now.AddSeconds(2)) == "", "Expired address record remained current");
        });
        test("corroborating names preserve aliases and conflicting addresses retain provisional evidence", () =>
        {
            var address = "192.0.2.10";
            var advertised = new FingerprintEvidence(address, "mDNS", "Hostname", "vivo.local", now) { ExpiresAtUtc = now.AddMinutes(1) };
            var network = new NetworkIdentityEvidence(address, "02:00:00:00:00:01", "VIVO.local.", "fixture", now) { Interface = "test" };
            var id = Guid.NewGuid();
            var policy = FullDnsPolicy.Empty with { Devices = [new(id, "TV", network.Mac, "fixture", "manual")] };
            var store = new LanObservationStore(_ => [advertised]);
            var result = DeviceIdentityProjection.Apply(store.Observe([network], now), policy, now).Single();
            Check(result.Identity is { FriendlyName: "TV", ObservedHostname: "VIVO.local" } && result.Identity.DeviceId == id &&
                result.AdvertisedHostnames.Single() == advertised, "Agreed observations or user name were lost");
            var conflict = new LanObservationStore(_ => [advertised]).Observe([network with { Hostname = "other.local" }], now).Single();
            Check(DeviceIdentityProjection.ObservedHostname(conflict, now) == "" && conflict.Evidence.Single().Hostname == "other.local" &&
                conflict.AdvertisedHostnames.Single() == advertised, "Conflicting names were selected or dropped");
            var newMac = network with { Mac = "02:00:00:00:00:02", Hostname = "", ObservedAtUtc = now.AddSeconds(1) };
            var rows = DeviceIdentityProjection.Apply(store.Observe([newMac], now.AddSeconds(1)), policy, now.AddSeconds(1));
            var nameOnly = rows.Single(r => r.AdvertisedHostnames.Length > 0);
            Check(rows.Length == 3 && nameOnly.Identity is { DeviceId: null, ObservedHostname: "vivo.local" } &&
                rows.Single(r => r.Evidence.Any(e => e.Mac == newMac.Mac)).Identity is { DeviceId: null, ObservedHostname: "" },
                "Conflicting IP ownership transferred name history or DeviceId to the new MAC");
            Check(store.Observe([], now.AddSeconds(2)).Any(r => r.ObservationDeviceId == nameOnly.ObservationDeviceId),
                "Repeated reads split the ambiguous address observation");
        });
        test("classifier excludes evidence at the five-minute freshness boundary", () =>
        {
            var evidence = Role("192.0.2.10", "urn:schemas-upnp-org:device:Printer:1");
            var expiry = now.AddMinutes(5);
            var fresh = DeviceClassifier.Classify([evidence], expiry.AddTicks(-1));
            Check(fresh.DeviceType == "Printer" && fresh.EvidenceFreshUntilUtc == expiry,
                "Evidence just inside the freshness window must still vote");
            var atBoundary = DeviceClassifier.Classify([evidence], expiry);
            var afterBoundary = DeviceClassifier.Classify([evidence], expiry.AddTicks(1));
            Check(afterBoundary.DeviceType == "Unknown" && afterBoundary.Evidence.Length == 0,
                "Evidence just outside the freshness window must be excluded");
            Check(atBoundary.DeviceType == "Unknown" && atBoundary.Evidence.Length == 0,
                "Evidence must be excluded at its implicit expiry");
        });
        test("acceptance CamelCase hostname suggestions stay weak and vendor-independent",()=>
        {
            foreach(var name in new[]{"fixture-VivoBook-ASUSLaptop-X512FL-X512FL","fixture-ACMELaptop-123","fixture-UltraLaptop"})
            {
                var c=DeviceClassifier.Classify([new("192.0.2.10","Hostname","Hostname",name,now)],now);
                Check(c.DeviceType=="Laptop" && c.Confidence=="Low","Compound laptop hostname not recognized conservatively");
            }
            Check(DeviceTypes.Assess("",["fixture-ACMEDesktop"]).Type.Id=="Computer","Desktop compound not recognized");
            Check(DeviceTypes.Assess("",["fixture-PlayStation"]).Type.Id=="Console","CamelCase split regressed an existing family hint");
            foreach(var name in new[]{"fixture-laptopish","fixture-ASUS","fixture-X512FL"})
                Check(DeviceTypes.Assess("",[name]).Type.Id=="Unknown","Substring/vendor/model became category");
        });
        test("acceptance current conflict remains Unknown despite historical classification",()=>
        {
            var prior=DeviceClassifier.Classify([Role("192.0.2.10","urn:schemas-upnp-org:device:Printer:1")],now);
            var memory=new ClassificationMemory().Update(Guid.NewGuid(),prior,now);
            var conflict=DeviceClassifier.Classify([Role("192.0.2.10","urn:schemas-upnp-org:device:Printer:1"),new("192.0.2.10","Hostname","Hostname","fixture-phone",now)],now);
            var presented=DeviceTypes.Present("",conflict,[],now,memory);
            Check(presented.Type.Id=="Unknown" && presented.EvidenceState=="CONFLICT","History hid current conflict");
            Check(DeviceTypes.Present("Console",conflict,[],now,memory).Type.Id=="Console","Conflict overwrote confirmation");
        });
        test("hybrid multicast-only responders are visible without registration or DNS proof", () =>
        {
            FingerprintEvidence[] evidence = [Role("192.0.2.10", "urn:schemas-upnp-org:device:Printer:1"),
                Role("192.0.2.11", "urn:schemas-upnp-org:device:MediaRenderer:1")];
            var store = new LanObservationStore(_ => evidence);
            var rows = DeviceIdentityProjection.Apply(store.Observe([], now), FullDnsPolicy.Empty);
            Check(rows.Length == 2, "Multicast-only responders disappeared before API projection");
            Check(rows.All(r => r.Identity?.DeviceId is null && r.Evidence.All(e => e.Mac == "") && r.Coverage == "UNKNOWN"), "Discovery invented identity/coverage");
            Check(rows.Select(r => r.Classification!.DeviceType).Order().SequenceEqual(new[] { "Printer", "Unknown" }), "Generic renderer became a physical category");
            var roundtrip = JsonSerializer.Deserialize<LanDeviceObservation[]>(JsonSerializer.Serialize(rows))!;
            Check(roundtrip.Length == 2 && roundtrip.All(r => r.Identity?.State == "Provisional"), "API DTO lost provisional observations");
            var first = rows.Single(r => r.Classification!.DeviceType == "Printer");
            Check(store.Observe([], now.AddMinutes(1)).Single(r => r.Evidence[0].Address == "192.0.2.10").ObservationDeviceId == first.ObservationDeviceId, "Repeated read split session observation");
            Check(store.Observe([], now.AddMinutes(11)).Length == 0, "Cached multicast observations renewed presence indefinitely");
        });
        test("hybrid neighbour arrival replaces address-only visibility without transferring identity memory", () =>
        {
            var store = new LanObservationStore(_ => [Role("192.0.2.10", "urn:schemas-upnp-org:device:Printer:1")]);
            var provisional = store.Observe([], now).Single();
            var network = new NetworkIdentityEvidence("192.0.2.10", "02:DE:AD:BE:EF:10", "", "fixture", now) { Interface = "fixture" };
            var next = store.Observe([network], now).Single();
            Check(next.ObservationDeviceId != provisional.ObservationDeviceId && next.Evidence.Single().Mac == network.Mac, "IP-only observation merged into MAC identity");
            var changed = store.Observe([network with { Address = "192.0.2.12", ObservedAtUtc = now.AddSeconds(1) }], now.AddSeconds(1));
            Check(changed.Count(r => r.Evidence.Any(e => e.Mac == network.Mac)) == 1, "Same-interface dual-address neighbour split");
        });
        test("hybrid stale invalid and future multicast cannot create devices", () =>
        {
            var role = Role("192.0.2.10", "urn:schemas-upnp-org:device:Printer:1");
            var store = new LanObservationStore(_ => [role with { ObservedAtUtc = now.AddMinutes(-6) },
                role with { Address = "192.0.2.11", ObservedAtUtc = now.AddMinutes(1) }, role with { Address = "127.0.0.1" },
                role with { Address = "224.0.0.251" }, role with { Address = "0.0.0.0" }, role with { Address = "not-an-ip" }]);
            Check(store.Observe([], now).Length == 0, "Invalid discovery endpoint admitted");
        });
        test("hybrid evidence order cannot change freshness or retained inference", () =>
        {
            var old = Role("192.0.2.10", "urn:schemas-upnp-org:device:Printer:1") with { ObservedAtUtc = now.AddMinutes(-4) };
            var recent = old with { ObservedAtUtc = now };
            var first = DeviceClassifier.Classify([old, recent], now);
            var second = DeviceClassifier.Classify([recent, old], now);
            Check(first.Evidence.SequenceEqual(second.Evidence) && first.Evidence.Single().ObservedAtUtc == now, "Deduplication retained first arrival instead of newest evidence");
            var stale = DeviceTypes.Present("", first, [], now.AddMinutes(6));
            Check(stale.Type.Id == "Unknown", "Assessment time revived expired evidence");
        });
        test("hybrid correlated SSDP header and description do not increase confidence", () =>
        {
            var header = Role("192.0.2.10", "urn:schemas-upnp-org:device:Printer:1");
            var c = DeviceClassifier.Classify([header, header with { ObservedAtUtc = now.AddSeconds(-1) }], now);
            Check(c.Confidence == "Medium" && c.Evidence.Length == 1, "Repeated same-provider claim inflated confidence");
            Check(c.RuleVersion==FingerprintRuleProfile.Default.Version && c.RuleIds.SequenceEqual(new[]{"SSDP-PRINT"}) && c.SupportScore==2,"Missing explainable rule support");
        });
        test("hybrid advertised TTL expires classification without deleting visibility or confirmation",()=>
        {
            var packet=System.Text.Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:Printer:1\r\nCACHE-CONTROL: max-age=2\r\n\r\n");
            var parsed=FingerprintDiscovery.ParseSsdp(packet,"192.0.2.10",now).Single();
            Check(parsed.ExpiresAtUtc==now.AddSeconds(2),"SSDP max-age ignored");
            var classification=DeviceClassifier.Classify([parsed],now);
            Check(classification.EvidenceFreshUntilUtc==now.AddSeconds(2) && DeviceClassifier.Classify([parsed],now.AddSeconds(3)).DeviceType=="Unknown","TTL revived by classification time");
            var memory=new ClassificationMemory().Update(Guid.NewGuid(),classification,now)!;
            Check(memory.Classification.EvidenceFreshUntilUtc==now.AddSeconds(2),"History discarded provider lifetime");
            Check(DeviceTypes.Present("",classification,[],now.AddSeconds(3),memory).EvidenceState=="STALE","History claimed fresh after advertised expiry");
            Check(DeviceTypes.Present("Console",classification,[],now.AddSeconds(3),memory).Type.Id=="Console","TTL expired user correction");
            foreach(var bad in new[]{"0","-1","x","2, max-age=3"})
                Check(FingerprintDiscovery.ParseSsdp(System.Text.Encoding.ASCII.GetBytes(System.Text.Encoding.ASCII.GetString(packet).Replace("max-age=2","max-age="+bad)),"192.0.2.10",now).Length==0,"Invalid SSDP lifetime admitted");
        });
        test("hybrid limits classifier work and validates local rule configuration",()=>
        {
            var role=Role("192.0.2.10","urn:schemas-upnp-org:device:Printer:1");
            IEnumerable<FingerprintEvidence> Flood(){for(var i=0;i<129;i++)yield return role;throw new Exception("Classifier consumed unbounded input");}
            Check(DeviceClassifier.Classify(Flood(),now).RuleIds.SequenceEqual(new[]{"BOUND-INPUT"}),"Flood did not abstain");
            var alternate=new FingerprintRuleProfile("fixture-v2",2,3,3,6);
            var result=DeviceClassifier.Classify([role],now,alternate);
            Check(result.RuleVersion==alternate.Version && result.SupportScore==3 && result.Confidence=="Medium","Reviewed profile not applied");
            try{DeviceClassifier.Classify([role],now,new("bad",2,1,1,2));throw new Exception("Invalid profile accepted");}catch(ArgumentException){}
        });
        test("hybrid DNS-SD provider lifetime is retained and bounded",()=>
        {
            var query=FingerprintDiscovery.MdnsQuery();using var packet=new MemoryStream();
            packet.Write(new byte[]{0,0,128,0,0,0,0,1,0,0,0,0});packet.Write(query.AsSpan(12,query.Length-16));
            packet.Write(new byte[]{0,12,0,1,0,0,0,1,0,17,4});packet.Write(System.Text.Encoding.ASCII.GetBytes("_ipp"));
            packet.Write(new byte[]{4,(byte)'_',(byte)'t',(byte)'c',(byte)'p',5,(byte)'l',(byte)'o',(byte)'c',(byte)'a',(byte)'l',0});
            var record=FingerprintDiscovery.ParseMdns(packet.ToArray(),"192.0.2.10",now).Single();
            Check(record.ExpiresAtUtc==now.AddSeconds(1) && DeviceClassifier.Classify([record],now.AddSeconds(2)).DeviceType=="Unknown","mDNS TTL did not expire");
        });
        test("hybrid synthetic metrics are separate from real-network acceptance", () =>
        {
            (FingerprintEvidence[] Evidence, string Expected)[] fixtures = [
                ([Role("192.0.2.10", "urn:schemas-upnp-org:device:Printer:1")], "Printer"),
                ([Role("192.0.2.11", "urn:schemas-upnp-org:device:InternetGatewayDevice:1")], "Network"),
                ([Role("192.0.2.12", "urn:schemas-upnp-org:device:MediaRenderer:1")], "Unknown"),
                ([new("192.0.2.13", "Hostname", "Hostname", "fixture-phone", now)], "Phone"),
                ([], "Unknown"),
                ([Role("192.0.2.14", "urn:schemas-upnp-org:device:Printer:1"), new("192.0.2.14", "Hostname", "Hostname", "fixture-phone", now)], "Unknown")];
            var results = fixtures.Select(f => DeviceClassifier.Classify(f.Evidence, now)).ToArray();
            Check(results.Select(r => r.DeviceType).SequenceEqual(fixtures.Select(f => f.Expected)), "Synthetic classification mismatch");
            var discovery=new LanObservationStore(_=>fixtures.Take(2).SelectMany(f=>f.Evidence).ToArray()).Observe([],now);
            var neighbours=new[]{new NetworkIdentityEvidence("192.0.2.10","02:DE:AD:BE:EF:10","","fixture",now){Interface="fixture"},
                new NetworkIdentityEvidence("192.0.2.11","02:DE:AD:BE:EF:11","","fixture",now){Interface="fixture"}};
            var independent=new LanObservationStore(_=>fixtures.Take(2).SelectMany(f=>f.Evidence).ToArray()).Observe(neighbours,now);
            var dualStack=new LanObservationStore(_=>[]).Observe([neighbours[0],neighbours[0] with {Address="2001:db8::10"}],now);
            Check(discovery.Length==2 && independent.Length==2 && dualStack.Length==1,"Synthetic discovery/identity reference mismatch");
            var timer = Stopwatch.StartNew();
            var cpuBefore=Process.GetCurrentProcess().TotalProcessorTime;
            var before = GC.GetAllocatedBytesForCurrentThread();
            for (var i = 0; i < 1000; i++) foreach (var fixture in fixtures) DeviceClassifier.Classify(fixture.Evidence, now);
            timer.Stop();
            Console.WriteLine(JsonSerializer.Serialize(new { scope = "six synthetic fixtures; not physical-device ground truth", syntheticDiscoveryDetected=discovery.Length,syntheticDiscoveryExpected=2,syntheticMergeErrors=2-independent.Length,syntheticSplitErrors=dualStack.Length-1, classifiedCount = results.Count(r => r.DeviceType != "Unknown"), abstentions = results.Count(r => r.DeviceType == "Unknown"), expectedDecisionMatches = results.Zip(fixtures).Count(p=>p.First.DeviceType==p.Second.Expected), iterations = 6000, elapsedMs = timer.Elapsed.TotalMilliseconds, meanClassificationMs=timer.Elapsed.TotalMilliseconds/6000, cpuMs=(Process.GetCurrentProcess().TotalProcessorTime-cpuBefore).TotalMilliseconds, allocatedBytes = GC.GetAllocatedBytesForCurrentThread() - before, realDiscoveryCoverage = "NOT_MEASURED", realIdentityMergeErrors = "NOT_MEASURED", realIdentitySplitErrors = "NOT_MEASURED" }));
        });
    }
}
