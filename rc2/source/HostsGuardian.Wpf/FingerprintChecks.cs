using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using DesignPrototype.Engine;
using HostsGuardian.Core.Models;
using HostsGuardian.Core.Services;

namespace DesignPrototype;

internal static class FingerprintChecks
{
    public static void Run(string output)
    {
        Directory.CreateDirectory(output);
        var checks = new List<object>();
        void Check(string name, bool pass)
        {
            checks.Add(new { name, pass });
            File.WriteAllText(Path.Combine(output,"checks.json"),JsonSerializer.Serialize(checks,new JsonSerializerOptions { WriteIndented = true }));
            if(!pass) throw new Exception(name);
        }
        var now=DateTimeOffset.UtcNow;
        var id=Guid.NewGuid();var observationId=Guid.NewGuid();
        var evidence=new FingerprintEvidence("192.0.2.10","mDNS","Service","_ipp._tcp.local",now);
        var classified=DeviceClassifier.Classify([evidence],now);
        var observation=new LanDeviceObservation(observationId,"SESSION / PROVISIONAL","OBSERVED",now,now,
            [new("192.0.2.10","","","fixture",now)]) { Classification=classified };
        var options=new JsonSerializerOptions { PropertyNamingPolicy=JsonNamingPolicy.CamelCase };
        var projection=new EngineProjection();
        EngineSnapshot Snapshot(long sequence, LanDeviceObservation[] observations, string confirmed="", bool registered=false, object? bindings=null, string instance="fixture")
        {
            var policy=FullDnsPolicy.Empty with { Devices=registered ? [new(id,"Fixture printer","02:DE:AD:BE:EF:10","fixture","User") { Metadata=new("Fixture printer","",confirmed,"") }] : [] };
            var bodies=new Dictionary<string,object> { ["/dns/status"]=new { instanceId=instance,policyRevision=1,runtimeState="Running" },
                ["/v2/policy"]=new { instanceId=instance,revision=1,policy }, ["/v2/discovery"]=observations,
                ["/v2/bindings"]=bindings??new { generation=0,observations=Array.Empty<object>() } };
            return new(sequence,now,bodies.ToDictionary(p=>p.Key,p=>new EndpointRead(p.Key,JsonSerializer.SerializeToElement(p.Value,options),now,null,ReadError.None,DataState.Fresh)));
        }
        Loc.English=true;
        projection.Apply(Snapshot(1,[observation]));
        var row=projection.Devices.Single();
        Check("Unknown identity remains visible with suggested Printer and no validated binding",row.Raw("CategoryId")=="Printer"&&row.Raw("CategorySource")=="Suggested"&&row.Raw("Binding")!.Contains("No validated"));
        Check("Shared icon path and rule explanation survive JSON readback",row.Raw("IconPath")==DeviceTypes.Find("Printer")!.IconPath&&row.Raw("CategoryEvidence")!.Contains("MDNS-PRINT"));
        var before=row;
        projection.Apply(Snapshot(2,[observation with { Classification=new("Unknown","Unknown","INFERRED","No current evidence",now,[]) }]));
        Check("Refresh retains row reference and reliable inference",ReferenceEquals(before,projection.Devices.Single())&&row.Raw("CategoryId")=="Printer");
        projection.RefreshDeviceCategories(now.AddMinutes(6));
        Check("Evidence expiry is explicitly stale while historical icon remains",row.Raw("CategoryId")=="Printer"&&row.Raw("CategoryState")=="STALE");
        var associated=observation with { Identity=new(id,"Fixture printer","","Registered","USER-CONFIRMED","fixture") };
        projection.Apply(Snapshot(3,[associated],"Unknown",true));
        var registeredRow=projection.Devices.Single(r=>r.Key=="registry:"+id);
        Check("Explicit confirmed Unknown overrides Printer inference",registeredRow.Raw("CategoryId")=="Unknown"&&registeredRow.Raw("CategorySource")=="Confirmed"&&registeredRow.Raw("RecognitionDisplay")=="Confirmed");
        projection.Apply(Snapshot(4,[associated],"Console",true));
        Check("User correction selects shared Console icon without mutating inference",registeredRow.Raw("CategoryId")=="Console"&&registeredRow.Raw("AutomaticCategoryId")=="Printer"&&classified.DeviceType=="Printer");
        var conflictBinding=new { generation=1,observations=new[] { new { address="192.0.2.10",networkScope=(string?)null,deviceId=id,provenance="fixture",observedAtUtc=now.AddMinutes(1),expiresAtUtc=now.AddMinutes(2),validated=true,macEvidence="02:DE:AD:BE:EF:10",@interface="fixture" } } };
        projection.Apply(Snapshot(5,[associated],"Console",true,conflictBinding));
        Check("Future or excessive TTL binding is not presented as fresh",!registeredRow["Binding"].StartsWith("Fresh Engine binding"));
        var validBinding=new { generation=2,observations=new[] {new { address="192.0.2.10",networkScope=(string?)null,deviceId=id,provenance="fixture",observedAtUtc=now,expiresAtUtc=now.AddSeconds(30),validated=true,macEvidence="02:DE:AD:BE:EF:10",@interface="fixture" }} };
        projection.Apply(Snapshot(6,[associated],"Console",true,validBinding));
        Check("Shared readiness presents a complete fresh binding without claiming network effect",registeredRow["Binding"].StartsWith("Fresh Engine binding")&&registeredRow["Binding"].Contains("unverified"));
        projection.RefreshDeviceCategories(now.AddSeconds(16));
        Check("Presentation expires binding read proof without extra network polling",!registeredRow["Binding"].StartsWith("Fresh Engine binding"));
        var unknownId=Guid.NewGuid();
        var generic=observation with { ObservationDeviceId=unknownId,Classification=DeviceClassifier.Classify([],now) };
        projection.Apply(Snapshot(7,[generic]));
        Check("A different observation never inherits inference from matching IP",projection.Devices.Single(r=>r.Key=="observation:"+unknownId).Raw("CategoryId")=="Unknown");
        projection.Apply(Snapshot(8,[generic],instance:"new-instance"));
        Check("Engine instance change clears retained observation scope",projection.Devices.Count==1&&projection.Devices.Single().Raw("CategoryId")=="Unknown");
        foreach(var english in new[]{false,true})
        {
            Loc.English=english;
            projection.Apply(Snapshot(english?10:9,[observation],instance:"new-instance"));
            var rendered=projection.Devices.Single(r=>r.Key=="observation:"+observationId);
            var column=DeviceIconPresentation.Column();
            column.CellTemplate.Seal();
            var content=(FrameworkElement)column.CellTemplate.LoadContent();content.DataContext=rendered;
            var card=new Border { Width=400,Height=60,Background=Ui.Brush("#142238"),Padding=new Thickness(12),Child=content };
            card.Measure(new Size(400,60));card.Arrange(new Rect(0,0,400,60));card.UpdateLayout();
            Dispatcher.CurrentDispatcher.Invoke(()=>{},DispatcherPriority.DataBind);
            var panel=(StackPanel)content;var path=(System.Windows.Shapes.Path)panel.Children[0];var label=(TextBlock)panel.Children[1];
            Check("Actual WPF icon and localized label bind: "+(english?"EN":"HU"),path.Data is not null&&!path.Data.IsEmpty()&&label.Text==(english?"Printer":"Nyomtató"));
            foreach(var light in new[]{false,true})
            {
                Theme.Apply(light);Dispatcher.CurrentDispatcher.Invoke(()=>{},DispatcherPriority.DataBind);
                // Theme changes rebuild the real page. A detached template has no
                // Window resource invalidation, so instantiate as that page does.
                var themed=(StackPanel)column.CellTemplate.LoadContent();themed.DataContext=rendered;
                themed.Measure(new Size(400,60));themed.Arrange(new Rect(0,0,400,60));themed.UpdateLayout();
                var themedPath=(System.Windows.Shapes.Path)themed.Children[0];
                Check("Icon uses theme-aware text contrast "+english+light,((SolidColorBrush)themedPath.Stroke).Color==((SolidColorBrush)Application.Current.FindResource("CF2F6FC")).Color);
            }
            Theme.Apply(false);
            var image=new RenderTargetBitmap(400,60,96,96,PixelFormats.Pbgra32);image.Render(card);
            var encoder=new PngBitmapEncoder();encoder.Frames.Add(BitmapFrame.Create(image));using var file=File.Create(Path.Combine(output,english?"category-en.png":"category-hu.png"));encoder.Save(file);
        }
        projection.Apply(Snapshot(11,[],instance:"new-instance"));projection.RefreshDeviceCategories();
        Check("Temporarily absent observation retains its supported category with stale evidence",projection.Devices.Single(r=>r.Key=="observation:"+observationId).Raw("CategoryId")=="Printer"&&projection.Devices.Single(r=>r.Key=="observation:"+observationId).Raw("CategoryState")=="STALE");
        Check("Stale observation is a visible recognition state",projection.Devices.Single(r=>r.Key=="observation:"+observationId)["Recognition"]=="Stale observation");
        var named=associated with {Identity=associated.Identity! with {FriendlyName="Older alias"}};
        projection.Apply(Snapshot(12,[named],"Console",true,instance:"new-instance"));
        Check("Fresh registered alias takes priority over discovery name",projection.Devices.Single(r=>r.Key=="registry:"+id)["Name"]=="Fixture printer");
        var read=JsonSerializer.SerializeToElement(new { revision=7,instanceId="fixture",policy=FullDnsPolicy.Empty with {SchemaVersion=4,Devices=[new(id,"Registered",null,"fixture","User"),new(Guid.NewGuid(),"Other",null,"fixture","User")],GlobalBlockedDomains=["keep.invalid"]}},options);
        var edit=DeviceCategoryChange.Prepare(read,id,"Laptop");
        var beforePolicy=System.Text.Json.Nodes.JsonNode.Parse(read.GetProperty("policy").GetRawText())!;
        var afterPolicy=System.Text.Json.Nodes.JsonNode.Parse(edit.GetProperty("policy").GetRawText())!;
        afterPolicy["devices"]![0]!.AsObject().Remove("metadata");
        Check("Category edit preserves all unrelated JSON, registrations and DNS rules",System.Text.Json.Nodes.JsonNode.DeepEquals(beforePolicy,afterPolicy)&&edit.GetProperty("expectedRevision").GetInt64()==7);
        try {DeviceCategoryChange.Prepare(read,Guid.NewGuid(),"Laptop");throw new Exception("Unknown registration accepted");}catch(InvalidOperationException e)when(e.Message!="Unknown registration accepted"){}
        Check("Provisional observations cannot create persistent category records",true);
        var legacy=JsonSerializer.SerializeToElement(new {revision=0,instanceId="fixture",policy=FullDnsPolicy.Empty with {Devices=[new(id,"Registered",null,"fixture","User")]}},options);
        try {DeviceCategoryChange.Prepare(legacy,id,"Laptop");throw new Exception("Legacy format migrated implicitly");}catch(InvalidOperationException){}
        Check("Legacy schema category write requires explicit migration outside this feature",true);
        var longName=new string('x',180)+"-Laptop";
        var manyAddresses=observation with {ObservationDeviceId=Guid.NewGuid(),Identity=null,Classification=DeviceClassifier.Classify([],now),
            Evidence=Enumerable.Range(1,8).Select(i=>new NetworkIdentityEvidence("2001:db8::"+i,"",longName,"fixture",now)).ToArray()};
        projection.Apply(Snapshot(13,[manyAddresses],instance:"new-instance"));
        var longRow=projection.Devices.Single(r=>r.Key=="observation:"+manyAddresses.ObservationDeviceId);
        Check("Long observed hostname and multiple IPv6 addresses survive presentation",longRow["Name"]==longName&&longRow["Address"].Split(',').Length==8);
        Check("Last observation is localized rather than a raw ISO timestamp",!longRow["SeenDisplay"].Contains('T')&&longRow["SeenDisplay"]!="Unknown");
        var conflicting=observation with {ObservationDeviceId=Guid.NewGuid(),Classification=new("Unknown","Unknown","INFERRED","Conflicting claims",now,[]) {ConflictingEvidence=true}};
        projection.Apply(Snapshot(14,[conflicting],instance:"new-instance"));
        var conflictRow=projection.Devices.Single(r=>r.Key=="observation:"+conflicting.ObservationDeviceId);
        Check("Conflicting evidence has a distinct status without a fabricated category",conflictRow["CategoryId"]=="Unknown"&&conflictRow["Recognition"]=="Conflicting evidence");
        var hostname = new FingerprintEvidence("192.0.2.10", "mDNS", "Hostname", "fixture.local", now)
            { ExpiresAtUtc = now.AddSeconds(10) };
        var hostnameOnly = generic with { AdvertisedHostnames = [hostname] };
        projection.Apply(Snapshot(15, [hostnameOnly], instance:"new-instance"));
        var hostnameRow = projection.Devices.Single(r=>r.Key=="observation:"+unknownId);
        Check("An advertised hostname is visible without an inferred category or binding",
            hostnameRow["Name"]=="fixture.local" && hostnameRow["CategoryId"]=="Unknown" &&
            hostnameRow["RecognitionDisplay"]=="Observed hostname" && hostnameRow["Binding"].Contains("No validated"));
        projection.RefreshDeviceCategories(now.AddSeconds(10));
        Check("Hostname expires without a successful poll while the address remains",
            hostnameRow["Name"]=="Unknown device" && hostnameRow.Raw("ObservedHostname") is null && hostnameRow["Address"]=="192.0.2.10");
        projection.Apply(Snapshot(16, [hostnameOnly with { Identity=associated.Identity }], registered:true, instance:"new-instance"));
        var aliased = projection.Devices.Single(r=>r.Key=="registry:"+id);
        Check("A registered name takes priority and the network hostname stays available",
            aliased["Name"]=="Fixture printer" && aliased["ObservedHostname"]=="fixture.local");
        var resetRead=JsonSerializer.SerializeToElement(new {revision=8,instanceId="fixture",policy=edit.GetProperty("policy")},options);
        var reset=DeviceCategoryChange.Prepare(resetRead,id,"");
        Check("Automatic category reset clears only user type and preserves CAS",
            reset.GetProperty("policy").GetProperty("devices")[0].GetProperty("metadata").GetProperty("type").GetString()=="" &&
            reset.GetProperty("expectedRevision").GetInt64()==8);
        var lifecycle=new EngineProjection();
        lifecycle.Apply(Snapshot(1,[observation]));
        lifecycle.Apply(Snapshot(2,[associated],"Streaming",true));
        Check("Same observation promoted to registration has one presentation row",
            lifecycle.Devices.Count==1 && lifecycle.Devices.Single().Key=="registry:"+id &&
            lifecycle.Devices.Single()["ObservationId"]==observationId.ToString());
        lifecycle.Apply(Snapshot(3,[associated],registered:true));
        Check("Automatic reset reveals preserved inference after refresh",
            lifecycle.Devices.Single()["CategoryId"]=="Printer" && lifecycle.Devices.Single()["CategorySource"]=="Suggested");
        var distinct=observation with {ObservationDeviceId=Guid.NewGuid()};
        lifecycle.Apply(Snapshot(4,[associated,distinct],registered:true));
        var retainedRow=lifecycle.Devices.Single(r=>r.Key=="observation:"+distinct.ObservationDeviceId);
        lifecycle.Apply(Snapshot(5,[associated],registered:true));
        Check("Distinct missing observation remains retained despite matching address",
            lifecycle.Devices.Count==2 && !retainedRow.Present && retainedRow["Presence"].Contains("retained"));
        retainedRow.LastReceived=DateTimeOffset.UtcNow.AddMinutes(-9);
        lifecycle.Apply(Snapshot(6,[associated],registered:true));
        Check("Absent observation retained within ten minutes",lifecycle.Devices.Contains(retainedRow));
        retainedRow.LastReceived=DateTimeOffset.UtcNow.AddMinutes(-11);
        lifecycle.Apply(Snapshot(7,[associated],registered:true));
        Check("Absent observation expires after ten minutes without losing registration",
            lifecycle.Devices.Count==1 && lifecycle.Devices.Single().Key=="registry:"+id);
        // No main window, connection configuration, credential read, or network call.
    }
}
