using System.Collections.Immutable;
using System.IO;
using System.Text.Json;
using System.Text.Json.Nodes;
using DesignPrototype.Engine;
using HostsGuardian.Core.Models;
using HostsGuardian.Core.Services;
namespace DesignPrototype;
internal static class BindingIdentityChecks
{
    public static void Run(string output)
    {
        Directory.CreateDirectory(output);var checks=new List<object>();
        void Check(string name,bool pass){checks.Add(new{name,pass});File.WriteAllText(Path.Combine(output,"checks.json"),JsonSerializer.Serialize(checks,new JsonSerializerOptions{WriteIndented=true}));if(!pass)throw new Exception(name);}
        void Reject(string name,Action action){try{action();Check(name,false);}catch(Exception ex) when(ex is InvalidOperationException or ArgumentException){Check(name,true);}}
        Loc.English=true;var now=DateTimeOffset.UtcNow;var id=Guid.NewGuid();var oid=Guid.NewGuid();
        var policy=FullDnsPolicy.Empty with{SchemaVersion=4,Program=PolicyProgram.Empty,Devices=[new(id,"fixture-name","02:11:22:33:44:55","fixture","Admin"){Metadata=new("fixture-name","","Printer","")}],Overrides=[new(id,"example.test",DeviceDomainRuleState.Block)]};
        var observation=new LanDeviceObservation(oid,"SESSION / PROVISIONAL","OBSERVED",now,now,[new("192.0.2.10","02:11:22:33:44:66","fixture-name","fixture",now){ReadAtUtc=now,Interface="fixture",NeighborState="REACHABLE"}]);
        var options=DeviceIdentityChange.Options;var emptyBindings=new{generation=0,observations=Array.Empty<object>()};
        var projection=new EngineProjection();
        EngineSnapshot Snapshot(long seq,LanDeviceObservation[] observations,bool policyOk=true,object? bindings=null,string instance="fixture")
        {
            var bodies=new Dictionary<string,object>{["/dns/status"]=new{instanceId=instance,policyRevision=1,runtimeState="Running"},["/v2/policy"]=new{instanceId=instance,revision=1,policy},["/v2/discovery"]=observations,["/v2/bindings"]=bindings??emptyBindings};
            return new(seq,now,bodies.ToDictionary(p=>p.Key,p=>new EndpointRead(p.Key,p.Key=="/v2/policy"&&!policyOk?null:JsonSerializer.SerializeToElement(p.Value,options),now,null,p.Key=="/v2/policy"&&!policyOk?ReadError.Timeout:ReadError.None,p.Key=="/v2/policy"&&!policyOk?DataState.Unavailable:DataState.Fresh)));
        }
        projection.Apply(Snapshot(1,[observation]));var registered=projection.Devices.Single(r=>r.Key=="registry:"+id);var provisional=projection.Devices.Single(r=>r.Key=="observation:"+oid);
        Check("Passive APIs already in polling allowlist",EngineReader.Paths.Contains("/v2/discovery")&&EngineReader.Paths.Contains("/v2/bindings")&&!EngineReader.Paths.Any(p=>p.Contains("refresh")));
        registered.Update(new Dictionary<string,string?>{["EditorDraft"]="unsaved"});int changes=0;registered.PropertyChanged+=(_,_)=>changes++;
        projection.Apply(Snapshot(2,[observation]));Check("Unchanged data preserves row and pending editor state",ReferenceEquals(registered,projection.Devices.Single(r=>r.Key=="registry:"+id))&&registered.Raw("EditorDraft")=="unsaved");
        Check("Unchanged data emits no registered property notification",changes==0);
        projection.Apply(Snapshot(3,[],false));Check("Registry retained when policy unavailable and observation absent",projection.Devices.Contains(registered));
        projection.Apply(Snapshot(4,[]));Check("Fresh registry remains visible without network evidence",projection.Devices.Single(r=>r.Key=="registry:"+id).Raw("Name")=="fixture-name");
        var restarted=new EngineProjection();restarted.Apply(Snapshot(1,[]));Check("Restart rebuilds single registry row from persistent policy",restarted.Devices.Count==1&&restarted.Devices[0].Key=="registry:"+id);
        Check("Deterministic similarity is suggestion only",IdentityReconciliation.Suggest(policy,observation,now).State=="SUGGESTED"&&observation.Identity?.DeviceId==null);
        var read=JsonSerializer.SerializeToElement(new{revision=1,instanceId="fixture",policy},options);var node=JsonNode.Parse(read.GetRawText())!;node["policy"]!["futureField"]=new JsonObject{["retained"]=true};
        var request=DeviceIdentityChange.Prepare(JsonSerializer.SerializeToElement(node),id,"02:11:22:33:44:55","02:11:22:33:44:66",true,now);
        var changed=JsonNode.Parse(request.GetRawText())!["policy"]!;var before=JsonNode.Parse(node["policy"]!.ToJsonString())!;
        var target=changed["devices"]!.AsArray().Single()!;Check("Replacement keeps GUID and schema4",target["deviceId"]!.GetValue<Guid>()==id&&changed["schemaVersion"]!.GetValue<int>()==4);
        Check("Replacement retains unknown JSON",changed["futureField"]!["retained"]!.GetValue<bool>());
        target["mac"]=before["devices"]![0]!["mac"]!.DeepClone();target.AsObject().Remove("acceptedNetworkIdentities");
        Check("Replacement preserves metadata rules and every unrelated field",JsonNode.DeepEquals(changed,before));
        Reject("Unconfirmed physical identity rejected",()=>DeviceIdentityChange.Prepare(read,id,"02:11:22:33:44:55","02:11:22:33:44:66",false,now));
        Reject("Changed current MAC requires review again",()=>DeviceIdentityChange.Prepare(read,id,"02:00:00:00:00:01","02:11:22:33:44:66",true,now));
        var noSessionWindow=new PrototypeWindow(false){AutoStartup=false,SkipLogin=false};
        Reject("Missing or expired Admin session cannot replace identity",()=>noSessionWindow.SaveDeviceIdentity(oid,id,"02:11:22:33:44:55","02:11:22:33:44:66",true).GetAwaiter().GetResult());
        var discovery=JsonSerializer.SerializeToElement(new[]{observation},options);Check("Fresh unique provisional evidence eligible for Admin review",DeviceIdentityChange.Observation(discovery,oid,now).ObservationDeviceId==oid);
        Reject("Expired observation cannot be linked",()=>DeviceIdentityChange.Observation(discovery,oid,now.AddSeconds(61)));
        Reject("Duplicate MAC observation cannot be linked",()=>DeviceIdentityChange.Observation(JsonSerializer.SerializeToElement(new[]{observation,observation with{ObservationDeviceId=Guid.NewGuid()}},options),oid,now));
        Reject("Conflicting address cannot be linked",()=>DeviceIdentityChange.Observation(JsonSerializer.SerializeToElement(new[]{observation,observation with{ObservationDeviceId=Guid.NewGuid(),Evidence=[observation.Evidence[0] with{Mac="02:AA:BB:CC:DD:EE"}]}},options),oid,now));
        Reject("Already associated observation cannot be relinked",()=>DeviceIdentityChange.Observation(JsonSerializer.SerializeToElement(new[]{observation with{Identity=new(id,"fixture-name","fixture-name","Registered","OBSERVED","fixture")}},options),oid,now));
        registered.Update(new Dictionary<string,string?>{["Binding"]="obsolete presentation"});
        var bindingOnly=Snapshot(5,[],false);var reads=bindingOnly.Reads.ToDictionary(p=>p.Key,p=>p.Value);
        reads["/v2/discovery"]=new("/v2/discovery",null,now,null,ReadError.Timeout,DataState.Unavailable);
        projection.Apply(bindingOnly with{Reads=reads});
        Check("Binding-only readback clears obsolete claim while policy and discovery unavailable",registered.Raw("Binding")=="Unavailable"&&projection.Devices.Contains(registered));
        projection.Apply(Snapshot(6,[observation]));projection.Apply(Snapshot(7,[],instance:"restart"));Check("Engine restart discards old provisional scope and restores inventory",projection.Devices.Count==1&&projection.Devices[0].Key=="registry:"+id);
        policy=policy with{Devices=Enumerable.Range(0,520).Select(i=>new DeviceRegistration(Guid.NewGuid(),"registry-"+i,null,"fixture","Admin")).ToImmutableArray(),Overrides=[]};
        var large=new EngineProjection();large.Apply(Snapshot(1,[]));
        Check("Observation cap never evicts persisted registry above 512 records",large.Devices.Count==520&&large.Devices.All(r=>r.Key.StartsWith("registry:")));
    }
}
