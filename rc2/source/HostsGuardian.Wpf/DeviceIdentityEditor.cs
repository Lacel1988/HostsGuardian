using System.Text.Json;
using System.Text.Json.Nodes;
using System.Windows.Controls;
using DesignPrototype.Engine;
using HostsGuardian.Core.Models;
using HostsGuardian.Core.Services;

namespace DesignPrototype;

/// <summary>Admin proposal only. Retains all unrelated/unknown JSON; never writes bindings.</summary>
public static class DeviceIdentityChange
{
    internal static readonly JsonSerializerOptions Options=new(){PropertyNameCaseInsensitive=true,PropertyNamingPolicy=JsonNamingPolicy.CamelCase};
    public static LanDeviceObservation Observation(JsonElement discovery,Guid observationId,DateTimeOffset now)
    {
        var observations=Json.A(discovery).Select(x=>x.Deserialize<LanDeviceObservation>(Options)??throw new InvalidOperationException("Invalid observation")).ToArray();
        var matches=observations.Where(x=>x.ObservationDeviceId==observationId).ToArray();
        if(matches.Length!=1)throw new InvalidOperationException("Observation changed; refresh required");
        var observation=matches[0];var macs=observation.Evidence.Select(x=>DevicePolicyIdentity.NormalizeMac(x.Mac)).Distinct().ToArray();
        if(observation.Identity?.DeviceId is not null || observation.EvidenceOmitted!=0 || macs.Length!=1 || macs[0]=="" ||
            observation.Evidence.Length==0 || observation.Evidence.Any(x=>x.Confidence!="OBSERVED" || x.ObservedAtUtc>now ||
                now-(x.ReadAtUtc??x.ObservedAtUtc)>TimeSpan.FromSeconds(60) || x.NeighborState.Split('/').Any(s=>s is "FAILED" or "INCOMPLETE")) ||
            observations.Count(o=>o.Evidence.Any(e=>DevicePolicyIdentity.NormalizeMac(e.Mac)==macs[0]))!=1 ||
            observation.Evidence.Any(e=>observations.Any(o=>o.ObservationDeviceId!=observationId&&o.Evidence.Any(other=>other.Address==e.Address))))
            throw new InvalidOperationException("Fresh unique unregistered MAC evidence required; conflicts cannot be linked");
        return observation;
    }
    public static JsonElement Prepare(JsonElement read,Guid id,string expectedOldMac,string newMac,bool physicalCheckConfirmed,DateTimeOffset now)
    {
        if(Json.N(read,"revision") is not >=0 || Json.S(read,"instanceId") is null)throw new InvalidOperationException("Fresh CAS readback required");
        var root=JsonNode.Parse(read.GetRawText())!.AsObject();var policy=root["policy"]?.AsObject()??throw new InvalidOperationException("No policy");
        var typed=policy.Deserialize<FullDnsPolicy>(Options)??throw new InvalidOperationException("Invalid policy");
        var old=typed.Devices.Single(d=>d.DeviceId==id);
        if(DevicePolicyIdentity.NormalizeMac(old.Mac)!=expectedOldMac)throw new InvalidOperationException("Registered MAC changed; review again");
        var updated=IdentityReconciliation.ReplaceMac(typed,id,newMac,physicalCheckConfirmed,now).Devices.Single(d=>d.DeviceId==id);
        var target=policy["devices"]!.AsArray().Single(d=>Guid.TryParse(d?["deviceId"]?.GetValue<string>(),out var value)&&value==id)!;
        target["mac"]=updated.Mac;
        // Append only the retired identifier; never roundtrip the rest of the policy through typed DTOs.
        var history=target["acceptedNetworkIdentities"] as JsonArray;
        if(history is null)target["acceptedNetworkIdentities"]=history=new JsonArray();
        history.Add(JsonSerializer.SerializeToNode(updated.AcceptedNetworkIdentities!.Last(),Options));
        return JsonSerializer.SerializeToElement(new JsonObject{["expectedRevision"]=root["revision"]!.DeepClone(),["expectedInstanceId"]=root["instanceId"]!.DeepClone(),["policy"]=policy.DeepClone()});
    }
}

public sealed partial class PrototypeWindow
{
    bool identitySaveBusy;
    void OpenDeviceIdentity(EngineRow row)
    {
        try
        {
            if(!IsAdmin||!EngineData.Fresh("/v2/policy")||!EngineData.Fresh("/v2/discovery")||!Guid.TryParse(row.Raw("ObservationId"),out var observationId))throw new InvalidOperationException("Admin and fresh data required");
            var observation=DeviceIdentityChange.Observation(EngineData.Value("/v2/discovery")!.Value,observationId,DateTimeOffset.UtcNow);
            var policy=Json.P(EngineData.Value("/v2/policy"),"policy")!.Value.Deserialize<FullDnsPolicy>(DeviceIdentityChange.Options)!;
            var suggestion=IdentityReconciliation.Suggest(policy,observation,DateTimeOffset.UtcNow);
            if(suggestion.State=="CONFLICTED")throw new InvalidOperationException("Conflicting evidence: "+string.Join("; ",suggestion.Conflicts));
            var mac=DevicePolicyIdentity.NormalizeMac(observation.Evidence[0].Mac);
            var choices=policy.Devices.Select(d=>new KeyValuePair<Guid,string>(d.DeviceId,DeviceIdentityProjection.FriendlyName(d)+" Â· "+d.Mac)).ToArray();
            var selector=new ComboBox{ItemsSource=choices,DisplayMemberPath="Value",SelectedValuePath="Key",MinWidth=320};
            if(suggestion.DeviceId is {} suggested)selector.SelectedValue=suggested;
            System.Windows.Automation.AutomationProperties.SetAutomationId(selector,"IdentityTarget");
            var confirmation=new TextBox{MaxLength=32,MinWidth=220};System.Windows.Automation.AutomationProperties.SetAutomationId(confirmation,"IdentityPhysicalMac");
            var physical=new CheckBox{Content=Loc.Pick("A MAC-et a fizikai eszköz beállításaiban ellenőriztem.","I checked the MAC in the physical device settings.")};
            System.Windows.Automation.AutomationProperties.SetAutomationId(physical,"IdentityPhysicalCheck");
            var feedback=Ui.Text("",13,"#FFD58A");
            var save=Ui.Button(Loc.Pick("Ellenőrzött MAC-csere jóváhagyása","Approve checked MAC replacement"),async()=>
            {
                if(identitySaveBusy)return;
                if(selector.SelectedValue is not Guid id || physical.IsChecked!=true || DevicePolicyIdentity.NormalizeMac(confirmation.Text)!=mac){feedback.Text=Loc.Pick("Válassz eszközt, és írd be a fizikai eszköz beállításaiban ellenőrzött új MAC-et.","Select a device and type the new MAC checked in the physical device settings.");return;}
                identitySaveBusy=true;
                try{var old=policy.Devices.Single(d=>d.DeviceId==id);await SaveDeviceIdentity(observationId,id,DevicePolicyIdentity.NormalizeMac(old.Mac),mac,true);CloseModal();BuildPage();}
                catch(Exception ex){feedback.Text=Loc.Pick("A csere élesítése nem igazolt. ","Replacement activation is unconfirmed. ")+ex.Message;}
                finally{identitySaveBusy=false;}
            },"ApproveDeviceIdentity");
            Modal(Loc.Pick("Eszközazonosság ellenőrzése","Review device identity"),Ui.Stack(
                Ui.Text(suggestion.State+": "+string.Join("; ",suggestion.Matches)+"\n"+string.Join("; ",suggestion.Conflicts)),Ui.Text(Loc.Pick("Új megfigyelt MAC: ","New observed MAC: ")+mac),selector,
                Ui.Text(Loc.Pick("A kiválasztott rekord DeviceId-ja, neve, típusa, csoportjai és szabályai megmaradnak. A régi MAC inaktív előzmény lesz. Hasonlóság nem igazolja az azonosságot; ellenőrizd az új MAC-et a fizikai eszköz hálózati beállításaiban, majd írd be alább. Az Admin-jóváhagyás nem kriptográfiai hitelesítés és nem hoz létre bindingot.",
                    "The selected record keeps its DeviceId, name, type, groups and rules. The old MAC becomes inactive history. Similarity does not prove identity; check the new MAC in the physical device network settings and type it below. Admin approval is not cryptographic authentication and creates no binding.")),confirmation,physical,feedback,save));
        }
        catch(Exception ex){Modal(Loc.Pick("Kapcsolás nem lehetséges","Link unavailable"),Ui.Text(ex.Message));}
    }
    internal async Task SaveDeviceIdentity(Guid observationId,Guid deviceId,string oldMac,string newMac,bool physicalCheckConfirmed)
    {
        if(!IsAdmin||EnginePolling is null)throw new InvalidOperationException("Admin and active Engine required");
        var session=userSession!;var epoch=sourceEpoch;
        await EnginePolling.RunExclusiveAsync(async cancellation=>
        {
            void Check(){cancellation.ThrowIfCancellationRequested();if(!IsAdmin||!ReferenceEquals(session,userSession)||epoch!=sourceEpoch)throw new InvalidOperationException("Session changed");}
            Check();var read=await session.Call("/v2/policy")??throw new InvalidOperationException("No policy readback");Check();
            if(Json.S(read,"instanceId")!=EngineData.Instance)throw new InvalidOperationException("Engine changed");
            var discovery=await session.Call("/v2/discovery")??throw new InvalidOperationException("No discovery readback");Check();
            var observation=DeviceIdentityChange.Observation(discovery,observationId,DateTimeOffset.UtcNow);
            if(DevicePolicyIdentity.NormalizeMac(observation.Evidence[0].Mac)!=newMac)throw new InvalidOperationException("Observation MAC changed");
            var request=DeviceIdentityChange.Prepare(read,deviceId,oldMac,newMac,physicalCheckConfirmed,DateTimeOffset.UtcNow);
            Check();var result=await session.Call("/v2/policy/replace",request);Check();
            if(Json.B(result,"ok")!=true)throw new InvalidOperationException("Save not acknowledged");
            var proof=await session.Call("/v2/policy");Check();
            var records=Json.A(Json.P(proof,"policy"),"devices").Where(d=>Guid.TryParse(Json.S(d,"deviceId"),out var id)&&id==deviceId).ToArray();
            if(Json.S(proof,"instanceId")!=Json.S(read,"instanceId")||records.Length!=1||Json.S(records[0],"mac")!=newMac||Json.N(proof,"revision")!=Json.N(result,"revision"))throw new InvalidOperationException("Replacement readback unconfirmed");
        });
        await EnginePolling.PollOnceAsync();
    }
}
