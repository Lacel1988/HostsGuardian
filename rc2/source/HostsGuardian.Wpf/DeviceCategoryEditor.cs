using System.Text.Json;
using System.Text.Json.Nodes;
using System.Windows.Controls;
using DesignPrototype.Engine;
using HostsGuardian.Core.Models;
using HostsGuardian.Core.Services;

namespace DesignPrototype;

public static class DeviceCategoryChange
{
    // Reuse the existing Admin/CAS full-read API, preserving every other JSON field.
    // This constructs only a metadata edit; no registration, address or rule creation.
    public static JsonElement Prepare(JsonElement read, Guid id, string type)
    {
        if(id==Guid.Empty || (type!="" && DeviceTypes.Find(type) is null) || Json.N(read,"revision") is not >=0 || Json.S(read,"instanceId") is null)
            throw new InvalidOperationException("Fresh registered record required");
        var root=JsonNode.Parse(read.GetRawText())!.AsObject();
        var policy=root["policy"]?.AsObject() ?? throw new InvalidOperationException("Missing policy readback");
        if(policy["schemaVersion"]?.GetValue<int>() is not (3 or 4))throw new InvalidOperationException("Category metadata requires schema 3 or 4; no automatic migration");
        var matches=policy["devices"]!.AsArray().Where(d=>Guid.TryParse(d?["deviceId"]?.GetValue<string>(),out var value)&&value==id).ToArray();
        if(matches.Length!=1)throw new InvalidOperationException("Unique registered record required");
        var target=matches[0]!.AsObject();
        var options=new JsonSerializerOptions { PropertyNamingPolicy=JsonNamingPolicy.CamelCase,PropertyNameCaseInsensitive=true };
        var registration=target.Deserialize<DeviceRegistration>(options) ?? throw new InvalidOperationException("Invalid registration");
        var confirmed=DeviceIdentityProjection.ConfirmType(registration,type);
        if(target["metadata"] is null)target["metadata"]=JsonSerializer.SerializeToNode(confirmed.Metadata,options);
        else target["metadata"]!["type"]=confirmed.Metadata!.Type;
        return JsonSerializer.SerializeToElement(new JsonObject { ["expectedRevision"]=root["revision"]!.DeepClone(),
            ["expectedInstanceId"]=root["instanceId"]!.DeepClone(),["policy"]=policy.DeepClone() });
    }
}

public sealed partial class PrototypeWindow
{
    bool categorySaveBusy;
    void ShowDeviceDetails(EngineRow row)
    {
        var observationId=row.Raw("ObservationId");
        var observation=Json.A(EngineData.Value("/v2/discovery")).FirstOrDefault(d=>
            observationId is not null && observationId==Json.S(d,"observationDeviceId"));
        var hasObservation=observation.ValueKind==JsonValueKind.Object;
        var evidence=Json.A(hasObservation?observation:null,"evidence");
        var addresses=(row.Raw("Address")??"").Split(',',StringSplitOptions.TrimEntries|StringSplitOptions.RemoveEmptyEntries)
            .Select(s=>System.Net.IPAddress.TryParse(s,out var address)?address:null).Where(a=>a!=null).ToArray();
        var primary=addresses.FirstOrDefault(a=>a!.AddressFamily==System.Net.Sockets.AddressFamily.InterNetwork)??addresses.FirstOrDefault();
        var confirmed=!string.IsNullOrWhiteSpace(row.Raw("ConfirmedType")) && DeviceTypes.Find(row.Raw("ConfirmedType")) is not null;
        var stale=row.Raw("CategoryState")=="STALE" || !row.Present || hasObservation&&!EngineData.Fresh("/v2/discovery");
        var recognition=confirmed?Loc.Pick("Megerősített","Confirmed"):stale?Loc.Pick("Elavult","Stale"):row.Raw("Recognition");
        var explanation=confirmed?Loc.Pick("A kategóriát felhasználó erősítette meg. Ez nem igazolja a fizikai eszközazonosságot.","A user confirmed the category. This does not verify physical device identity."):
            row.Raw("CategoryState")=="CONFLICT"?Loc.Pick("A megfigyelési bizonyítékok eltérő kategóriákra utalnak. Megbízható javaslat ezért nem adható.","The observations suggest conflicting categories. A reliable suggestion cannot be made."):
            stale?Loc.Pick("A korábbi megfigyelés vagy a felismerés bizonyítéka már nem friss. Az eszköz jelenlegi állapota nem igazolt.","The earlier observation or recognition evidence is no longer fresh. The device's current state is unverified."):
            row.Raw("CategoryId") is null or "Unknown"?Loc.Pick("Nincs elegendő megfigyelési adat az eszköztípus megbízható felismeréséhez.","There is not enough observation data to reliably recognize the device type."):
            Loc.Pick("A kategória a rendelkezésre álló megfigyelések alapján javasolt; felhasználó még nem erősítette meg.","The category is suggested from available observations; a user has not confirmed it.");
        var name=Ui.Text(string.IsNullOrWhiteSpace(row.Raw("Name"))?Loc.Pick("Ismeretlen eszköz","Unknown device"):row["Name"],21,bold:true);
        name.TextWrapping=System.Windows.TextWrapping.Wrap;name.ToolTip=name.Text;
        var type=DeviceTypes.Find(row.Raw("CategoryId"))??DeviceTypes.Find("Unknown")!;
        var icon=new System.Windows.Shapes.Path { Data=System.Windows.Media.Geometry.Parse(type.IconPath),Width=28,Height=28,
            Stretch=System.Windows.Media.Stretch.Uniform,StrokeThickness=1.6,Margin=new System.Windows.Thickness(0,0,10,0) };
        icon.SetResourceReference(System.Windows.Shapes.Path.StrokeProperty,"CF2F6FC");
        var identity=new StackPanel { Orientation=Orientation.Horizontal,Margin=new System.Windows.Thickness(0,0,0,10) };
        if (type.Id != "Unknown") identity.Children.Add(icon);
        var categoryText=Ui.Stack(Ui.Text(row["Category"],17,bold:true));
        if(!string.IsNullOrEmpty(recognition) && recognition!=row["Category"]) categoryText.Children.Add(Ui.Text(recognition,14));
        identity.Children.Add(categoryText);
        var networkState=stale?Loc.Pick("Elavult megfigyelés; friss jelenlét nem igazolt.","Stale observation; current presence is unverified."):
            hasObservation?Loc.Pick("Megfigyelési adat elérhető; az online állapot nem igazolt.","Observation data is available; online status is unverified."):
            Loc.Pick("Nincs aktuális megfigyelési adat.","No current observation data.");
        var basic=Ui.Stack(name);
        if (row.Raw("ObservedHostname") is {Length:>0} observedName)
        {
            var label = row.Raw("HostnameHistorical") == "true"
                ? Loc.Pick("Korábbi router DNS-megfigyelés", "Previous router DNS observation")
                : Json.A(hasObservation ? observation : null, "infrastructureHostnames")
                .Any(e => string.Equals(Json.S(e, "hostname"), observedName, StringComparison.OrdinalIgnoreCase))
                ? Loc.Pick("Router DNS-válasza", "Router DNS reply") : Loc.Pick("Megfigyelt név", "Observed hostname");
            basic.Children.Add(Ui.Prose(observedName == name.Text ? label : label + " · " + observedName, muted:true));
        }
        basic.Children.Add(identity);
        if (confirmed && row.Raw("AutomaticCategory") is {} automatic)
            basic.Children.Add(Ui.Prose(Loc.Pick("Automatikus javaslat: ","Automatic suggestion: ")+automatic,muted:true));
        if (primary is not null)
            basic.Children.Add(Ui.Text((primary.AddressFamily==System.Net.Sockets.AddressFamily.InterNetworkV6?"IPv6: ":"IPv4: ")+primary));
        var seen=DeviceIconPresentation.Seen(row.Raw("Seen"));
        if (seen.Length > 0) basic.Children.Add(Ui.Text(Loc.Pick("Utoljára megfigyelve: ","Last observed: ")+seen));
        basic.Children.Add(Ui.Text(networkState));
        if (row.Key.StartsWith("registry:", StringComparison.Ordinal))
            basic.Children.Add(Ui.Prose(Loc.Pick("Regisztrált eszköz", "Registered device") + " · " + row["Binding"], muted: true));
        if (IsAdmin)
            basic.Children.Add(Ui.Button(Loc.Pick("Eszköz elnevezése", "Name device"), () => OpenDeviceName(row), "NameDevice"));
        if (identity.Children.Count > 0) basic.Children.Add(Ui.Text(explanation));
        basic.Children.Add(Ui.Button(Loc.Pick("Kategória megerősítése / módosítása","Confirm / change category"),()=>OpenDeviceCategory(row),"EditDeviceCategory"));
        if(row.Key.StartsWith("observation:",StringComparison.Ordinal)&&IsAdmin)basic.Children.Add(Ui.Button(Loc.Pick("Kapcsolás meglévő eszközhöz","Link to existing device"),()=>OpenDeviceIdentity(row),"LinkDeviceIdentity"));
        System.Windows.Automation.AutomationProperties.SetAutomationId(basic,"DeviceDetailsBasic");
        var raw=new TextBox { Text=hasObservation?JsonSerializer.Serialize(observation,new JsonSerializerOptions { WriteIndented=true }):Loc.Pick("Nincs aktuális megfigyelés.","No current observation."),
            IsReadOnly=true,FontFamily=new System.Windows.Media.FontFamily("Consolas"),FontSize=12,
            TextWrapping=System.Windows.TextWrapping.NoWrap,MaxHeight=240,VerticalScrollBarVisibility=ScrollBarVisibility.Auto,HorizontalScrollBarVisibility=ScrollBarVisibility.Auto };
        System.Windows.Automation.AutomationProperties.SetAutomationId(raw,"DeviceDetailsJson");
        JsonElement? classification=hasObservation?Json.P(observation,"classification")??Json.P(Json.P(observation,"lastReliableClassification"),"classification"):null;
        if(classification is not {ValueKind:JsonValueKind.Object})classification=null;
        var unavailable=Loc.Pick("Nem elérhető","Unavailable");
        var diagnostics=Ui.Stack(Ui.Text(Loc.Pick("Azonosítók és hálózat","Identifiers and network"),16,bold:true),
            Ui.Text("Observation/session: "+(observationId??Loc.Pick("Nem ismert","Unknown"))+"\nRow ID: "+row["Id"]+"\nDeviceId: "+(row.Key.StartsWith("registry:",StringComparison.Ordinal)?row["Id"]:Loc.Pick("Nincs hozzárendelve","Unassigned"))+"\nMAC evidence: "+
                (string.Join(", ",evidence.Select(e=>Json.S(e,"mac")).Where(m=>m!=null).Distinct()) is {Length:>0} macs?macs:Loc.Pick("Nem ismert","Unknown"))+"\nIPv4/IPv6: "+(row.Raw("Address")??Loc.Pick("Nem ismert","Unknown"))),
            Ui.Text(Loc.Pick("Bizonyíték és felismerés","Evidence and recognition"),16,bold:true),Ui.Text(row["Source"]+"\n"+row["CategoryEvidence"]+
                "\nRule profile: "+(Json.S(classification,"ruleVersion")??(classification is null?unavailable:"legacy-v1"))+
                "\nConfidence/support: "+(Json.S(classification,"confidence")??unavailable)+" / "+(Json.N(classification,"supportScore")?.ToString()??unavailable)+
                "\nEvidence freshness: "+row["CategoryState"]+"\nEvidence expiry (UTC): "+(Json.S(classification,"evidenceFreshUntilUtc")??unavailable)),
            Ui.Text(Loc.Pick("Identitás és binding","Identity and binding"),16,bold:true),Ui.Text(row["Identity"]+"\n"+row["Binding"]+"\n"+row["Presence"]),
            Ui.Text(Loc.Pick("Nyers megfigyelési adatok (TTL és időpontok, ha elérhetők)","Raw observation data (TTL and timestamps when available)"),16,bold:true),raw);
        var advanced=new Expander { Header=Ui.Text(Loc.Pick("Haladó diagnosztika","Advanced diagnostics"),16,bold:true),IsExpanded=false,
            Content=diagnostics,Margin=new System.Windows.Thickness(0,14,0,0) };
        advanced.SetResourceReference(Expander.ForegroundProperty,"CF2F6FC");
        System.Windows.Automation.AutomationProperties.SetAutomationId(advanced,"DeviceDetailsAdvanced");
        Modal(Loc.Pick("Eszköz részletei","Device details"),Ui.Stack(basic,advanced));
    }

    void OpenDeviceCategory(EngineRow row)
    {
        if(!row.Key.StartsWith("registry:",StringComparison.Ordinal)||!Guid.TryParse(row.Raw("Id"),out var id)||!IsAdmin||!EngineData.Fresh("/v2/policy"))
        {
            Modal(Loc.Pick("Kategória megerősítése","Confirm category"),Ui.Text(Loc.Pick(
                "Tartós megerősítéshez meglévő, egyértelműen regisztrált eszköz, friss Engine-adat és Admin jogosultság szükséges. Ez a megfigyelés itt nem regisztrálható automatikusan.",
                "Persistent confirmation requires an existing unique registration, fresh Engine data and Admin access. This observation cannot be registered automatically here.")));
            return;
        }
        if(Json.N(Json.P(EngineData.Value("/v2/policy"),"policy"),"schemaVersion") is not (3 or 4))
        {
            Modal(Loc.Pick("Kategória megerősítése","Confirm category"),Ui.Text(Loc.Pick("Az Engine régi adatformátuma nem tárol kategóriát. Automatikus migráció nem történik.","The Engine's legacy data format cannot store categories. No automatic migration is performed.")));
            return;
        }
        var choices=new[] { new KeyValuePair<string,string>("",Loc.Pick("Automatikus kategorizálás","Automatic classification")) }
            .Concat(DeviceTypes.All.Select(t=>new KeyValuePair<string,string>(t.Id,DeviceIconPresentation.Label(t)))).ToArray();
        var selected=DeviceTypes.Find(row.Raw("ConfirmedType"))?.Id ?? "";
        var selector=new ComboBox { ItemsSource=choices,DisplayMemberPath="Value",SelectedValuePath="Key",SelectedValue=selected,MinWidth=200 };
        System.Windows.Automation.AutomationProperties.SetAutomationId(selector,"DeviceCategoryChoice");
        var feedback=Ui.Text("",13,"#FFD58A");
        var save=Ui.Button(Loc.Pick("Kategória mentése","Save category"),async()=>
        {
            if(categorySaveBusy)return;
            categorySaveBusy=true;
            try { await SaveDeviceCategory(row.Key,Convert.ToString(selector.SelectedValue)!);CloseModal();BuildPage(); }
            catch(Exception) { feedback.Text=Loc.Pick("A mentés nem igazolt. Frissítsd az adatokat és ellenőrizd az Admin jogosultságot.","Save is unconfirmed. Refresh data and check Admin access."); }
            finally {categorySaveBusy=false;}
        },"SaveDeviceCategory");
        Modal(Loc.Pick("Eszközkategória","Device category"),Ui.Stack(Ui.Text(row["Name"]),
            Ui.Text(Loc.Pick("Csak a regisztrált eszköz kategóriája változik. Ez nem igazol hálózati identitást.","Only this registered device's category changes. This does not verify network identity.")),selector,feedback,save));
    }

    internal async Task SaveDeviceCategory(string key,string type)
    {
        if(!IsAdmin || !key.StartsWith("registry:",StringComparison.Ordinal) || !Guid.TryParse(key[9..],out var id))
            throw new InvalidOperationException("Admin and registration required");
        var session=userSession!;var epoch=sourceEpoch;
        var read=await session.Call("/v2/policy") ?? throw new InvalidOperationException("No readback");
        if(Json.S(read,"instanceId")!=EngineData.Instance || !IsAdmin || !ReferenceEquals(session,userSession) || epoch!=sourceEpoch)
            throw new InvalidOperationException("Session or Engine changed");
        var request=DeviceCategoryChange.Prepare(read,id,type);
        var result=await session.Call("/v2/policy/replace",request);
        if(Json.B(result,"ok")!=true)throw new InvalidOperationException("Save not acknowledged");
        var proof=await session.Call("/v2/policy");
        var records=Json.A(Json.P(proof,"policy"),"devices").Where(d=>Guid.TryParse(Json.S(d,"deviceId"),out var value)&&value==id).ToArray();
        if(Json.S(proof,"instanceId")!=Json.S(read,"instanceId") || records.Length!=1 || (Json.P(Json.P(records[0],"metadata"),"type") is not {ValueKind:JsonValueKind.String} savedType || savedType.GetString()!=(type==""?"":DeviceTypes.Find(type)?.Id)))
            throw new InvalidOperationException("Save readback not confirmed");
        if(EnginePolling is not null)await EnginePolling.PollOnceAsync();
    }
}
