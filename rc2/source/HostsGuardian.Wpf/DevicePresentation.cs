using System.Text.Json;
using System.Collections.Immutable;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using HostsGuardian.Core.Models;
using HostsGuardian.Core.Services;

namespace DesignPrototype.Engine;

public sealed partial class EngineProjection
{
    ClassificationReadModel classificationReadModel = new();
    long bindingCacheVersion = -1;
    FullDnsPolicy? bindingPolicy;
    BindingRead? bindingRead;
    static readonly JsonSerializerOptions DeviceJson = new() { PropertyNameCaseInsensitive = true, MaxDepth = 32 };

    void ProjectCategory(Dictionary<string,string?> fields, JsonElement? device, DateTimeOffset now, bool currentDiscovery = true)
    {
        LanDeviceObservation? observation = null;
        try
        {
            if (device is {} json)
            {
                observation = json.Deserialize<LanDeviceObservation>(DeviceJson);
                if (observation?.ObservationDeviceId == Guid.Empty) observation = null;
                fields["ObservationId"] = observation?.ObservationDeviceId.ToString();
                if (observation?.Classification is {} c && !ValidClassification(c)) observation = observation with { Classification = null };
                if (observation?.LastReliableClassification is {} retained &&
                    (!ValidClassification(retained.Classification) || retained.Provenance is null)) observation = observation with { LastReliableClassification = null };
                if (observation is not null) observation = classificationReadModel.Apply(observation, now);
            }
            else if(Guid.TryParse(fields.GetValueOrDefault("ObservationId"),out var observationId))
                observation=classificationReadModel.Apply(new(observationId,"SESSION / PROVISIONAL","UNKNOWN",now,now,[]) {
                    Classification=new("Unknown","Unknown","INFERRED","No current evidence",now,[]) },now);
        }
        catch (JsonException) { observation = null; }
        var (observedName, historical) = currentDiscovery && observation is not null
            ? DeviceIdentityProjection.Hostname(observation, now) : ("", false);
        fields["ObservedHostname"] = observedName.Length > 0 ? observedName : null;
        fields["HostnameHistorical"] = historical ? "true" : null;
        fields["Name"] = fields.GetValueOrDefault("RegisteredName") ?? fields["ObservedHostname"] ??
            Loc.Pick("Ismeretlen eszköz", "Unknown device");
        var automatic = DeviceTypes.Present("", observation?.Classification, [], now, observation?.LastReliableClassification);
        fields["AutomaticCategoryId"] = automatic.Type.Id;
        fields["AutomaticCategory"] = DeviceIconPresentation.Label(automatic.Type) +
            (automatic.EvidenceState=="STALE" ? Loc.Pick(" · elavult"," · stale") :
             automatic.EvidenceState=="CONFLICT" ? Loc.Pick(" · ellentmondó bizonyíték"," · conflicting evidence") : "");
        var assessment = DeviceTypes.Present(fields.GetValueOrDefault("ConfirmedType"), observation?.Classification, [], now, observation?.LastReliableClassification);
        fields["CategoryId"] = assessment.Type.Id;
        fields["IconPath"] = assessment.Type.IconPath;
        fields["Category"] = DeviceIconPresentation.Label(assessment.Type);
        fields["CategorySource"] = assessment.Source == "USER-CONFIRMED" ? Loc.Pick("Megerősített", "Confirmed") :
            assessment.Source == "INFERRED" ? Loc.Pick("Javasolt", "Suggested") : Loc.Pick("Ismeretlen", "Unknown");
        fields["CategoryState"] = assessment.EvidenceState;
        fields["Recognition"] = assessment.Source=="USER-CONFIRMED" ? Loc.Pick("Megerősített","Confirmed") :
            assessment.EvidenceState=="CONFLICT" ? Loc.Pick("Ellentmondó bizonyíték","Conflicting evidence") :
            assessment.EvidenceState=="STALE" ? Loc.Pick("Elavult megfigyelés","Stale observation") : fields["CategorySource"];
        fields["RecognitionDisplay"] = historical && fields.GetValueOrDefault("RegisteredName") is null
            ? Loc.Pick("Korábban megfigyelt név", "Previously observed name") :
            assessment.Source == "USER-CONFIRMED" || assessment.Type.Id != "Unknown" || assessment.EvidenceState is "CONFLICT" or "STALE"
            ? fields["Recognition"]
            : observedName.Length > 0 ? Loc.Pick("Megfigyelt név", "Observed hostname") : "";
        fields["CategoryEvidence"] = assessment.Provenance + "\n" + assessment.Confidence + " · " + assessment.EvidenceState +
            (observation?.Classification is {} classified ? "\n" + classified.RuleVersion + ": " + string.Join(", ", classified.RuleIds ?? []) : "");
    }

    static bool ValidClassification(DeviceClassification? c) => c is not null && c.Source=="INFERRED" &&
        DeviceTypes.Find(c.DeviceType) is not null && c.Confidence is "Unknown" or "Low" or "Medium" or "High" &&
        c.RuleVersion is {Length:<=64} && !c.RuleVersion.Any(char.IsControl) && c.RuleIds is {Length:<=32} &&
        c.RuleIds.All(r=>r is {Length:<=64} && !r.Any(char.IsControl)) && c.Reason is { Length: <=256 } &&
        !c.Reason.Any(char.IsControl) && c.Evidence is { Length: <=32 } && c.Evidence.All(e => e is not null &&
        e.Address is not null && e.Provider is not null && e.Kind is not null && e.Value is { Length: <=256 } && !e.Value.Any(char.IsControl));

    public void RefreshDeviceCategories(DateTimeOffset? clock = null)
    {
        var now = clock ?? DateTimeOffset.UtcNow;
        var observations = Json.A(Value("/v2/discovery")).GroupBy(d=>
            Json.S(Json.P(d,"identity"),"deviceId") is {} id ? "registry:" + id : "observation:" + Json.S(d,"observationDeviceId"))
            .ToDictionary(g=>g.Key,g=>g.First(),StringComparer.Ordinal);
        var discoveryFresh = Fresh("/v2/discovery", now);
        foreach (var row in Devices)
        {
            var device = observations.GetValueOrDefault(row.Key);
            var fields = new Dictionary<string,string?> { ["ConfirmedType"] = row.Raw("ConfirmedType"), ["ObservationId"] = row.Raw("ObservationId"),
                ["RegisteredName"] = row.Raw("RegisteredName") };
            ProjectCategory(fields, device.ValueKind == JsonValueKind.Object ? device : null, now, discoveryFresh && row.Present);
            fields["SeenDisplay"]=DeviceIconPresentation.Seen(row.Raw("Seen"));
            fields["Binding"] = BindingPresentation(row.Key,row.Raw("Id"),now);
            row.Update(fields);
        }
    }

    string BindingPresentation(string key, string? id, DateTimeOffset now)
    {
        if (!key.StartsWith("registry:", StringComparison.Ordinal) || !Guid.TryParse(id, out var deviceId))
            return Loc.Pick("Nincs igazolt binding", "No validated binding");
        if (!Fresh("/v2/policy",now) || !Fresh("/v2/bindings",now)) return Loc.Pick("Nem elérhető", "Unavailable");
        try
        {
            // Parse once per accepted response, never once per row/timer tick.
            if(bindingCacheVersion!=Accepted)
            {
                bindingCacheVersion=Accepted;bindingPolicy=null;bindingRead=null;
                bindingPolicy=FullDnsPolicy.Empty with { Devices = Json.A(Json.P(Value("/v2/policy"),"policy"),"devices")
                    .Select(d => d.Deserialize<DeviceRegistration>(DeviceJson)!).ToImmutableArray() };
                bindingRead=Value("/v2/bindings")?.Deserialize<BindingRead>(DeviceJson);
            }
            var policy=bindingPolicy;var bindings=bindingRead;
            if (policy is null || policy.Devices.IsDefault || policy.Devices.Any(d => d is null) ||
                bindings is null || bindings.Observations.IsDefault || bindings.Observations.Any(b => b is null)) return "Unknown";
            var assessment = DeviceEnforcementReadiness.Assess(deviceId, policy, bindings, LastGood["/v2/bindings"].ReceivedAt, now);
            if (assessment.Address is { } address && Fresh(InfrastructurePath, now) && sharedDnsSources.Contains(address))
                return Loc.Pick("Megosztott DNS-forrás · globális policy", "Shared DNS source · global policy");
            var state = assessment.State;
            return state == "Verified" ? Loc.Pick("Friss Engine-binding; hálózati hatás nem igazolt", "Fresh Engine binding; network effect unverified") :
                Loc.Pick("Binding nem igazolt: ", "Binding unverified: ") + state;
        }
        catch (JsonException) { return "Unknown"; }
    }
}

public static class DeviceIconPresentation
{
    public static string Seen(string? value)=>DateTimeOffset.TryParse(value,System.Globalization.CultureInfo.InvariantCulture,
        System.Globalization.DateTimeStyles.RoundtripKind,out var time) ? time.ToLocalTime().ToString(Loc.English?"yyyy-MM-dd HH:mm":"yyyy.MM.dd. HH:mm") : "";
    public static string Label(DeviceTypeDefinition type) => Loc.English ? type.Label : type.Id switch {
        "Phone" => "Telefon", "Tablet" => "Táblagép", "Laptop" => "Laptop", "Computer" => "Számítógép",
        "TV" => "Televízió", "Streaming" => "Médialejátszó", "Console" => "Játékkonzol", "Speaker" => "Hangszóró",
        "Printer" => "Nyomtató", "Network" => "Hálózati eszköz", "Server" => "Szerver / NAS", "IoT" => "Okoseszköz", _ => "Ismeretlen" };

    public static DataGridTemplateColumn Column()
    {
        var panel = new FrameworkElementFactory(typeof(StackPanel));
        panel.SetValue(StackPanel.OrientationProperty, Orientation.Horizontal);
        var icon = new FrameworkElementFactory(typeof(System.Windows.Shapes.Path));
        icon.SetBinding(System.Windows.Shapes.Path.DataProperty, new Binding("[IconPath]"));
        icon.SetResourceReference(System.Windows.Shapes.Path.StrokeProperty, "CF2F6FC");
        icon.SetValue(System.Windows.Shapes.Path.StrokeThicknessProperty, 1.6);
        icon.SetValue(System.Windows.Shapes.Path.StretchProperty, Stretch.Uniform);
        icon.SetValue(FrameworkElement.WidthProperty, 20d); icon.SetValue(FrameworkElement.HeightProperty, 20d);
        icon.SetValue(FrameworkElement.MarginProperty, new Thickness(0,0,8,0)); panel.AppendChild(icon);
        var label = new FrameworkElementFactory(typeof(TextBlock));
        label.SetBinding(TextBlock.TextProperty, new Binding("[Category]"));
        label.SetBinding(FrameworkElement.ToolTipProperty, new Binding("[CategorySource]"));
        label.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center); panel.AppendChild(label);
        return new() { Header = Loc.Pick("Kategória", "Category"), MinWidth = 175, Width = 175,
            CellTemplate = new DataTemplate { VisualTree = panel } };
    }
}
