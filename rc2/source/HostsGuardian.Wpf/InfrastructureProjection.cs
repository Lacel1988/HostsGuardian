namespace DesignPrototype.Engine;

public sealed partial class EngineProjection
{
    internal const string InfrastructurePath = "/v3/infrastructure";
    private HashSet<string> sharedDnsSources = new(StringComparer.Ordinal);

    private void ProjectInfrastructure()
    {
        var rows = new Dictionary<string, Dictionary<string, string?>>();
        sharedDnsSources.Clear();
        if (Fresh(InfrastructurePath))
        {
            foreach (var source in Json.A(Value(InfrastructurePath), "sharedDnsSources"))
                if (source.ValueKind == System.Text.Json.JsonValueKind.String && source.GetString() is { } address)
                    sharedDnsSources.Add(address);
            foreach (var item in Json.A(Value(InfrastructurePath), "nodes").Take(64))
            {
                var address = Json.S(item, "address");
                if (!System.Net.IPAddress.TryParse(address, out _)) continue;
                var scope = Json.S(item, "interface") ?? "";
                var evidence = Json.A(item, "evidence");
                var caps = Json.A(item, "capabilities");
                var roles = evidence.Select(e => Json.S(e, "role")).OfType<string>().Distinct().Select(RoleLabel);
                var status = caps.Select(c => Json.S(c, "operation") + " · " + CapabilityLabel(Json.S(c, "state")));
                rows[scope + "|" + address] = new()
                {
                    ["Address"] = address,
                    ["Roles"] = string.Join(", ", roles),
                    ["Hardware"] = string.Join(" · ", evidence.Where(e => Json.S(e, "kind") is "Advertised manufacturer" or "Advertised modelName")
                        .Select(e => Json.S(e, "value")).OfType<string>().Distinct()),
                    ["Capabilities"] = string.Join("\n", status),
                    ["LastSuccess"] = DeviceIconPresentation.Seen(caps.Select(c => Json.T(c, "lastSuccessUtc")).Max()?.ToString("O")),
                    ["Details"] = scope + "\n" + string.Join("\n", evidence.Select(e =>
                        $"{Json.S(e, "source")} · {Json.S(e, "value")} · {DeviceIconPresentation.Seen(Json.S(e, "observedAtUtc"))}"))
                };
            }
        }
        Merge(Infrastructure, rows, 64, DateTimeOffset.UtcNow, false);
    }

    private static string RoleLabel(string value) => value switch
    {
        "Gateway" => Loc.Pick("Átjáró", "Gateway"),
        "Router" => Loc.Pick("Útválasztó", "Router"),
        "Wi-Fi access point" => Loc.Pick("Wi-Fi hozzáférési pont", "Wi-Fi access point"),
        "DNS" => "DNS",
        "DHCP" => "DHCP",
        _ => value
    };

    private static string CapabilityLabel(string? value) => value switch
    {
        "Answered" => Loc.Pick("Válasz érkezett", "Answered"),
        "Available to check" => Loc.Pick("Ellenőrizhető", "Available to check"),
        "No usable reply" => Loc.Pick("Nincs használható válasz", "No usable reply"),
        "Advertised" => Loc.Pick("Hirdetett", "Advertised"),
        "Authentication required" => Loc.Pick("Hitelesítés szükséges", "Authentication required"),
        "Ambiguous scope" => Loc.Pick("Többértelmű hálózati út", "Ambiguous network path"),
        _ => Loc.Pick("Nem támogatott", "Unsupported")
    };
}
