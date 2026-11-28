using System.Windows.Controls;
using DesignPrototype.Engine;
using HostsGuardian.Core.Services;

namespace DesignPrototype;

public sealed partial class PrototypeWindow
{
    private bool infrastructureRefreshing;

    private void EngineInfrastructurePage()
    {
        page.Children.Add(EngineText(InfrastructureSummary));
        var grid = EngineTable(EngineData.Infrastructure,
            ("Cím", "Address", "Address", 145), ("Szerep", "Role", "Roles", 160),
            ("Gyártó és modell", "Manufacturer and model", "Hardware", 165),
            ("Lekérdezés", "Read operation", "Capabilities", 195),
            ("Utolsó válasz", "Last reply", "LastSuccess", 150));
        page.Children.Add(grid);
        var details = new Expander
        {
            Header = Loc.Pick("Haladó diagnosztika", "Advanced diagnostics"),
            Content = EngineText(() => (grid.SelectedItem as EngineRow)?.Raw("Details") ?? "")
        };
        grid.SelectionChanged += (_, _) => RefreshEngineBindings();
        page.Children.Add(details);
        page.Children.Add(Ui.Prose(Loc.Pick(
            "A helyi DNS és az UPnP-leírás lekérése hitelesítőadat nélkül működik, ha az eszköz válaszol. Hitelesítést igénylő adapter itt nem érhető el.",
            "Local DNS and UPnP description reads work without credentials when the device responds. Authenticated adapters are unavailable here."), muted: true));
        if (IsAdmin && userSession is not null)
            page.Children.Add(Ui.Button(Loc.Pick("Helyi felderítés frissítése", "Refresh local discovery"),
                async () =>
                {
                    if (infrastructureRefreshing) return;
                    if (EngineData.Latest?.Get(EngineProjection.InfrastructurePath)?.Error == ReadError.Unsupported) return;
                    infrastructureRefreshing = true;
                    RefreshEngineBindings();
                    try
                    {
                        await userSession.Call("/v2/discovery/refresh", new { });
                        if (EnginePolling is not null) await EnginePolling.PollOnceAsync();
                    }
                    catch (InvalidOperationException)
                    {
                        Message(Loc.Pick("A frissítést az Engine nem igazolta.", "The Engine did not confirm the refresh."));
                    }
                    catch (OperationCanceledException)
                    {
                        Message(Loc.Pick("A frissítés időtúllépés miatt megszakadt.", "The refresh timed out."));
                    }
                    catch (System.Net.Http.HttpRequestException)
                    {
                        Message(Loc.Pick("Megszakadt az Engine-kapcsolat.", "The Engine connection was interrupted."));
                    }
                    finally { infrastructureRefreshing = false; RefreshEngineBindings(); }
                }, "RefreshInfrastructure"));
    }

    private string InfrastructureSummary()
    {
        var path = EngineProjection.InfrastructurePath;
        var read = EngineData.Latest?.Get(path);
        if (read?.Error == ReadError.Unsupported)
            return Loc.Pick("A csatlakoztatott Engine-verzió nem támogatja az infrastruktúra nézetet.",
                "The connected Engine version does not support network infrastructure.");
        if (infrastructureRefreshing) return Loc.Pick("Helyi felderítés folyamatban.", "Local discovery in progress.");
        if (read?.Error is ReadError.Authentication or ReadError.Forbidden)
            return Loc.Pick("Az infrastruktúra megtekintéséhez megfelelő munkamenet szükséges.",
                "An authorized session is required to view infrastructure.");
        if (read?.Error is { } error && error != ReadError.None)
            return Loc.Pick("Infrastruktúra-kapcsolati hiba", "Infrastructure connection error") + " · " + ErrorLabel(error);
        if (!EngineData.Fresh(path))
            return read is null ? Loc.Pick("Az infrastruktúra első beolvasására vár.", "Waiting for the first infrastructure read.") :
                Loc.Pick("Az infrastruktúra-adat elavult.", "Infrastructure data is stale.");
        return Json.S(EngineData.Value(path), "discoveryState") switch
        {
            "Refreshing" => Loc.Pick("Helyi felderítés folyamatban.", "Local discovery in progress."),
            "Not started" => Loc.Pick("A routeres névfelderítés még nem futott.", "Router name discovery has not run yet."),
            "No source" => Loc.Pick("Nincs alkalmas helyi router vagy szomszédadat.", "No eligible local router or neighbor information."),
            "No usable reply" => Loc.Pick("A routertől nem érkezett használható névválasz.", "The router returned no usable name reply."),
            _ => Loc.Pick($"Helyi infrastruktúra-bejegyzések: {EngineData.Infrastructure.Count}",
                $"Local infrastructure entries: {EngineData.Infrastructure.Count}")
        };
    }

    private void OpenDeviceName(EngineRow row)
    {
        var registered = row.Key.StartsWith("registry:", StringComparison.Ordinal);
        var id = row.Raw(registered ? "Id" : "ObservationId");
        if (!IsAdmin || !Guid.TryParse(id, out var target)) return;
        string mac = "";
        if (!registered)
        {
            try
            {
                var observed = DeviceIdentityChange.Observation(EngineData.Value("/v2/discovery") ??
                    throw new InvalidOperationException(), target, DateTimeOffset.UtcNow);
                mac = DevicePolicyIdentity.NormalizeMac(observed.Evidence[0].Mac);
            }
            catch (InvalidOperationException)
            {
                Message(Loc.Pick("A tartós regisztrációhoz friss és egyértelmű MAC-megfigyelés szükséges.",
                    "Persistent registration needs a recent, unambiguous MAC observation."));
                return;
            }
        }
        var input = Input(row.Raw("RegisteredName") ?? "", "DeviceNameInput");
        input.MaxLength = 80;
        var error = Ui.Text("");
        var content = Ui.Stack(Field(Loc.Pick("Eszköznév", "Device name"), input));
        if (!registered) content.Children.Add(Ui.Prose(Loc.Pick("Regisztráció a megfigyelt MAC-címhez", "Registration for observed MAC address") + " · " + mac));
        content.Children.Add(error);
        var saving = false;
        content.Children.Add(Ui.Button(Loc.Pick("Név mentése", "Save name"), async () =>
        {
            if (saving) return;
            saving = true;
            try
            {
                await SaveDeviceName(target, registered, mac, input.Text);
                CloseModal();
                BuildPage();
            }
            catch (Exception)
            {
                error.Text = Loc.Pick("A mentés nem igazolt. Frissítsd az adatokat, majd próbáld újra.",
                    "Save is unconfirmed. Refresh the data and try again.");
            }
            finally { saving = false; }
        }, "SaveDeviceName"));
        Modal(Loc.Pick("Eszköz elnevezése", "Name device"), content);
    }

    internal async Task<Guid> SaveDeviceName(Guid target, bool registered, string mac, string input)
    {
        if (!IsAdmin || userSession is not { } session) throw new InvalidOperationException("Administrator required");
        var name = input.Trim();
        if (name.Length is < 1 or > 80) throw new ArgumentException("Invalid device name");
        var epoch = sourceEpoch;
        var read = await session.Call("/v2/policy");
        var instance = Json.S(read, "instanceId");
        if (instance is null || instance != EngineData.Instance || Json.N(read, "revision") is not { } revision ||
            !ReferenceEquals(userSession, session) || epoch != sourceEpoch) throw new InvalidOperationException("Policy changed");
        var result = await session.Call("/v3/device-name", new { expectedRevision = revision, expectedInstanceId = instance,
            targetKind = registered ? "registration" : "observation", targetId = target, name, expectedMac = mac });
        if (Json.B(result, "ok") != true || !Guid.TryParse(Json.S(result, "deviceId"), out var deviceId) ||
            registered && target != deviceId) throw new InvalidOperationException("No save acknowledgement");
        var proof = await session.Call("/v2/policy");
        var saved = Json.A(Json.P(proof, "policy"), "devices")
            .SingleOrDefault(d => Guid.TryParse(Json.S(d, "deviceId"), out var id) && id == deviceId);
        if (Json.S(proof, "instanceId") != instance || !ReferenceEquals(userSession, session) || epoch != sourceEpoch ||
            (Json.S(Json.P(saved, "metadata"), "alias") ?? Json.S(saved, "name")) != name ||
            !registered && Json.S(saved, "mac") != mac) throw new InvalidOperationException("Save readback did not match");
        if (EnginePolling is not null) await EnginePolling.PollOnceAsync();
        return deviceId;
    }
}
