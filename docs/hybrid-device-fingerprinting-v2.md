# Hybrid Device Fingerprinting v2.0 — fejlesztői átadás

## Hatókör és baseline

2026-11-04. Branch: `codex/hybrid-fingerprinting-v2`, alapcommit:
`769556d2e9a183da272e4f3a114eafe37165498b`. A jóváhagyott RC.2 WPF-forrás:
`rc2/source/HostsGuardian.Wpf/HostsGuardian.DesignPrototype.csproj`.
A meglévő build helye `rc2/source/HostsGuardian.Wpf/bin/Release/net8.0-windows/HostsGuardian.V231.exe`;
a fejlesztési ellenőrzés ezt a meglévő buildkönyvtárat használja. A build most
fejlesztési candidate, nem az eredeti kiadási bináris. A történeti kiadási
hash-eket a `rc2/PROVENANCE.json` és `docs/RELEASE_PROVENANCE.md` őrzi;
ezek nem a módosított munkafa hash-ei.

A kezdeti, nem commitolt `--fingerprint-tests` kapcsoló megmaradt. Eredetileg
27 FingerprintTests és 8 LanDiscoveryTests csoportot futtatott, majd kilépett.
Most az új HybridFingerprintTests is lefut; normál indításkor az új csoportok
a teljes regresszió részei. A kapcsoló nem hálózati megfigyelési mód:
nem azonos a `--fingerprint-observe` vagy `--lan-discovery-observe` kapcsolóval.

Más worktree függősége nem szükséges. Az RC.2 tartalmazza a közös osztályozót,
DTO-kat, multicast- és ARP/NDP-gyűjtőket, API/RBAC-ot, binding ellenőrzést,
ikonkatalógust és az aktuális WPF-felületet. Az AI-ág nem commitolt Analyst-
változtatásai opcionálisak, nem kerültek át. Az Orchestrator fejlesztési eszköz,
nem runtime-függőség; managed állapota NO-GO, nem indítottuk el.

## Gate A0 — tényleges adatútvonal

| Lépés | Implementáció és megfigyelt működés |
|---|---|
| Linux/OS evidence | `PassiveIdentityEvidence`: helyi interfészek, ARP és kernel NDP; a kernel cache/read idő nem automatikus online- vagy tulajdonosbizonyíték. |
| Aktív kiegészítés | `LanDiscoveryRefresh`, `FingerprintDiscovery`: explicit, idő- és elemszámkorlátos echo/mDNS/SSDP. IPv4 multicast alapértelmezett interfész; IPv6 multicast nincs. A WPF periodikus GET-je nem indít ilyen frissítést. |
| Session discovery | `LanObservationStore`: azonos interfész/MAC több címe közös ideiglenes megfigyelés; maximum 64 sor, 8 hálózati evidence/sor, 10 perces jelenlét-retenció. Korábban a multicast-only válaszadók elvesztek; most MAC és interfész nélküli, provisional sorban láthatók. |
| Regisztráció | `DeviceIdentityProjection`, `RegisteredMacCorrelation`: egyértelmű, explicit regisztrált MAC-kapcsolat; IP, név, kategória nem hoz létre DeviceId-t. |
| Binding | `ValidatedBindingProducer`, `PassiveDnsL2BindingProducer`, `AddressBindingStore`: külön adatút. A kategorizálás nem ír ide. `DeviceEnforcementReadiness` külön ellenőrzi a frissességet, regisztrációt, MAC-et, interfészt, TTL-t és ütközést. |
| API | `DeviceDnsDiagnosticsStore` → `ApiServer` `/v2/discovery`: megfigyelési sorok és kategória, nem csak validált bindingok. Admin és Observer olvashatja; Operator számára a nem eszközre szűkíthető discovery szándékosan 403 (`ApiServer.Rbac.cs`). Ezt nem változtattuk meg. |
| RC.2 WPF | `EngineProjection` egyesíti a regisztert és session-megfigyeléseket; `EngineUI.EngineDevicesPage` csak név/IP/ID keresést alkalmaz. Nincs Unknown/DeviceId szerinti általános kizárás. Korábban a kategória és ikon elveszett a WPF-projekcióban. |

A forrásaudit és izolált tesztek teljesültek. A jelenleg telepített Linux Engine
tényleges eszközszáma és validált bindinglistája **NOT TESTED**: production
kapcsolatot, hálózati scannelést és deploymentet nem végeztünk. A történeti
LAN-eredményeket nem minősítjük új elfogadásnak.

## Gate A/B — javítások és konzervatív fúzió

- A multicast-only sorok a meglévő store-ba kerülnek. Érvényes, friss unicast
  forráscímet igényelnek; nincs kitalált MAC, DeviceId vagy DNS-lefedettség.
  Szomszédadat érkezésekor a visibility-only sor megszűnik; GUID-ja és története
  nem kerül át IP-egyezésből. A multicast nem szorít ki szomszédadatot a megtelt
  store-ból. A 128 evidence/64 sor korlát továbbra is korlátozhatja a láthatóságot.
- A duplikált evidence legfrissebb példánya marad meg, determinisztikus sorrendben.
  A nyers bemenet 128, a kategorizálási evidence 32 elemig fogadható el;
  túllépéskor Unknown és szabályazonosítós magyarázat keletkezik.
- mDNS TTL és SSDP `max-age` legfeljebb 5 perces érvényességgel használható;
  az UPnP leírás örökli a hirdetés lejáratát. A kategória felmérési időpontja
  nem hosszabbítja meg a bizonyíték élettartamát. Régi DTO-k esetén megmarad
  az ötperces fallback. TTL-zero mDNS rekord önmagában nem ad kategóriát.
- `FingerprintRuleProfile.Default`: `hybrid-v2.0`, névhint=1, szerep=2,
  Medium küszöb=2, High küszöb=4. Validált, explicit helyi profil adható át az
  osztályozónak; nincs új runtime-konfigurációs felület vagy automatikus tanulás.
  Egy provider kategóriánként legfeljebb a legerősebb szavazatát adja: ismételt
  szolgáltatások, SSDP header/XML nem növelik egymás súlyát. High csak legalább
  két class-specific protokollszerepnél lehetséges. Ez állítások egyezése,
  nem statisztikai függetlenség, valószínűség vagy fizikai azonosság.
- Ellentmondáskor Unknown. A generikus casting/MediaRenderer és az OUI önmagában
  nem kategória. A meglévő 13 kategória és ikon maradt; Camera számára nincs
  bizonyított automatikus szabály vagy külön új ikon. DHCP fingerprint collector
  ebben a baseline-ban nincs: hiányát nem pótoljuk kitalált adattal vagy új
  privilegizált capture-pipeline-nal. Telefon/PC/konzol tipikusan gyenge névhint,
  IoT továbbra is manuális kategória.
- A DTO szabályverziót, szabályazonosítókat, kvalitatív support score-t és tényleges
  evidence-lejáratot ad. Ezek nem százalékok és nem enforcement-bemenetek.
- Az RC.2 WPF a közös `DeviceTypes`, `ClassificationReadModel` és vector path
  erőforrásokat használja. Egy kategóriaoszlop került a meglévő táblába;
  Javasolt/Megerősített jelzés tooltipben és a meglévő Részletekben, magyarázat
  csak Részletekben. Az explicit Unknown és más megerősített típus elsőbbséget
  élvez. Megbízható session-inferencia elavult jelöléssel megmarad; más GUID vagy
  Engine-instance nem örökli IP alapján. Nincs új polling vagy classifier a view-ban.
- A binding kijelzése a közös `DeviceEnforcementReadiness` ellenőrzését használja;
  a korábbi `validated && expires > now` részvizsgálat helyett. Ez kizárólag
  read-only prezentációs javítás; az Engine enforcement-szemantikája változatlan.
  A policy/binding JSON feldolgozása válaszonként egyszer történik.

## Gate C — ellenőrzések és mérési korlátok

Fejlesztési ellenőrzések Windows alatt, kizárólag szintetikus adatokkal és izolált
loopback HTTPS-sel. Az új multicast-only regresszió a javítás előtt hibával
reprodukálta az adatvesztést. A WPF-template teszt első előkészítési hibája
(nem sealed template) javítva; ez nem runtime-kategorizálási hiba volt.

Parancsok a repository gyökeréből:

```powershell
dotnet build HostsGuardian.sln -c Release --no-restore
dotnet run --project rc2/source/HostsGuardian.RegressionTests -c Release -- --fingerprint-tests
dotnet run --project rc2/source/HostsGuardian.RegressionTests -c Release --no-build
dotnet run --project rc2/tests/IntegrationChecks.csproj -c Release --no-build -- <private-api-output>
dotnet run --project rc2/source/HostsGuardian.Wpf/HostsGuardian.DesignPrototype.csproj -c Release --no-build -- --verify-fingerprinting <private-output>
```

A headless WPF-ellenőrzés nem hoz létre főablakot vagy kapcsolatot. A meglévő
`--wpf-fixture` / `--verify-rbac` teszt külön izolált HTTPS Engine-t és egyetlen,
automatikusan bezáródó WPF tesztpéldányt használ; production konfigurációt nem olvas.
A teljes core/Engine regresszió 360 csoportja, a kibővített HTTPS/API/RBAC suite
83 ellenőrzése, 14 headless WPF-ellenőrzés és 46 valódi WPF/loopback HTTPS
ellenőrzés sikeres. Az utóbbi a meglévő 44 mellett két új discovery/icon
ellenőrzést tartalmaz. A teljes core-suite után végzett célzott WPF/cache és
collector-dedup finomításokat célzottan újraellenőriztük: 44 fingerprint/discovery
csoport és 14 headless WPF-ellenőrzés sikeres. A végső solution build sikeres,
`git diff --check` tiszta. Egy köztes build a még futó izolált fixture DLL-lockja
miatt hibázott; a fixture szabályos leállítása után a build sikeres. A fixture és
a WPF tesztpéldány nem maradt futva.
Az örökölt CA1416 platformfigyelmeztetések és az `EngineUI.cs` CS4014 jelzés
nem kerültek ebben a munkában általánosan javításra.

| Mutató | Referencia és eredmény |
|---|---|
| Discovery coverage | 2/2 szintetikus multicast-only responder látható; valós LAN nevező nélkül nincs valós coverage-százalék. |
| Classification accuracy | Hat kézzel definiált szintetikus fixture: 6/6 várt döntés, ebből 3 kategorizált eredmény helyes, 3 helyes Unknown. Nem valós eszközpontosság. |
| Unknown rate | 3/6 a hat szintetikus fixture-ben; nem populációbecslés. |
| Identity merge errors | 0 a két külön MAC-es fixture-ben; valós fizikai referencia nincs. |
| Identity split errors | 0 az azonos interfész/MAC dual-stack fixture-ben; randomizált MAC fizikai folytonossága nem igazolt. |
| Classification latency | 6000 meleg szintetikus osztályozás: 101,84 ms összesen, 0,017 ms átlag; process CPU 109,38 ms, thread allocation kb. 28,1 MB. Nem discovery-latencia vagy UI-latencia; nincs összehasonlítható korábbi performance-baseline. |

AI: **OPTIONAL SKIPPED**. Nem került be új modell, LLM-hívás vagy workflow.
Natív Linux újrafuttatás és valós hálózati elfogadás: **NOT TESTED**.

Gate-döntések: **A0 PASS** a forrás- és izolált adatútvonal-auditra; **A PASS**
a regresszióval igazolt hibajavításokra; **B PASS** a szintetikus fúzióra és WPF
megjelenítésre; **C PASS** a Windows automatizált ellenőrzésre és átadási csomagra.
Ez nem production readiness vagy valós LAN PASS. A Linux collector tényleges
láthatósága és a fizikai eszközazonosság továbbra is emberi tesztet igényel.

## Emberi elfogadás — még függőben

Az új forrás nem lett telepítve. Az alábbi vizsgálatok az operátor által kijelölt
tesztkörnyezetben, külön deployment- és DNS-műveleti engedéllyel végezhetők el.
Elérhetetlen eszköztípus: NOT TESTED. Unknown önmagában nem FAIL.

| Vizsgálat / művelet | Elvárt GUI és ellenőrzendő evidence | PASS / FAIL |
|---|---|---|
| Telefon, laptop/asztali PC, TV/streaming, elérhető konzol csatlakoztatása és meglévő explicit discovery frissítése | Admin/Observer lista, IP/session GUID, mDNS/SSDP/hostname, kategória, közös ikon, Javasolt/Megerősített különbség | PASS: evidence-nek megfelelő kategória vagy indokolt Unknown. FAIL: bizonyíték nélküli biztos kategória/DeviceId. |
| Névtelen / csak generikus capability-jű eszköz | Ismeretlen identitású sor; kategória lehet Unknown, nincs validált binding ígéret | FAIL: eltűnik a már API-ban szereplő sor, vagy kategóriából identitás keletkezik. |
| Megerősített kategória, explicit Unknown, majd frissítés és evidence-lejárat | A korábban szabályosan elmentett kategória nem változik; inferred history elavultként jelenik meg | FAIL: inference felülírja a user metadata-t, vagy lejárt evidence frissként szerepel. |
| Eszköz reconnect, IPv4-váltás, IPv6 együttélés | Egyértelmű azonos interfész/MAC esetén session-korreláció; registry és kategória megőrzése megfelelő scope-ban | FAIL: két eszköz fingerprint vagy IP alapján DeviceId-ba olvad. |
| Randomizált MAC és azonos IP másik eszközzel | Identitás bizonytalan/provisional maradhat; nincs automatikus fizikai folytonosság vagy metadata-öröklés | FAIL: kategória vagy név alapján öröklődik enforcement-jog. |
| Admin / Observer / Operator összehasonlítás | Admin és Observer discovery-t láthat; Operator discovery 403 szándékos, saját registry-je olvasható | FAIL: unscoped eszközadat jogosulatlan szerepkörnek kiszivárog. |
| Kijelölt teszteszköz DNS block és pontos restore | Előzetes policy/export és teljes, friss binding; tényleges kliens DNS-kérés/válasz és Engine döntés, majd eredeti policy pontos helyreállítása | Csak tényleges, korrelált kliensmérés után PASS. Globális block nem igazol szelektív eszköz-enforcementet. |
| HU/EN, világos/sötét téma, keskeny ablak | Kategóriaikon és label olvasható, keresés/szelekció/frissítés működik, detail nem zsúfolja a listát | FAIL: clipping, eltűnő szelekció, hibás ikon vagy olvashatatlan kontraszt. |

Rollback: production változás nincs. A candidate-ről először őrizd meg a teljes
diffet és az új fájlokat; csak e feladat változásait vond vissza. Az induláskor
már meglévő `--fingerprint-tests` kapcsolót hagyd meg. Nincs reset/clean vagy
teljes munkafa-visszaállítás. Későbbi deployment előtt külön őrizendő az eredeti
csomag, konfiguráció és policy; a bináris visszaállítás nem jogosít policy-resetre.
