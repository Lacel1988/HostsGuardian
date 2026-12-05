# HostsGuardian — V3 fejlesztési állapot

**[English](README.md) | Magyar**

A HostsGuardian önálló Linux DNS Engine-ből, közös .NET Core policy- és identitásmodellből, valamint Windows WPF Control Centerből áll. Az Engine hajtja végre az engedélyezett szabályokat; a WPF hitelesített HTTPS-kapcsolaton kezel és olvas vissza állapotot.

**Aktuális checkpoint, 2026-12-05:** a [P4/A-I jelentés](docs/P4AI-INDEXED-IDENTITY-GRAPH-INTEGRITY-REPORT.md) rögzíti az indexelt identitást, gráfintegritási és omission/redraw javításokat, a Windows/natív Linux elfogadást, 147600 új szintetikus mintát és az előkészített RC-t. Production telepítés nem történt. A [termékvízió](docs/PRODUCT_VISION.md), [vizuális interakció](docs/AISENA_VISUAL_INTERACTION_CONCEPT.md) és [topológiai koncepció](docs/TOPOLOGY_VISUALIZATION_CONCEPT.md) jövőbeli AiSeNa/egyhardveres célokat őriz, nyitott technológiával. A friss production bizonyíték az [aktuális állapotban](docs/CURRENT_STATE.md) található; az alábbi P1/C állítások a dátumuk szerinti történeti checkpointot írják le.

**Fejlesztési alap:** `dev/v3`, a megőrzött `04aa35a0e8a5ded5216475b0652253b4e15e6685` P1/B checkpointból. A P1/C migráció és ellenőrző build nem új termékkiadás.

**Dokumentált telepített kiadás:** `HG-2.3.1-v3-sync-e0708a1a-b88ad05aff18`. A 2026. november 17-i éles bizonyíték történeti referencia; a jelenleg futó production állapotot a november 28-i migráció nem ellenőrizte újra.

## Megvalósított és igazolt képességek

- UDP/TCP DNS, globális és eszközszintű policy, revízióhoz kötött írás, tartós tárolás és audit.
- 4-es policy-séma: a mentett domainlista és a végrehajtott tiltás külön állapot.
- Hybrid fingerprinting, ideiglenes discovery-megfigyelések, infrastruktúra-bizonyítékok, explicit regisztráció és validált DeviceId-binding.
- Engine-oldali Argon2id hitelesítés, lejáró munkamenetek, Admin/Operator/Observer jogosultságok.
- WPF-belépés, pajzs/lakat animáció, Dashboard, eszközrészletek, Domain Block List és szerveroldali visszaolvasás.

A november 17-i ellenőrzés globális policyt, hitelesített infrastruktúra-API-t, névmentést, validált kötést és egy eszközre korlátozott UDP/TCP tiltás–feloldást igazolt kontrollkéréssel. Ez nem bizonyít teljes hálózati lefedettséget. Az éles időzített eszközszabály, az újraindítás utáni névmegőrzés és a production Operator/Observer munkamenetek külön nyitott feladatok.

## Fejlesztés

Az elsődleges munkaterület egy önálló C: repository saját Git-adminisztrációval. A GitHub verziókövetési remote, a D: történeti archívum és mentési tárhely; nincs kötelező C–D szinkronizáció. A pontos helyi útvonal a privát P1/C jelentésben szerepel.

A gyökér `HostsGuardian.sln` az aktív `rc2/source`, `rc2/tests` és `rc2/migration-checks` projekteket tartalmazza. A könyvtárnév történeti eredetet jelöl. A régi gyökérprojektek megőrzött történeti források.

```sh
dotnet build HostsGuardian.sln -c Release
dotnet run --project rc2/source/HostsGuardian.RegressionTests/HostsGuardian.RegressionTests.csproj -c Release --no-build
```

Friss Windows-ellenőrzés, **2026-11-28**, .NET SDK **9.0.301**:

| Ellenőrzés | Eredmény |
| --- | --- |
| Teljes Release build | PASS; 0 hiba, 7 figyelmeztetés |
| Teljes regresszió | 375 tesztcsoport PASS |
| Külön binding-automatizálás | 63 tesztcsoport PASS |
| HTTPS/RBAC integráció | 100 ellenőrzés PASS |
| WPF binding / fingerprinting | 21 / 29 ellenőrzés PASS |
| Tényleges WPF és izolált HTTPS Engine | 96 ellenőrzés PASS |
| Szintetikus schema3→4 migráció és visszaállítási másolat | 7 ellenőrzés PASS; 30 egyenértékű döntés |

A tesztkészletek átfednek; számaik nem adhatók össze egyedi tesztszámként. Friss natív Linux- vagy éles acceptance-vizsgálat nem történt.

## Működési határok és tervek

Orchestrator/Auditor: **DETACHED / INACTIVE / DEFERRED INDEFINITELY**. Nem előfeltétele a fejlesztésnek, buildnek/tesztnek, konszolidációnak, GUI-nak, AiSeNa működésének vagy végső termékelfogadásnak. P8/P9 opcionális történeti roadmap-elemek; a kompatibilitás és a későbbi megtartás/átalakítás/kivezetés nincs eldöntve. A forrás, GOV és bizonyítékok megmaradnak; az Engine biztonsági határa kötelező.

Az **AiSeNa és a Service-Aware DNS Policy tervezett irány**, nem kész production képesség. A DNS-policy csak az Engine-hez eljutó kérésekre érvényesül; cache, IPv6, alternatív DNS és DoH befolyásolhatja az alkalmazások viselkedését. Privát mentés, tanúsítvány, hitelesítő és felhasználói adat nem kerül a repositoryba.

Részletek: [aktuális állapot](docs/CURRENT_STATE.md), [architektúra](docs/ARCHITECTURE.md), [Single Active Repository ADR](docs/ADR-0001-single-active-repository.md), [validáció](docs/VALIDATION.md), [korlátok](docs/KNOWN_LIMITATIONS.md), [roadmap](docs/ROADMAP.md).

## Licenc

[LICENSE.txt](LICENSE.txt), valamint a projektfüggőségek licencei.
