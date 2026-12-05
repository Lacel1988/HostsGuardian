# AiSeNa – Windows Engine PoC, Stage 1

2026-12-05 · `dev/v3` · **PASS** az izolált host működése és a mért Windows–Linux paritás · **REVISE** a csonkolt upstream válasz TCP-helyreállítása · **BLOCK** az éles átvétel a külön platformkapuk teljesítéséig.

## Git-állapot és vizsgálati alap

| Azonosító | Érték |
| --- | --- |
| Kiindulási commit | `e1f3b80b1b35ef2e6c02a78960c2d36ed8e34347` |
| Végleges implementációs commit | `5067b59f8e6de6a042628891dd11edbcf44f99e1` |
| Jelentés revíziója | A jelentést bevezető következő dokumentációs commit az `origin/dev/v3` ágon |
| Kiindulási ellenőrzés | Tiszta canonical munkafa, a helyi és a távoli `dev/v3` azonos |

A kiindulási architektúra, erőforrás-sorrend és artifact-életciklus a már elfogadott vizsgálatból származik. A Stage 1 az Engine határán marad. Az AiSeNa intelligencia, a vizuális interakció és az új tárolási funkciók külön fejlesztési lépések. [Windows-first architekturális vizsgálat](WINDOWS_FIRST_ARCHITECTURE_ASSESSMENT.md) · [Termékvízió](PRODUCT_VISION.md) · [Architektúra](ARCHITECTURE.md) · [Intelligencia](AISENA_INTELLIGENCE_ARCHITECTURE_CONCEPT.md) · [Vizuális koncepció](AISENA_VISUAL_INTERACTION_CONCEPT.md) · [Tárhely és artifact-életciklus](STORAGE_AND_ARTIFACT_LIFECYCLE_CONCEPT.md)

## Host, módosított források és újrahasználat

| Forrás | Indok |
| --- | --- |
| `Program.cs`, `IsolatedFixtureHost.cs` | Explicit opt-in a meglévő RC.2 konzolbinárisban. Az adapter validálja a fájlgyökeret és portokat, pozitív revíziójú betöltött policy-t és inicializált user store-t követel, majd a meglévő `EngineLifetime` vezérli a futást. |
| `EngineSettings.cs`, `DnsListenerSocket.cs`, `DnsProxyServer.cs`, `TcpDnsServer.cs` | Egy konkrét DNS loopback címhez köti a már meglévő UDP/TCP kiszolgálókat. A normál host a meglévő dual-mode és IPv4 fallback úton indul. |
| `ApiServer.cs`, `ApiServer.Rbac.cs` | A fixture Kestrel-konfigurációja explicit egy loopback HTTPS-végpont. A környezeti végpontok, host discovery, aktív refresh, analyst és kézi binding-beírás kívül esnek ezen a futási módon. A bearer, session-, szerepkör- és scope-ellenőrzést a meglévő API végzi. |
| `EngineRuntimeStatus.cs`, `OperationalHealth.cs`, `LocalMonitorStatusPublisher.cs` | A fixture saját számlálói és snapshotja. A topológia az izolált policy-t és a loopback megfigyeléseket vetíti ki, host-neighbour és gateway-adatok nélkül. |
| Regressziós `Program.cs`, `EngineStage1Tests.cs` | Külön folyamatokkal futó, natív socketes próba. Szintetikus policy és felhasználók, rövid életű kulcsanyag, determinisztikus upstream, ellenőrzött leállítás és mérési bizonyíték. |

A DNS-útvonalat a meglévő `DnsRequestProcessor`, `DnsProtocol`, `UpstreamDnsForwarder`, `RuleStore` és `DevicePolicyEvaluator` szolgálja ki. Ugyanaz a `PolicyApplicationService`, `PolicyPersistence`, `UserDirectory`, binding store és Core identity/topológiai projekció fut. A Core forrása, az API és DTO alakja, illetve a függőségek a kiindulási revízióból származnak.

Az Engine DNS-e egy futásban `127.0.0.1` vagy `::1`. A két családot egymás után, azonos DNS-porton teszteltük, a másik család portja mindkét futásban újra köthető volt. A HTTPS és az IPv4 upstream `127.0.0.1`-en, külön portokon fut. A fixture portok tartománya 1024–65535, az upstream, DNS és HTTPS portok eltérnek. A futtató által létrehozott lokális adatgyökér konfigurálható, a host a linkelt vagy reparse-ponton át elért gyökeret elutasítja. A riportált folyamatot az assembly információs verziója, a build SHA-256-a, a PID és a diagnosztikai instance azonosítja.

## DNS-funkciók valódi socketeken

| Vizsgálat | Windows | Ugyanaz a fixture natív Linuxon |
| --- | --- | --- |
| IPv4 UDP és TCP, IPv6 UDP és TCP | **PASS** mind a négy útvonal | **PASS** |
| Normál A, globális Block, AAAA blokkolás, NXDOMAIN | **PASS** a teljes vizsgált választest. Normál A `192.0.2.42`, sinkhole A `0.0.0.0`, mindkettő TTL 60. Blokkolt AAAA NOERROR üres answer szekcióval. NXDOMAIN a fixture upstreamtől, üres answer, authority és additional szekcióval. | **PASS**, a válaszbájtok azonosak |
| Globális engedés | **PASS** az Admin CAS-művelete feloldotta a globális tiltást, majd a korábban sinkhole-ba küldött név az upstream A rekordját adta. Az engedés a jelenlegi séma szerint a globális tiltás törlése. | **PASS** |
| Upstream timeout és retry | **PASS** 150 ms kísérleti timeout, legfeljebb két UDP-kísérlet. A teljesen néma upstream után SERVFAIL. Az első kérést eldobó upstream a másodikra pontos A rekordot adott. | **PASS** |
| Csonkolt upstream és TCP fallback | **REVISE** a meglévő Engine a korrelált TC válasz után mind UDP-, mind TCP-kliensnek SERVFAIL-t adott. Az upstream TCP érzékelőn nulla kapcsolat volt. | Ugyanez a viselkedés, a platformparitás **PASS** |
| Érvénytelen DNS kérdés | **PASS** érvényes kérdésszekció nélküli UDP üzenet válasz nélkül maradt, TCP-n a kapcsolat DNS-válasz nélkül lezárult. A diagnosztika két elutasítást rögzített. | **PASS** |
| Bind és ellenőrzött resolver-loop | **PASS** a foglalt UDP vagy TCP DNS-port hibakóddal zárta az indulást, a foglalt HTTPS-port diagnosztizált degradációt okozott, szűrt DNS-sel. Az Engine saját DNS-portját upstreamként a fixture az indulás előtt elutasította. | **PASS** |

A 29 rögzített DNS-válasz páronként, bájtról bájtra egyezik. Az ellenőrzés a tranzakcióazonosítóra, flag-ekre, kérdésszekcióra, számlálókra, a válasznévre mutató pointerre, típusra, osztályra, TTL-re és RDATA-ra terjedt ki. A TCP kliensoldal teljes A választ fogadott a normál útvonalon. Az upstream UDP→TCP váltás külön hiányzó funkció. A fixture önhurok-ellenőrzése a közvetlen saját végpontra terjed ki. Több resolver közötti hurok, resolver-lefedettség, egyfolyamatos dual-stack, hálózati bind és külső upstream **UNVERIFIED**. [Korábbi upstream szerződés](phase5c-upstream-reliability.md) · [P4/A-I éles jelentés](P4AI-LIVE-ACCEPTANCE-REPORT.md)

## HTTPS, RBAC, perzisztencia és életciklus

| Vizsgálat | Windows és azonos natív Linux fixture |
| --- | --- |
| HTTPS és trust | **PASS** futásonként egy szerverhitelesítési EKU-jú, IP SAN-os, rövid lejáratú tanúsítvány, ellenőrzött SHA-256 pin. A normál bizalmi lánccal a nem telepített, önaláírt tanúsítványt a kliens elutasította. |
| Session és RBAC | **PASS** hiányzó bearer és session esetén 401. Admin, Operator és Observer bejelentkezett, a szerepkör visszaolvasható. Az Operator csak a hozzárendelt eszközt és annak szabályait olvasta, azon írhatott. A másik eszköz, globális szabályírás, userlista és teljes diagnosztika elutasítást kapott. Az Observer olvasott, írása és userlista-hozzáférése 403. A tiltott műveletek alatt a policy fájl hash-e állandó maradt. |
| CAS és újraindítás | **PASS** revízió 1→2→3, elavult revízió 409 `RevisionConflict`. Az új folyamat revízió 3-at és azonos fájlhash-t olvasott, új instance ID-val. A régi session 401, a régi instance CAS 409 `InstanceConflict`. Az új Admin-session visszaállította a fixture tiltását a további próbákra. |
| Kritikus állapot | **PASS** hiányzó, szintaktikailag sérült és exkluzívan zárolt policy, illetve user store esetén az opt-in host hibakóddal kilépett. Hiányzó vagy hibás token és tanúsítvány, illetve hiányzó privát kulcs esetén a menedzsment bezárt, a már betöltött szűrőpolicy diagnosztizált degraded állapotban aktív maradt, amit sinkhole válasszal ellenőriztünk. |
| Leállítás és visszanyitás | **PASS** a futtató stdin-jelzéssel a meglévő megszakítási utat aktiválta. Normál kilépési kód 0, UDP/TCP/HTTPS portok újraköthetők. Az új futás új instance ID-t kapott. |
| Diagnosztika és topológia | **PASS** egyező PID/instance, diagnosztikai számlálók, egy regisztrált fixture identitás ellenőrzése, 3 csomópont és 1 hálózat. A csomópont- és hálózatazonosítók, valamint a linkvégek referenciáit ellenőriztük. A fixture snapshotja 0 linket tartalmazott, a nem üres és korlátozott gráf referenciaintegritását az indexed projection regresszió külön fedi. |

Az átirányított stdin newline vagy EOF jele a fixture folyamat-életciklusának tesztfelülete. A konzolos megszakítás és Linux SIGTERM már a meglévő hostban adja a cancellation tokent. A futás közbeni tápvesztés, file ACL külön felhasználóval, SCM-jelek és szolgáltatásfiókos privát kulcskezelés **UNVERIFIED**.

## Validator, binding és topológiai határ

**PASS** a Validator nélküli host szűrt globális policy-vel futott. A binding snapshot üres, az IPv4 `/v2/effective-policy` `Unknown` identitást és üres DeviceId-t adott. A csak az eszközre konfigurált tiltás nem lépett hatályba, a globális tiltás továbbra is sinkhole választ adott. IPv6 loopback DNS-en volt forgalom, az IPv6 binding magyarázata `UnsupportedAddressFamily`.

**PASS** a meglévő szintetikus evidence-suite a bejegyzett egyedi MAC friss pozitív esetét, hiányzó/lejárt/ellentmondó evidenciát, IP/MAC/interfész ütközést, korábbi capture-generációt és Validator-kiesést vizsgálta. Az infrastruktúra-fixture szintetikus shared-source kérése a globális policy-t kapta, a közvetlen validált kontroll külön eszközpolicy-t. A Stage 1 folyamatba nem kerül synthetic binding. Valódi Windows capture, hitelesített Windows Validator IPC, Windows IPv6 DeviceId és éles per-device enforcement **UNVERIFIED**. [Binding-szerződés](validated-device-binding.md) · [Validator IPC biztonság](../network-validator/IPC-SECURITY.md) · [Passzív DNS L2](../network-validator/PASSIVE-DNS-L2.md)

## Windows erőforrás-baseline

| Futás | Readiness | Idle ablak | CPU-idő és CPU | Idle working set | Peak working set | Rendezett leállítás |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| IPv4 | 674 ms | 8,00 s | 250,0 ms / 3,12% | 70,2 MiB | 210,9 MiB | 108 ms |
| IPv6 | 875 ms | 8,01 s | 265,6 ms / 3,32% | 69,5 MiB | 172,3 MiB | 150 ms |

| DNS út | Minták | P50 ms | P95 ms | P99 ms |
| --- | ---: | ---: | ---: | ---: |
| IPv4 UDP | 1000 | 0,935 | 1,293 | 2,219 |
| IPv4 TCP | 1000 | 1,061 | 1,400 | 2,247 |
| IPv6 UDP | 1000 | 0,888 | 1,408 | 2,178 |
| IPv6 TCP | 1000 | 1,241 | 1,785 | 3,360 |

A két család azonos hardveren, két egymás utáni futás. A readiness a gyermekfolyamat indításától a három listener kész állapotáig tart. A CPU-ablak előtt 3 s nyugalmi beállási idő volt. A CPU-százalék egy logikai maghoz viszonyít, a working set az idle ablak végén, a peak working set a leállítási jel előtt olvasható OS-folyamatszámlálóból származik. A peak tartalmazza a hitelesítés és a teljes fixture terhelését. A DNS-mérés 50 bemelegítő és 1000 egymást követő, tartalmilag igazolt normál A kérés útvonalanként, nearest-rank percentilisekkel. TCP-n minden minta új kapcsolatot és framinget tartalmaz. A mért sorozatokban a hiba, upstream timeout és capacity drop értéke rendre 0. A külön negatív kontroll 3 timeoutot, 2 retry-t, 3 SERVFAIL-t, 2 bemeneti elutasítást és 0 capacity dropot adott.

A mérés szűk, egygépes loopback baseline. Folyamatos többklienses terhelés, processzcsúcs izolált DNS terhelés alatt, AI, beszéd, grafika, háttérkarbantartás, energia és production SLA **UNVERIFIED**.

## Regresszió és natív Linux kompatibilitás

| Futtatás | Windows | Natív Linux |
| --- | --- | --- |
| Build | RC.2 Release megoldás **PASS**, 0 hiba, 7 meglévő warning | Engine, Core, regressziós runner **PASS** |
| `--engine-stage1` | **PASS**, hét forgatókönyv-csoport | **PASS**, ugyanazon forrás és fixture, azonos 29 válasz |
| `--binding-automation-tests` | 64 csoport **PASS** | 64 csoport **PASS** |
| `--indexed-projection-tests` | 11 csoport **PASS** | 11 csoport **PASS** |
| `--fingerprint-tests` | 62 csoport **PASS** | 62 csoport **PASS** |
| `--active-validation-tests` | 19 csoport **PASS** | 19 csoport **PASS** |

A csoportok átfednek. A Windows runtime .NET 8.0.17, a natív Linux worker Ubuntu 24.04.5 LTS / .NET 8.0.34 volt. A Linux ellenőrzés TMP-beli, felhasználói forrásstagingből és szintetikus adatokkal futott. A futás utáni forrásellenőrzés megmutatta, hogy a meglévő fingerprint/infrastruktúra regresszió külön magas tesztporton rövid ideig wildcard DNS-listenert nyitott. A Stage 1 host mindkét platformon loopback-only volt. A teljes 390 csoportos futás további wildcard eseteihez külön hálózatilag izolált futtatókörnyezet szükséges. A korábbi 390/390 bizonyíték megőrzött, az aktuális teljes újrafuttatás **UNVERIFIED**. [Megőrzött validáció](VALIDATION.md) · [P4/A-I forrásbizonyíték](P4AI-INDEXED-IDENTITY-GRAPH-INTEGRITY-REPORT.md)

| A mért Engine DLL | SHA-256 |
| --- | --- |
| Windows, a végleges implementációs commitból újrafordítva | `BA0BB507B183B50CC87FA169F08C42CC34A1E79219D6782B2C72FFCFBB1B02E1` |
| Natív Linux, azonos implementációs fájlokból | `5C7334B7598DA151CAF7470415E67451951E65D58DAF0A70E3199F8F9C71ECF6` |

## Artifact-életciklus és reprodukció

| Artifact | Hely és sors |
| --- | --- |
| Fixture anyag | A futtató alatti egyedi `stage1-*` könyvtárban séma 4 policy, audit, user store/lock, bearer, PEM pár és státusz. A futás finally ága eltávolította az ideiglenes runtime könyvtárat, a szintetikus jelszó és session a futás memóriájában élt. |
| Lokális megtartandó bizonyíték | `local-artifacts/windows-engine-stage1/run-*/` alatt `windows-verified/stage1-evidence.json`, `native-linux/stage1-evidence.json`, `platform-parity.json`, futási/build logok és takarítási visszaigazolások. A DNS-válaszhex szintetikus. A Git figyelmen kívül hagyja a `local-artifacts/` könyvtárat. |
| Regenerálható | Fordítási `build/bin` és `build/obj`, célzott natív forráscsomag és a futáskor újonnan előállítható fixture. A natív staging a másolás és ellenőrzés után törölve. Windows-on a Stage 1 runtime maradványainak száma 0. |
| Meglévő regressziós scratch | Öt, e feladat által futtatott régi Windows suite ideiglenes könyvtára inaktív maradt. Az automatikus parancsellenőrzés blokkolta a törlésüket. Az Engine fixture folyamatai és a tesztportok lezárultak. |

A canonical repository gyökeréből, Windows PowerShellben, új futáskönyvtárba:

```powershell
$stage1Run = Join-Path (Get-Location) ('local-artifacts/windows-engine-stage1/run-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stage1Run | Out-Null
$stage1Build = Join-Path $stage1Run 'build'
dotnet build rc2/source/HostsGuardian.RegressionTests/HostsGuardian.RegressionTests.csproj -c Release --artifacts-path $stage1Build
if ($LASTEXITCODE -ne 0) { throw 'Stage 1 build failed' }
$stage1Runner = Join-Path $stage1Build 'bin/HostsGuardian.RegressionTests/release/HostsGuardian.RegressionTests.dll'
$stage1Engine = Join-Path $stage1Build 'bin/HostsGuardian.DnsEngine/release/HostsGuardian.DnsEngine.dll'
dotnet $stage1Runner --engine-stage1 $stage1Run $stage1Engine
```

Natív .NET 8 Linuxon azonos argumentumokkal fut a runner. A közvetlen konzolos host belépője `--isolated-fixture <absolute-data-root> <ipv4|ipv6> <dns-port> <https-port> <upstream-port>`, előkészített fixture-adatokkal és kontrollált loopback upstreammel.

## Következő szolgáltatásfiókos próba

1. Az SCM-host a meglévő `EngineLifetime` cancellation és readiness határához adjon adaptert. Ellenőrzendő a start-pending/running/stopping/failed státuszok időzítése, a részben megnyílt listenerok felszabadítása, a stop/restart és a korlátos recovery. SIGTERM és SCM-jel külön platformtesztet kapjon.
2. Külön, minimális jogú szolgáltatásfiókkal ellenőrizendő a machine-scope konfiguráció, tulajdonos és ACL-öröklés, policy/audit/user store atomikus írása és lockolása, a privát kulcs megnyithatósága és rotációja. A credential-, policy- és storage-hibák állapotát és exit kódját induláskor és futás közben is vizsgálni kell.
3. A DNS-route preflight terjedjen ki saját/fallback végpontra, több resolveres hurokra, NIC/NLA/VPN váltásra és sleep/resume-ra. Elkülönített laborban vizsgálandó a szolgáltatás hosthibájától való helyreállás, a konfiguráció- és policy-rollback, az előző build visszaállítása, portfelszabadítás és hitelesített readback.

## Következő Windows Validator IPC/capture PoC

1. Kell egy elszigetelt, delegált collector és egy helyi, hitelesített kétirányú IPC-végpont. A végpont ACL-je és létrehozási tulajdonosa legyen explicit. A peer ellenőrzése fogja át a jóváhagyott szolgáltatás-identitást, az adott folyamatpéldány születési/liveness bizonyítékát, a kapcsolat eredetét és az újraindítás utáni újraellenőrzést. Vizsgálandó a téves peer, azonos fiók más folyamata, megszűnés, PID-újrafelhasználás, lecserélt endpoint, régi protokoll és megszakadt session.
2. Az evidenciához explicit request/correlation ID, NIC-azonosító és capture epoch, ingress irány, forrás IPv4 és L2 MAC, időbélyeg, TTL, neighbour-korroboráció és veszteségi információ szükséges. A framing, méret, frissesség, queue és várakozás korlátait az Engine ellenőrizze. Tesztelendő a hiányos, lejárt, jövőbeli, ismételt, inkonzisztens vagy előző epochból maradt evidence, route-shared forrás és overflow. A jelenlegi legfeljebb 10 s passzív DNS-L2 claim a referenciakorlát.
3. Jóváhagyott izolált LAN-on helyben kell igazolni a receive-only capture-t, az interfész-, linktype-, Wi‑Fi/VLAN/VPN- és epoch-viselkedést, a capture indulását és leállását, valamint az IPC/capture kiesés és sleep/resume utáni binding-visszavonást. A jóváhagyott eszköz érvényes evidence-ével rövid IPv4 binding és Block/Allow/Inherit hatás legyen reprodukálható. Független kontroll klienssel kell mérni a globális policy megőrzését és a CAS/restore readbacket.
4. A Windows IPv6 DNS-transport már mért képesség. Az IPv6 DeviceId feladata külön evidence-szerződés és elfogadási kapu. A Windows collector és az IPC konkrét technológiája külön jóváhagyott feladat.

## Megállási pont

**OPEN** a történeti 86 DNS-elutasítás. **UNVERIFIED** az upstream TCP-helyreállításon túli teljes resolver-kompatibilitás, éles kliensenkénti policy-hatás, Windows szolgáltatásfiók, capture, hosszú távú terhelés és az éles `WholeGraphUnavailable` UI-eset. Az SCM-regisztráció, a capture-komponens és az egyhardveres éles átvétel a következő külön elfogadási kapukhoz tartozik. Orchestrator/Auditor **DETACHED / INACTIVE / DEFERRED INDEFINITELY**.

A publikáció az implementáció forrását, a regressziós futtatót és ezt a jelentést tartalmazza. A Vivo production Engine és Validator szolgáltatásain, a routeren, a kliens DNS-konfigurációján és a Windows Firewallon nem történt művelet.
