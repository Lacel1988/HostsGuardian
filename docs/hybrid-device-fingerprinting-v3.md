# Hybrid Device Fingerprinting v3.0 – fejlesztői értékelés

> Történeti feljegyzés. A korabeli Orchestrator- és governance-feltételek az akkori futásra vonatkoznak. Az aktuális fejlesztési útmutató a munkafa gyökérszintű AGENTS.md fájlja.

## Hatókör és kiindulás

Worktree: `C:\Users\Lacel\.codex\worktrees\hostsguardian-rc2-release-sync\HostsGuardian`;
branch: `codex/hybrid-fingerprinting-v2`; HEAD: `769556d2e9a183da272e4f3a114eafe37165498b`.
A korábbi, nem commitolt v2 és Device Details UX változtatások megmaradtak.
Ez development candidate, nem jóváhagyott kiadás vagy production deployment.

Az induló teljes dirty forrásjegyzék és az előző runtime egyszeri archívuma:
`C:\Users\Lacel\.codex\visualizations\2026\11\04\01a1a6dd-caa4-7c60-a9fc-e4b6a7b06a33\fingerprint-v3\initial-source.json`,
illetve ugyanott `previous-candidate.zip`.

## R0 – baseline, kutatás és governance

A governance tényleges definícióját innen olvastuk, kizárólag read-only módon:
`D:\Project_munka\HostsGuardian\worktrees\orchestrator-g3\development\orchestrator\RA-01.md`,
`README.md`, `MULTI-AGENT-WORKFLOW.md` és `orchestrator/research.py` ugyanabban a könyvtárban.
Az RA-01 offline-only, a managed workflow dokumentált állapota NO-GO.
A felhasználó külön engedélye: **„Igen, nyilvános dokumentációk kutathatók”**.
Ezzel a feladatra nyilvános elsődleges dokumentációkat vizsgáltunk, kézi kapukkal;
Orchestrator nem indult, governance-konfiguráció nem változott. Saját hálózati
adat, eszközazonosító és credential nem került külső szolgáltatáshoz.

Baseline: a kernel ARP/NDP megfigyelések, a korlátos explicit mDNS/SSDP collector,
evidence TTL, provider szerinti súlykorlát, determinisztikus szabályprofil,
konfliktus miatti Unknown, külön registry/binding és felhasználói kategória már
implementált. Izolált tesztek igazolják ezeket; az aktuális háztartási LAN-on
nem igazoltuk újra. DHCP/csomagszintű TCP fingerprint collector nincs;
az IPv6 multicast fogadás nem része a meglévő IPv4 collector működésének.
Az OUI csak kiegészítő gyártójel, nem fizikai kategória; privát MAC-ből nincs gyártó.
A korábbi 8 Monitor-sor és a Lenovo/VivoBook megfigyelések történetiek.

Kutatás ideje: 2026-11-04. A sorrend az azonnal igazolható haszon és az integráció
költsége alapján készült. A külső projektek dokumentációjának elérhetősége nem
karbantartottsági vagy teljesítménygarancia; kompatibilitási próba nélkül ezt nem állítjuk.

| Sorrend / módszer | Új jel és várható haszon | Bizonytalanság / helyi működés / döntés |
|---|---|---|
| 1. Meglévő DNS-SD parser javítása | Normál service-instance PTR nyomtatási szerepe | Hirdetett szerep, PC print-server is lehet. Helyben, új daemon és függőség nélkül. Implementálva. [RFC 6763 §4, §9](https://datatracker.ietf.org/doc/html/rfc6763). |
| 2. Pontos UPnP szerepek | IGD:2, WANConnectionDevice:2, WLANAccessPointDevice:1 → meglévő Network kategória | Nem hitelesített hirdetés, virtuális/proxy szerep lehetséges. Helyben, meglévő SSDP útvonalon. Implementálva. [IGD v2](https://openconnectivity.org/developer/specifications/upnp-resources/upnp/internet-gateway-device-igd-v-2-0/), [WLAN AP v1 specifikáció](https://upnp.org/specs/gw/UPnP-gw-WLANAccessPointDevice-v1-Device.pdf). |
| 3. DHCP / Zeek | Hostname, vendor class, option55; kliens-stack támogatás | Csak látható DHCP-forgalomból; OS nem laptop/desktop bizonyíték. Új capture-jog, szolgáltatás és adatmegőrzés kellene. [Zeek DHCP](https://docs.zeek.org/en/current/reference/logs/dhcp.html), [BSD-3 licenc](https://raw.githubusercontent.com/zeek/zeek/master/COPYING). Nem integráltuk. |
| 4. p0f | Passzív TCP SYN/SYNACK stackjel | Megfigyelhető forgalom és capture kell; OS/hálózati köztes elem nem fizikai ház. Helyben futtatható, új komponens; aktuális karbantartottság nem igazolt. [README](https://raw.githubusercontent.com/p0f/p0f/master/docs/README), [LGPL-2.1](https://raw.githubusercontent.com/p0f/p0f/master/docs/COPYING). Nem integráltuk. |
| 5. OUI-adatbázis | Szélesebb gyártólefedettség | Gyártó ≠ kategória; privát MAC, OEM és több termék téves következtetést okoz. Helyi adatfájl és frissítés kellene; újraterjesztési feltételeket nem igazoltuk, adatot nem csomagoltunk. [IEEE registry](https://standards.ieee.org/products-programs/regauth/). |
| 6. Feature ML / helyi könnyű inference | Több jel tanult kombinációja | Független címkézett korpusz, tanító/teszt szétválasztás, kalibráció és modelllicenc kell. Helyben megoldható, de a jelenlegi neighbour-only adatok nem különítik el a fizikai kategóriákat. [IoT Sentinel](https://arxiv.org/abs/1611.04880), [edge device identification](https://arxiv.org/abs/2110.13941). Publikált pontosság nem vihető át ide. |
| 7. Fingerbank | DHCP/OUI/egyéb jel adatbázisos egyeztetése | A nyilvános API kulcsot és külső lekérést igényel; on-prem külön termék. [API](https://api.fingerbank.org/api_doc/2.html), [hozzáférés](https://www.fingerbank.org/api-access/). Adatbázis/licenc nem került be, hálózati adatot nem küldtünk. |
| 8. Nmap / Wireshark | Aktív OS/service probe, illetve látható protokoll dekódolása | Nmap aktív vizsgálat nem engedélyezett; Wireshark önmagában nem osztályozási ground truth. Új capture/komponens nem indokolt. [Nmap OS detection](https://nmap.org/book/man-os-detection.html), [NPSL](https://nmap.org/npsl/), [Wireshark / GPL-2+](https://github.com/wireshark/wireshark/blob/master/README.md). |

Az elvetett módszerek CPU/RAM/tárhelyigénye **nem mért**; számszerű becslést nem
állítunk. Capture-alapú jelölteknél reprezentatív, engedélyezett csomagadat és
eszközönkénti referencia kell; ML-nél ezen felül független validációs halmaz.
A kiválasztott megoldás nem tárol instance-nevet/TXT-t vagy forgalmi tartalmat,
nem indít új lekérdezést, szolgáltatást vagy modellt. A helyi hirdetés továbbra is
hamisítható, ezért kategóriajavaslatból nem lesz identitás vagy enforcement-jog.

## R1 – bizonyított adatvesztés és javítása

A `FingerprintDiscovery.ParseMdns` korábban csak a szolgáltatástípusok
meta-enumerációját fogadta el. Az `_ipp._tcp.local PTR Office._ipp._tcp.local`
normál DNS-SD rekord elveszett. A hiba a collector parserében volt; a WPF-et
nem minősítettük ok nélkül hibásnak. A javítás előtt célzott reprodukció bukott.

Most mindkét rekordforma ugyanazt a normalizált service evidence-t adja.
IN class, illeszkedő service-suffix, nem üres instance és pozitív TTL szükséges;
a meglévő méretkorlátok és legfeljebb 300 másodperces frissesség megmaradtak.
Azonos mDNS provider többszöri állítása nem emeli High-ra a confidence-t.
A teszt parser → observation store → szerializált discovery DTO útvonalon
ellenőrzi az új jelet és a hiányzó DeviceId-t. A korábbi IPv4/IPv6, interface,
lejárat, IP-újrahasználat és merge/split védelmeket nem írtuk át.

## R2 – osztályozás és mérés

A `hybrid-v3.0` profil súlyai változatlanok. Csak a dokumentált pontos UPnP
szerepek bővültek; ismeretlen verzióból nincs wildcard-találat. A név nélküli
neighbour-only laptop, generikus workstation/renderer, lejárt vagy ellentmondó
evidence továbbra is Unknown. A megerősített kategória elsőbbsége megmarad.

A `RecognitionEvaluation` ugyanazon 20 szintetikus eseten mér előtte/utána.
Ez fejlesztői fixture, nem független fizikai ground truth és nem LAN-benchmark.

| Mérőszám | Baseline | Candidate |
|---|---:|---:|
| Konzervatív elvárt döntés | 17/20 | 20/20 |
| Szintetikus fizikai címkével egyező döntés | 10/20 | 13/20 |
| Unknown | 12/20 | 9/20 |
| Kiadott kategóriák közül fizikai címkével egyező | 7/8 | 10/11 |
| High javaslat / hibás High | 0 / 0 | 0 / 0 |
| 6000 meleg osztályozás ideje | 57,2216 ms | 70,6449 ms |
| Átlagos osztályozási idő | 0,009537 ms | 0,011774 ms |
| Folyamat CPU-idő a ciklusban | 78,125 ms | 62,5 ms |
| Szálon allokált byte | 28 205 176 | 29 744 488 |
| Harness folyamat working set | 55 734 272 byte | 56 115 200 byte |

Egy rövid futásból nem következik tartós CPU/RAM-előny vagy regresszió; a
working set a teljes .NET tesztharnessé. VRAM: nem használt, nincs GPU-inference.
High hibaarány 0 nevező miatt nem értelmezhető; nem állítunk kalibrált 0%-ot.
A kategóriánkénti TP/predicted/actual, precision/recall és minden eset a
`evaluation-baseline.log`, `evaluation-candidate.log` JSON sorában szerepel.

| Kategória | Baseline TP / javaslat / referencia | Candidate TP / javaslat / referencia |
|---|---:|---:|
| Phone | 0 / 0 / 1 | 0 / 0 / 1 |
| Tablet | 1 / 1 / 1 | 1 / 1 / 1 |
| Laptop | 1 / 1 / 3 | 1 / 1 / 3 |
| Computer | 1 / 1 / 2 | 1 / 1 / 2 |
| TV | 1 / 1 / 2 | 1 / 1 / 2 |
| Streaming | 1 / 1 / 1 | 1 / 1 / 1 |
| Console | 1 / 1 / 1 | 1 / 1 / 1 |
| Printer | 1 / 2 / 4 | 2 / 3 / 4 |
| Network | 0 / 0 / 2 | 2 / 2 / 2 |
| Speaker, IoT, Server (külön-külön) | 0 / 0 / 0 | 0 / 0 / 0 |

Precision = TP/javaslat, recall = TP/referencia; nulla nevezőnél nem értelmezett.
Az utolsó három kategóriában nincs referenciaeset, ott pontosság nem igazolt.

Egy ismert fizikai téves javaslat megmaradt: a nyomtatószolgáltatást hirdető PC
Printer/Medium lehet. Ez már a baseline-ban is jelen volt; a fixture szándékosan
megőrzi és beleszámolja. A protokoll szerepe nem fizikai osztályhitelesítés.
Discovery coverage és valódi identity merge/split hibaarány referencia-korpusz
nélkül **nem mérhető**; a szintetikus lifecycle teszt PASS nem helyettesíti ezeket.

## R3 – opcionális helyi AI döntés

Nem került be ML/LLM. A vizsgált helyi Ollama parancs/11434 tags endpoint nem
volt elérhető; modellt nem telepítettünk és nem indítottunk. Ez nem bizonyítja,
hogy a gépen máshol nincs modell. Valódi modell-összehasonlítás: NOT TESTED.
A korpuszban a neighbour-only laptop és név nélküli telefon azonos bemenettel
eltérő fizikai címkét kap: ebből determinisztikus modell sem adhat mindkettőre
biztos helyes választ. Mérhető általánosítási előny és független tanítóadat nélkül
új inference-komponens integrálása nem igazolható. A szabályos baseline javítása
mérhető három új fixture-döntést adott új komponens nélkül.

## R4 – WPF

A korábbi Devices és egyszerű Részletek/összecsukott Haladó diagnosztika maradt.
Új, külön lokalizált **Ellentmondó bizonyíték / Conflicting evidence** állapot és
rövid magyarázat készült. A megerősített kategória ezt felülírja; nem keverjük
össze a kategóriát, a provisional állapotot és a megbízható bindingot.
Kategóriamentés, jogosultság, policy és enforcement nem változott.

## R5–R7 – ellenőrzés és elfogadás

| Ellenőrzés | Eredmény |
|---|---|
| Célzott `--fingerprint-tests` | 49 csoport PASS |
| Teljes Core/Engine regresszió | 365 csoport PASS |
| HTTPS API/RBAC | 83 PASS |
| Headless WPF fingerprinting | 26 PASS |
| Tényleges WPF + pinned loopback HTTPS Engine | 91 PASS; HU/EN, sötét/világos, 150% DPI |
| Teljes solution Release build | PASS; 0 warning, 0 error |
| `git diff --check` | PASS |

A WPF-képek a privát `fingerprint-v3/wpf` könyvtárban vannak. A Devices és a
magyar alap Részletek képet vizuálisan is ellenőriztük; a modal képe a meglévő
nyitási animáció közben készült, ezért halványabb, nem kontrasztmérés.
Az izolált API/WPF fixture csak loopbacken figyelt. A discovery endpoint az
előre beadott szintetikus sorokon felül helyi passzív neighbour-adatot is
visszaadhat; ez nem a 20 címkézett mérési eset része és nem LAN-elfogadás.
A fixture és az egyetlen automatikus WPF-tesztpéldány szabályosan leállt.

Köztes ellenőrzési hibák: a nyitott felhasználói WPF zárolta a buildet; a
felhasználó bezárta, ezután ugyanott sikerült a build. Egy API-teszthívásból
hiányzott a kötelező output argumentum; helyes argumentummal a 83 ellenőrzés
átment. Ezek naplóit megőriztük, production kódot nem módosítottunk miattuk.

R0, R1, R2, R4, R5: **PASS a dokumentált fejlesztői/szintetikus hatókörben**.
R3: **PARTIAL** – a nem-integrálási döntés dokumentált, független ML/LLM
modellbenchmark és fizikai validáció hiányzik. R6: **PASS manuális kapukkal**.
A managed Orchestrator NO-GO változatlan; a kutatási és implementációs kapuk
kézzel értékeltek. Valós LAN: **NOT TESTED**; aktív refresh/scan nem történt.

## Candidate és reprodukálhatóság

Build befejezése: **2026-11-04 19:52:19 +01:00 (Europe/Budapest)**.
Projekt: `rc2/source/HostsGuardian.Wpf/HostsGuardian.DesignPrototype.csproj`,
Release / net8.0-windows; InformationalVersion:
`2.3.1-hybrid-v3-development-candidate`.

Runtime-könyvtár:
`C:\Users\Lacel\.codex\worktrees\hostsguardian-rc2-release-sync\HostsGuardian\rc2\source\HostsGuardian.Wpf\bin\Release\net8.0-windows`.

| Fájl | SHA-256 |
|---|---|
| HostsGuardian.V231.exe | `D68FFCE2D8E7CCCFA5FB20AE5CA4434B9C3864A86652E26445A5EEE02B2CD15C` |
| HostsGuardian.V231.dll | `6D37951CB5E72A412893E975875CC93DB34B9215C63313663FE97A75096B9545` |
| HostsGuardian.Core.dll | `888BE05C517AE7BE9BF6605A93213AE29B5748A3393210A622B21743B7C84341` |

A teljes dirty forrásállapotot, e feladat eltéréseit, governance-hash-eket,
runtime- és tesztbizonyítékokat a privát artifact-könyvtár
`candidate-manifest.json` fájlja rögzíti. Az EXE .NET apphost: a teljes meglévő
könyvtárból indítandó. A hash-jegyzék forrás/runtime azonosítás, nem két tiszta
környezetben bizonyított bitazonos build. Nincs commit, push, merge vagy deployment.

Reprodukció: `dotnet build HostsGuardian.sln -c Release --no-restore`;
`dotnet run --project rc2/source/HostsGuardian.RegressionTests -c Release --no-build -- --fingerprint-tests`;
ugyanott `--recognition-evaluation` adja a JSON mérést. A teljes regresszió kapcsoló
nélkül fut. API: `dotnet run --project rc2/tests/IntegrationChecks.csproj -c Release --no-build -- <private-output>`.
WPF: `--verify-fingerprinting <private-output>`, illetve friss `--wpf-fixture`
mellett `--verify-rbac <fixture.json> <private-output>` a meglévő projektekben.
Credentialt tartalmazó fixture-fájlokat ne publikálj.

Emberi elfogadás:

1. A teljes meglévő buildkönyvtárból indítsd a development candidate-et;
   jogosult, meglévő Engine-sessionnel aktív refresh nélkül vesd össze az API és
   Devices sorait. Rögzítsd a valós eszközlistát és az evidence-hiányokat.
2. Ellenőrizd a VivoBook, név nélküli Windows kliens, TV és legalább egy Unknown
   kategóriáját és Részleteit. Hiányos jelből indokolt Unknown elfogadható;
   print-server Printer javaslatát ne tekintsd fizikai bizonyítéknak.
3. Már regisztrált eszközön ellenőrizd a felhasználói kategória megmaradását és
   a HU/EN konfliktusmagyarázatot. Külön dönts a kiadási elfogadásról. Rollbackhez
   zárt alkalmazás mellett a megőrzött előző teljes runtime-archívum használható;
   ez nem forrás-visszaállítás és nem production-telepítési utasítás.
