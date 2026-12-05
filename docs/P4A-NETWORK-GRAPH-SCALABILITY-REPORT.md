# HOSTSGUARDIAN – P4/A NETWORK GRAPH & SCALABILITY REPORT

Lezárás: 2026. december 5. A megőrzött Windows-mérések 2026. december 1-jén készültek; a policy-befogadási kiegészítő audit december 5-én. **A P4/A vizsgálat és reprodukálható mérési csomag PASS. A termék skálázhatósági alkalmassága nem kapott általános PASS minősítést.** Konkrét korrekciós jelöltek REVISE, a történeti 86 DNS-elutasítás oka OPEN, a natív grafikus és production terhelési elfogadás UNVERIFIED. P3/C továbbra is lezárt PASS a korábban elfogadott hatókörrel és korlátokkal.

## 1. Friss repository baseline

Canonical repository, `dev/v3`; induláskor tiszta munkafa, HEAD és távoli ág: `d1661fd71d49f4daaf5c56bb81120b54b22d9b1b`. A december 5-i folytatáskor ugyanez a HEAD/távoli ág, kizárólag a jelen feladat addigi, még nem commitolt benchmark-könyvtárával. A termékforrás változatlan. Az AGENTS.md, CURRENT_STATE, ROADMAP, ARCHITECTURE, IDEAS_BACKLOG, KNOWN_LIMITATIONS és releváns P3/B–P3/C jelentések áttekintve. A végleges dokumentáció egységesíti az elavult aktuális P3/C státuszokat; a történeti bizonyítékokat megtartja.

Ez a fázis nem végzett production kiolvasást, hálózatfelderítést, deploymentet, restartot vagy konfigurációírást. A december 1-i P3/C szolgáltatásállapot történeti bizonyíték; nem állítjuk, hogy december 5-én újramértük. Orchestrator/Auditor futtatása vagy aktiválása, GOV módosítása és P4/B/P5 implementáció nem történt.

## 2. Jelenlegi architektúra és adatfolyam

```mermaid
flowchart TD
  K[Helyi adapter és kernel ARP/NDP bizonyíték] --> P[PassiveIdentityEvidence cache]
  D[Explicit bounded echo és multicast discovery] --> P
  M[mDNS és SSDP memóriacache] --> L[LanObservationStore]
  P --> L
  R[OS útvonalak és router PTR névcache] --> I[Infrastructure és identity projection]
  L --> C[DNS aggregátum korreláció]
  C --> I
  U[Mentett regisztráció és metaadat] --> I
  I --> T[Engine TopologyProjection.Build]
  B[Validált binding readback] --> T
  T --> S[Bounded helyi status JSON]
  S --> V[Monitor validate és signature]
  V --> G[Rendezett grid és GTK/Cairo rajzolás]
```

A discovery gyűjt bizonyítékot; az identity projection a regisztrációval korrelál; a gráfépítő snapshotot készít; a layout koordinátákat választ; a Cairo megrajzol. Ezek külön műveletek. A topológia nem hálózatfelderítő és nem DNS-végrehajtási jogosultságforrás.

Az infrastruktúra-forrás jelenleg helyi OS-konfigurációt, korlátozott router DNS/PTR névmegfigyelést és multicast szerepjelzéseket dolgoz fel. Nem teljes router kliens-/switchport-/AP-association API. A `TopologyProjection.Build` képes `AccessTopologyEvidence[]` fogadására, de az éles összekötésben a `LocalMonitorStatusPublisher.PublishOnce` **nem ad át access-tömböt**. Az access-benchmark ezért meglévő Core belépési pontot vizsgál, nem igazol telepített fizikai hálózati felderítést.

## 3. Konkrét algoritmusok, adatszerkezetek és forráshelyek

A sorhivatkozások a kiinduló, változatlan forrásra vonatkoznak.

| Réteg | Konkrét forrás / belépési pont | Tárolás, algoritmus, frissítés |
| --- | --- | --- |
| Passzív OS-bizonyíték | `rc2/source/HostsGuardian.Core/Services/PassiveIdentityEvidence.cs`, `Read`, `ReadBindingEvidence`, `ReadUncached`, `ParseBindingNeighbours` | Tömbcache közös gate alatt; 15 s diagnosztikai / 2 s binding cache-age; Linuxon bounded kernel parancs/ARP olvasás. A read idő nem tulajdonosi megerősítés. |
| Explicit discovery | `LanDiscoveryRefresh.cs:13`, `Targets`, `RefreshAsync`; `FingerprintDiscovery.cs:18,54` | Legfeljebb 254 cél, 16 echo worker, 6 s keret és percenkénti refresh; külön bounded mDNS/SSDP cache/TTL. Nem futtatva ebben a vizsgálatban. |
| Infrastruktúra | `rc2/source/HostsGuardian.DnsEngine/NetworkInfrastructureDiscovery.cs:28,98,137,142,169`, `RefreshAsync`, `MonitorAsync`, `Project`, `ApplyCached`, `Snapshot`; `RouterDnsNameReader.cs` | Semaphore-val sorosított refresh; immutable rekordállapot Volatile cserével; névcache, route/prefix ellenőrzés és round-robin célválasztás. A tiszta `Project` nem küld kérdést. |
| LAN session store | `LanObservationStore.cs:16,112`, `Observe`, `Correlate` | Dictionary: interface + MAC, MAC hiányában cím; fingerprinthez külön címkulcs. Lejárat, legöregebb megfigyelés eviction, rendezés, address lookup, klasszifikáció. A DNS-korreláció ismételt Any/Count keresés. |
| Identity | `DeviceIdentityProjection.cs:23,51`, `Hostname`, `Apply`; `RegisteredMacCorrelation.cs:8`, `Find` | Tömb/LINQ keresések és ismételt MAC-normalizálás a teljes registryben és observation tömbben. Mentett név/alias elsőbbsége; több tulajdonos, több MAC és hiányos evidence esetén association visszatartása. Nem binding producer. |
| DNS aggregátum | `DeviceDnsDiagnosticsStore.cs:34,52,75`, `Record`, `Outcome`, `Snapshot` | 64 forrás, tízperces 10 s bucketek; counter gate. A passzív provider I/O és a LAN/identity-projekció a counter lockon kívül fut. A gate-en belüli név/registry keresések továbbra is léteznek. |
| Teljes diagnosztika | `OperationalHealth.cs:89,100,121`, `EngineDiagnostics.Snapshot`, `EvaluateOnce` | `_snapshotGate` alatt teljes diagnosztika; az 1 s health ciklus, a publisher és API-olvasások ismét kérhetik. Nincs közös, verziózott topology-result cache. |
| Topológia | `TopologyProjection.cs:7–55`, `Build`; `Models/TopologySnapshot.cs` | `List<TopologyNode/Link/Network>`, végül tömbök. Registered sorok, provisional sorok, gateway/resolver és access csoportok teljes újraépítése. FirstOrDefault/Any/Count/IndexOf és GroupBy. |
| Publikálás/API | `LocalMonitorStatusPublisher.cs:26,58,80`; `ApiServer.cs:280,314` | 2 s status-publisher, teljes JSON és atomikus fájlcsere; discovery API további identity-projekciót is végez. A public API és status külön olvasási felület. |
| Monitor | `linux-monitor/monitor.py:64,213,342`; `monitor_core.py:20,62`; `topology.py:6,53` | 1 s polling, egy háttérworker; fájl/schema/PID/TTL validálás. Dictionary/set ellenőrzés; rendezett, négyszéles grid. |
| GTK/Cairo | `linux-monitor/topology_ui.py:40,91,103`, `render`, `show_details`, `draw` | Minden renderkor validálás és repr-signature; változatlan signature esetén lista/layout rebuild kihagyása. Változáskor teljes GTK-lista újraépítés. Rajzolás az éleken/csúcsokon iterál, koordinátát hash-mapből olvas. |

**Nincs DFS/BFS a jelenlegi topológiaépítőben, Monitor-projekcióban vagy grid layoutban.** Forrásellenőrzés és a teljes érintett kód olvasása ezt támasztja alá. A kutatási BFS/DFS új, elkülönített összehasonlítás, nem meglévő algoritmus javított változata.

`TopologyNode` stabil kulcsa Engine/registered DeviceId/session observation ID; `TopologyLink` külön From/To, Relationship, Confidence és idő; a `TopologyNetwork` nem policy group. DNS activity → Engine kapcsolat nem bizonyít fizikai útvonalat. Gateway path konfigurált, következtetett út; az upstream él aggregált Engine-használat. Az access-edge külön bizonyíték, a több szülő/technológia konfliktusa visszatartja az élt. Ciklikus adatot a builder nem jár be rekurzívan és nem old fel automatikusan.

## 4. Limitek, komplexitás és szűk keresztmetszetek

| Aktuális korlát | Érvényesítés / cél | Túllépés és jelzés |
| --- | --- | --- |
| Passzív sorok 64; binding teljes kernel lista <64 | `PassiveIdentityEvidence`; bounded bemenet, fail-closed binding | A display cache csonkolhat. Bindingnál a >=64 soros lista nem teljes/elfogadható bizonyíték; ez biztonsági feltétel, nem egyszerű UI-limit. |
| LAN store 64 sor, 128 input/batch, 8 evidence/sor | `LanObservationStore.Observe`; memóriavédelem/session lifecycle | Régi LastObserved sor eviction; multicast nem szorít ki neighbor evidence-t. 10 perc után expiry. `EvidenceOmitted` a soron belüli veszteséget mutatja; store-eviction/input-truncation külön számláló nincs. Az egyenlő timestamp nem LRU-sorrend. |
| Fingerprint 128, classification memory 64 | `FingerprintDiscovery`, `ClassificationMemory` | Lejárat és bounded replacement; a 24 órás klasszifikációs emlék nem jelenlét vagy binding. |
| Topology 128 node, legfeljebb 127 registered az Engine mellett | `TopologyProjection.Build` | Registered előbb; provisional a maradék helyen. `OmittedNodes` csak registered/provisional kimaradást összesít; későbbi infrastructure/gateway/resolver kimaradása nem teljes körűen számlált. |
| 256 link | `links.Take(256)` | Végső tömb csonkolódik, `OmittedLinks` számlálja a már felépített többletet. A korábban skipelt access nem kerül bele a számlálóba. |
| 64 network | `networks.Take(64)` | Nincs OmittedNetworks mező; node.NetworkId hivatkozás nem kerül együttesen csonkolásra. Reprodukált konzisztenciahiba, lásd 9. fejezet. |
| Access input 128, gateway/resolver 8–8 | Builder bemeneti határok | Csak a beengedett prefix/sorrend kerül feldolgozásra; nem minden kihagyást mutatnak az omission-számlálók. |
| Router PTR 16 kérdés/perc, 4 párhuzamos, 500 ms; cache 96 | `NetworkInfrastructureDiscovery` | Rotáló részhalmaz, ötperces névtörténet. Nem teljes infrastruktúra-gráf. Snapshot legfeljebb 64 infrastruktúra-sor; helyi adapterek 16. |
| Helyi teljes status 131072 byte | `SerializeBounded`; Monitor `MAX_BYTES` | Először teljes Topology=null, aztán LAN evidence/sor kompaktálás; végül íráshiba. Graph hiánya nem jelent üres hálózatot. A teljes publisher byte-fallback költségét nem mértük. |
| Registry 4096 névleges sor, de schema 3/4 teljes policy 49152 byte; API body 65536 byte | `PolicyCanonicalization.cs:11,48`; `ApiServer.cs:19` | A byte-keret sokkal előbb elfogyhat. A fixture 10/50/100 sora átmegy a valódi canonicalizáláson, 250/500/1000 sora nem. Ezek közvetlen Core-stresszbemenetek, nem befogadott production policy-k. |

A korlátok indokoltan védenek memóriát, API-envelope-ot és bizonyítékteljességet; a konkrét értékekhez a forrás nem ad 1000 eszközös teljesítmény-SLA-t. A mostani mérés kimaradást és költséget mutat, **nem igazol limitemelést**.

Jelölés: P registry, O observation, F fingerprint, D DNS-forrás, B binding, A access evidence, V node, E él, K network; a soron belüli evidence külön bounded tényező. Identity projection körülbelül O(O·P + O²) normalizálással/allokációval, csoporttagság további költségével. `Correlate` ismételt LAN-tulajdonos keresése worst case O(O²·D), korai Any-kilépéssel. A store osztályozása F és más sorok vizsgálatát ismétli; egy dictionary önmagában nem teszi az egész eljárást lineárissá. Topology: O(min(P,127)·(O+B) + A·(O+V+K) + P + O), evidence-tényezőkkel; output O(V+E+K). A policy továbbra is növelheti az előző identity lépcső költségét, miközben a rajz már plafonon marad.

A Monitor-validálás bounded mezőhosszak mellett O(V+E+K), a positions O(V log V), a signature O(serializált node/link méret), draw nagyjából O(E+V·K) a node-onkénti network-name keresés miatt. Details egy node és az összes él keresése; click az összes téglalapot vizsgálja. A grid nem hierarchikus graph algorithm és nem stabil layout szerződés.

Lock-határok: LAN megfigyelés/classification saját gate alatt; infrastruktúra refresh semaphore + Volatile snapshot; teljes diagnosztika `_snapshotGate`; DNS-bucketek külön `_gate`. Az OS provider I/O nincs a DNS counter gate alatt, de a passzív cache saját gate-je OS-olvasás alatt is foglalt lehet. Binding store immutable, címmel indexelt snapshotot publikál; a gráf nem helyettesítheti azt. Konkurens contention/CPU quota/FD viselkedés ebben a mérésben nem mért, ezért az ilyen hatások csak forrásból levezetett vizsgálati jelöltek.

## 5. Benchmark-metodológia

[Harness és parancsok](../benchmarks/p4a/README.md), [eredménymanifest](../benchmarks/p4a/results/20261201-windows/manifest.json), nyers adatok ugyanott. Egy Windows munkaállomás: Ryzen 7 8845HS, 8 mag/16 logikai processzor; .NET 8.0.17, Python 3.11.9, monotonic QueryPerformanceCounter. Seed 20261201; öt warmup, 200 minta/timing case. Hat méret × tíz eset: csillag, switch-hierarchia, több hálózat/gateway, izolált komponensek, ciklus/konfliktus, hiány/lejárat, csatlakozás/eltűnés, relink, 80%-os és 1%-os változás.

Három elkülönített réteg:

1. Valódi Core-metódusok változatlan limitekkel, injektált üres fingerprint providerrel. Cold store batch, DNS correlation, identity, publisher-shape topology, access-seam topology és JSON külön. A nagy policy-k közvetlen stresszfixture-ök; a december 5-i canonical audit ezt külön jelzi a `policy-budget.jsonl`-ben.
2. Kiterjesztett, típusos Python kutatási modell 1000 device-ig, saját ground truth-val és két frame-mel. Teljes hash-indexes rebuild, BFS, iteratív DFS, Union-Find rebuild, delta és layout-számítás külön. A delta patch előállítása, teljes snapshot serialization és atomikus több-reader publikálás nem része a delta időnek.
3. Source-alakú DNS admission szimuláció és valós coroutine-scheduling szintetikus sleep upstreammel; nincs socket vagy külső upstream. Virtuális késleltetés, a modell futási ideje és a coroutine faliórája külön adatmezők.

A C# thread-allokáció és műveleti wall time nem tartalmazza a JSONL-logolást, a process CPU-block igen. Heap/working set nem per-call allokáció. Python tracemalloc külön instrumentált hívás net/peak értéke, nem kumulatív allokáció vagy teljes process RSS; ezt a [Python dokumentáció](https://docs.python.org/3/library/tracemalloc.html) szerinti különbséget megtartjuk. P99 csak >=200 mintánál szerepel; ez esetenként kb. két tail minta, nem stabil SLO vagy konfidenciaintervallum. A coroutine CPU-érték kis futásoknál a timer felbontása miatt nulla is lehet, ami nem bizonyít nulla CPU-költséget.

Nincs CPU-affinity/frekvenciarögzítés, háttér-desktop zaj megmaradt. A Python hash seed az eredeti futásban nem volt rögzítve; a generált fixture seed igen. A végső Monitor helper-időzítések egy része átfedett a DNS-modell első futásával; a végleges DNS-készlet később újrafutott egy szemantikai fixture-javítás után. Nyers adatok és ezek a korlátok megmaradtak. Natív GTK widget/Cairo paint, valódi discovery-sebesség, Engine hot-path throughput és production kapacitás nem következik az in-memory eredményekből.

## 6. Nyers eredmények és reprodukálhatóság

Összesen **207400 nyers timing minta**, nem ennyi egyedi teszt: Core 72000, index 24000, Python graph/Monitor 107800, DNS model execution 3600. Emellett 60 coroutine-próba teljes késleltetési listája. Gzip JSONL, teljes összefoglalók, source Git blobok és fájlonkénti SHA256 a mérési csomagban. A benchmarkok nem részei a solutionnak/production compositionnak.

Csillagfixture, P registry és legfeljebb 64 megőrzött observation; külön lépcsők P50 ms:

| P | Store | DNS korreláció | Identity | Publisher-shape Build | Topology JSON | Hiányzó registered node |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10 | 0.3541 | 0.0259 | 0.3237 | 0.0413 | 0.1075 | 0 |
| 50 | 0.9678 | 0.4022 | 3.9482 | 0.0741 | 0.2423 | 0 |
| 100 | 0.7586 | 0.4212 | 7.7470 | 0.1137 | 0.3030 | 0 |
| 250* | 0.6774 | 0.4004 | 16.4575 | 0.1330 | 0.2892 | 123 |
| 500* | 0.6494 | 0.3931 | 31.3989 | 0.1310 | 0.2831 | 373 |
| 1000* | 0.6828 | 0.4177 | 59.2720 | 0.1289 | 0.2422 | 873 |

`*` A fixture policy a teljes byte-budget miatt nem befogadható; közvetlen projector-stressz, változatlan observation/topology limitekkel. A P100-nál elveszett 36 observation nem jelent 36 hiányzó regisztrációs node-ot: a mentett sorok megmaradnak, csak bizonyítékuk hiányos. P1000-nél 872 inputot a batch nem olvas, a 128-ból 64 sor marad, és a gráf 127 regisztrációt jelenít meg az Engine mellett. A lapos Build-idő tehát **nem teljes hálózat skálázhatósága**. A mediansorok összege nem mért end-to-end idő.

A P100 identity P95/P99 9.8850/11.5391 ms, átlagos thread-allokáció 9985720 byte/hívás; a P1000 stressz 65.3520/71.3404 ms, 75419320 byte/hívás. A cached index-prototípus P1000 stressz P50 0.1070 ms, P95 0.1696, 174888 byte/hívás; az index felépítése külön P50 0.5789 ms, 870952 byte. Külön process-runok, ezért nem gyártunk univerzális speedup-ígéretet. A 60 fixture és hét adversarial eset teljes serializált projector-outputja egyezett; az index nem ad validált bindingot és nem kész production cache.

Kiterjesztett Python modell, 1000 device (1002 node), P50/P95 ms és külön hívás traced peak:

| Művelet | 1% változás P50 / P95 | 80% változás P50 / P95 | 1% traced peak |
| --- | ---: | ---: | ---: |
| Indexed full rebuild | 2.7715 / 4.6078 | 2.8909 / 4.4823 | 635800 byte |
| Delta apply | 0.0860 / 0.1991 | 9.4079 / 14.6287 | 7728 byte |
| BFS, undirected connectivity | 0.4609 / 0.8178 | 0.3675 / 0.5274 | 44272 byte |
| Iteratív DFS, ugyanaz a feladat | 0.4514 / 0.7254 | 0.3520 / 0.6208 | 44272 byte |
| Union-Find rebuild | 1.3962 / 2.7839 | 1.3115 / 2.0420 | 52728 byte |

Az 1%-os delta 40 régi/új evidence-munkát érintett a 2000-es full scan helyett; 80%-nál 3200-at. Minden kiterjesztett esetben az independent oracle-hoz képest 0 hiányzó node/él és 0 hibás él, a konfliktus miatt szándékosan visszatartott kapcsolatok nem hamis hiányok. Azért állítható ez, mert a tartalom és az adjacency ellenőrzött, nem pusztán kiírt nulla számláló. Az expiry/random mutation/bridge deletion tesztek is sikeresek. A timing nem tartalmazza a több-reader konzisztens publikálás árát. BFS és DFS különbsége itt nem meggyőző; nem hirdetünk győztest.

A valódi Monitor validator 60 generált Core snapshotból 59-et elfogadott, egy multi-network esetet helyesen visszautasított; külön boundary-fixture szintén visszautasított. Ez két **termék-konzisztenciahiba reprodukciója**, nem két elfogadott rajz. A P1000-címkéjű, de 128 node-ra vágott csillagoutput Monitor validate P50/P95 6.3014/8.3936 ms; signature 0.7709/1.3927 ms. Az 1000 device-ot átengedő kutatási grid függvény 0.5147/0.8384 ms, ez nem 1000 node-os natív Monitor-elfogadás. A churn-fixture-ben a replacement ID-k ugyanazokat a lexikális helyeket foglalták el, ezért mindkét layoutnál 0 common-node elmozdulás: ebből stable-layout előnyt nem állítunk.

## 7. Algoritmikai alternatívák és döntési mátrix

| Alternatíva | Feladat és elméleti költség | Dinamikus viselkedés, kompatibilitás és költség |
| --- | --- | --- |
| Hash-indexelt adjacency és identity index | Felépítés O(V+E), tárolás O(V+E); normalized policy-MAC index O(P) | Illeszkedik az immutable Engine-readbackhez. Több tulajdonost/multiplicitást tároljon, ne „last writer wins”. Elsőként a bizonyított ismételt lookupot célozza; revision/cache invalidation szükséges. |
| Teljes indexed snapshot rebuild | O(V+E), új snapshot O(V+E) | Egyszerű, atomikus és jól tesztelhető; nagy churnnél a prototípusban jobb. Kis deltánál újrafeldolgozás/GC, de bounded hálózatnál továbbra is ésszerű alap. |
| Inkrementális / delta projection | Tipikusan O(Δ + érintett csoportok + lejáratok·log E); worst case full graph | Reverse index, TTL-heap, támogatási reference count kell. Expiry és deletions működhetnek, de tombstone/üres index compaction, epoch/CAS és reader isolation nélkül nem telepíthető. Magasabb karbantartási költség. |
| BFS | Reachability, rétegek, nem súlyozott legrövidebb utak; O(V+E), O(V) scratch | Jó Inspector/focus-hop feladathoz. Nem épít gráfot, nem validál fizikai evidence-t és nem layout-helyettesítő. Iteratív queue, ciklusnál visited-set. |
| Iteratív DFS | Reachability/komponensek, külön directed visitorral ciklusvizsgálat; O(V+E), O(V) scratch | Mély hálózatnál nincs process call-stack kockázat. A benchmark csak undirected komponenseket mér, nem directed cycle classifier-t. |
| Rekurzív DFS | Ugyanaz az elméleti O(V+E), O(V) stack | Egyszerű kis gráfnál; mélység/stack érzékeny, nincs mérésből igazolt előnye. Nem implementáltuk pusztán a felsorolás kedvéért. |
| Union-Find | Monoton élhozzáadásos komponensek, amortizált közel konstans union/find; O(V) tárolás | Nem őriz útvonalat, irányt vagy bizonyítékot; egyszerű DSU nem kezeli a törlés miatti komponensszakadást. Ehhez rebuild/dinamikus connectivity kell. Itt nem általános gráfmodell. |
| Kombinált megoldás | Revision-index + immutable snapshot; kis változásra delta, nagyra rebuild | A mérés ezt indokolja vizsgálati iránynak. Pontos váltási küszöb nincs kalibrálva két változási arányból; nem vezetünk be találomra százalékot. |

A traversal költségeket a [Boost BFS dokumentáció](https://www.boost.org/doc/libs/latest/libs/graph/doc/html/graph/algorithms/traversal/breadth_first_search.html) és a [DFS-alapú cycle detection leírás](https://www.boost.org/latest/libs/graph/doc/html/graph/algorithms/cycle_detection/cycle_detection_overview.html) támasztja alá; a hozzáadásos Union-Find felhasználást és költséget a [Boost incremental components](https://www.boost.org/doc/libs/latest/libs/graph/doc/html/graph/algorithms/connected_components/incremental_components.html). Ezek algoritmikai referenciák, nem bevezetett függőségek.

Explicit döntési súlyok későbbi termékdöntéshez, összesen 100%:

| Szempont / súly | Indexed full snapshot | Delta + full fallback | Traversal/DSU szerepe |
| --- | --- | --- | --- |
| Pontosság 20% | Egyszerű teljes összevetés | Oracle/delta/expiry tesztek és atomikus publikálás kell | Nem dönt evidence-igazságról |
| Teljesség 15% | Budget/omission szerződés nélkül nem javul | Ugyanaz a szerződés kell | Nem állít helyre levágott inputot |
| Frissítési sebesség 10% | Nagy churnnél kedvező mérés | Kis deltánál kedvező mérés | Külön kéréshez, nem minden tickre |
| CPU 10% | Ismételt scan | Dirty-set és TTL kezelés | BFS/DFS hasonló; DSU itt drágább rebuild |
| Memória 10% | Új snapshot-allokáció | Több tartós index, compaction szükséges | O(V) scratch / DSU |
| Hálózati költség 5% | Ebben a modellben 0 | Ebben a modellben 0 | Discovery-költségtől független |
| Skálázhatóság 10% | O(V+E), bounded publication | Δ-érzékeny, worst case full | Feladatspecifikus O(V+E) |
| Biztonság/konzisztencia 10% | Immutable generáció könnyebb | Régi epoch, delete/expiry veszély; kötelező gate | Nem identity authority |
| Karbantarthatóság 5% | Alacsonyabb | Magasabb: invalidation/indexek | BFS/DFS egyszerű, DSU deletion bonyolult |
| Vizuális stabilitás 5% | Stable ID és layout cache külön kell | Dirty subgraph segíthet | Nem garantál koordinátastabilitást |

Pontosság és biztonság kötelező elfogadási kapu, nem kompenzálható sebességgel. Nem számolunk látszólag pontos összesített pontszámot eltérő feladatokból és nem mért production tulajdonságokból. A súlyok előzetes mérnöki prioritások, nem numeric confidence scoring a jelenléthez.

## 8. DNS admission/backpressure – külön vizsgálat

Forrás: `DnsProxyServer.cs:105–173`, `TcpDnsServer.cs:60–153`, `EngineSettings.cs:14–31`, `UpstreamDnsForwarder.cs:40–139`, `DnsRequestProcessor.cs:44–84`, `RequestBindingRefresh.cs:10–67`, `DnsTelemetry.cs:60–104`.

UDP: egy receive owner, tracked Task-lista, default 16 slot (validált 1–64). Elkészült taskok reap, megtelt állapotban a **legújabb fogadott datagram eldobása**, nincs alkalmazásszintű várakozási sor. A Received már nőtt, a CapacityDropped a Rejected része. A kernelbe el sem jutó / onnan kimaradó datagram külön, nem mért esemény. Az app drop nem backpressure a UDP-kliens felé. A slot feldolgozás/upstream/válaszküldés végéig foglalt.

TCP: 16 kapcsolat, listen backlog 16; kapacitás felett az acceptelt kapcsolat záródik és külön connection-reject számláló nő. Ez nem received DNS-kérés. Kapcsolatonként soros framing; 30 s read és write deadline. Az idle kapcsolat is helyet foglal. A 30 s read határ nem teljes upstream/connection deadline.

Upstream: új UDP socket/attempt; 10–10000 ms timeout, 0–2 retry, opcionális második endpoint; legfeljebb hat soros attempt. Elméleti timeout-keret akár 60 s/request, nem mért átlag. Legfeljebb nyolc hibás válasz/attempt; endpoint és DNS response correlation ellenőrzés. A request binding refresh külön legfeljebb 200 ms-os, megosztott receive-only ablakot foglalhat a feldolgozás előtt. A default UDP16 + aktív TCP16 egyszerre legfeljebb 32 upstream-attempt socketet jelenthet e részútvonalon; ez nem teljes process-FD limit. Nincs ebből igazolt CPU-kvóta: bounded concurrency mellett a gyors receive/drop út is fogyaszthat CPU-t. Ezt nem magyarázza meg egy graph-algoritmus.

Virtuális upstream: 1000 arrival, 16 worker; expiring queue 32/20 ms; az illusztratív kernel queue 64 **modellfeltevés**. `Siker / reject / queue-expiry`, virtuális siker-P95:

| Profil | Drop-new | Queue32 + deadline | Receive-pause/kernel64 modell |
| --- | --- | --- | --- |
| Steady: 1 ms service, 1 ms arrival | 1000 / 0 / 0; 1 ms | 1000 / 0 / 0; 1 ms | 1000 / 0 / 0; 1 ms |
| 1000-es burst, 20 ms service | 16 / 984 / 0; 20 ms | 16 / 952 / 32; 20 ms | 80 / 920 / 0; 100 ms |
| 0.1 ms arrival, 20 ms service | 80 / 920 / 0; 20 ms | 96 / 824 / 80; 39.9 ms | 144 / 856 / 0; 100 ms |
| 5% 200 ms tail, különben 1 ms | 405 / 595 / 0; ~1 ms | 430 / 510 / 60; 19.7 ms | 466 / 534 / 0; 158.8 ms |

Hat sikertelen 100 ms attempt esetén 0 siker mindhárom stratégiánál; drop/queue 96, kernelmodell 480 upstream attemptet dolgoz fel, tehát a várakozás felesleges munkát is növelhet. Az idle TCP-modell lejárt slotokat, **nulla upstream attemptet** számol; nem nevezi őket failed DNS-kérésnek.

A valós coroutine-próba 128 arrival/16 workerrel, tíz ismétléssel: 20 ms szintetikus sleep service mellett drop 16 és queue 48 admission, medián futás 26.37 / 74.98 ms; 100 ms service mellett 16 / 48, 102.75 / 313.60 ms. Az async queue itt deadline nélküli, tehát nem azonos a virtuális 20 ms-os queue-val. Az 1 ms-os esetben mindkettő 128-at kiszolgált a scheduler ütemezése mellett. Ezek research scheduling eredmények, nem Engine vagy UDP QPS, nem mért külső RTT. A sor több munkát engedhet be, miközben növeli a latencyt, memóriát és lejáró/felesleges kéréseket.

Javaslat: külön kontrollált Engine/loopback upstream mérési terv kell a request-deadline, bounded fair queue/drop és kernel-loss instrumentálás összevetéséhez, állandó worker-limittel. A valódi Engine DNS-admission alternatíváinak runtime összehasonlítása **UNVERIFIED** ebben a modellalapú fázisban. Nincs production változtatás vagy automatikus queue-bevezetési döntés. A történeti **86 elutasítás tényleges oka OPEN**.

## 9. Bizonyított problémák és hipotézisek

| Megállapítás | Bizonyíték / minősítés |
| --- | --- |
| Ismételt identity scan/normalizálás allokációs költsége | Forrás + pontos Core timing/allokáció; PASS megfigyelés. Az index-prototípus ígéretes, production invalidation/konkurencia elfogadás nélkül REVISE. |
| 64 network után dangling NetworkId | Valódi Build, 100 közvetlen observation: 37 dangling; a valódi Monitor `Unknown network membership` hibával elutasít. A bounded store-on átvezetett multi-network P100 esetben is reprodukált. Javítandó szerződés REVISE; a jelenlegi publisher nem ad ilyen access inputot, ezért nem állítunk élő incidenst. |
| Gateway omission nem teljesen számlált | 127 registered + Engine; új gateway kimarad, OmittedNodes=0. Külön boundary assertion; REVISE. |
| Link-limit tényleges csonkolása | 126 DNS él + 8 létező node-ra mutató gateway path + 126 access = 260; output 256, OmittedLinks=4. PASS reprodukció. |
| Access elvesztése node-plafonnál | A builder akkor is skipelhet access-frissítést, ha a parent már létezik, mert korán ellenőrzi a nodes.Count>=128 feltételt; ground truth számlálja, OmittedLinks nem feltétlenül. REVISE jelölt. |
| Render signature nem tartalmaz networks-metaadatot | A valódi AST signature network-name-only változásra azonos. A render source korán visszatér és nem kér új draw-t; átmeneti stale label lehetséges, más esemény újrarajzolhatja. Natív tünet nem mért; forrásfeltétel PASS, GUI-hatás UNVERIFIED. |
| Snapshot byte-budget teljes gráfot elhagyhat | Forrásból igazolt fallback; adott teljes runtime snapshotok küszöbe és ára UNVERIFIED. |
| Hosszú lock/OS/diagnosztikai munka okozta régi DNS-drop | Lehetséges vizsgálati hipotézis; nincs oksági minta. OPEN, nem a 86-os eset megoldása. |

## 10. Javasolt gráfarchitektúra

Első lépés normalizált, revision/instance-kulcsú registry-index és observation reverse-index, a többes tulajdonosi konfliktus megőrzésével. Engine-owned, immutable evidence graph snapshot; külön fizikai access, konfigurált/logikai és DNS relációrétegek. Stable node/evidence ID, külön source revision, observation timestamp, read timestamp, expiresAt és capture epoch. Cím/name nem válik tartós DeviceId-vé.

Egy writer építsen konzisztens generációt; readers immutable snapshotot kapjanak. Először indexed full rebuild, önálló omission-szerződéssel. Node/edge/network csonkolás közös closure-szabályt használjon: ne maradjon dangling reference; ne lehessen a csonkolt adatot teljesnek jelölni. Külön input-truncated, eviction, retained-history, omitted-node/link/network és whole-graph-unavailable indok kell. A bindinghoz szükséges completeness gate marad külön és fail-closed.

Később dirty-set + TTL-heap, kis delták és lokális újraszámítás, periodikus full reconcile és nagy churn/fault esetén full fallback. Kötelező bounded tombstone/index compaction; a jelen prototípus ezt nem valósítja meg. Cache invalidation: policy instance/revision, observation generation, binding expiry/generation, infrastructure snapshot revision, source TTL és layout-affecting mezők. Csak timestamp-alapú újrapublikálás nem indokol topology-layout rebuildet. Hálózati membership/label és omission változás viszont nem maradhat ki a signature-ből. Full serialization és atomic publish költségét is mérni kell a következő elfogadásban.

## 11. Közös presence-modell – csak terv

Engine-authoritative `PresenceProjection` a WPF Devices/Details és Monitor Topology/Device DNS részére; azonos schema/generation/reason. Jelenlét `Online/Offline/Unknown`, ettől független aktivitás `Active/Idle/Unknown`. Külön DNS activity, kategória, registration és DeviceId-binding; nincs összemosott numerikus confidence.

| Mező / esemény | Követelmény |
| --- | --- |
| Online | Előre meghatározott, friss pozitív hálózati/jelenléti evidence és forrásindok. DNS-számláló önmagában ne írja felül a presence dimenziót. |
| Offline | Megbízható, célhoz kötött disconnect/down evidence és szabályozott freshness; puszta megfigyeléshiány nem elég. |
| Unknown | Hiány, lejárat, konfliktus, elégtelen infrastruktúra vagy részleges coverage. Ez marad biztonságos alap. |
| Last Seen / Last Online | Valódi observation vs pozitív online-megerősítés külön; readAt nem frissítheti őket. Out-of-order/epoch-váltás tesztelendő. |
| Csatlakozás/leválás | Forráshoz/generációhoz kötött esemény; átmeneti cache-hiányból ne szülessen hamis disconnect. |
| Wi-Fi/Ethernet/Unknown | Az érintett eszköz access evidence-e, nem a megfigyelő interfész típusa. |
| Megőrzés | Registered/offline/unknown eszköz nem tűnik el a felhasználói listából; provisional TTL és történeti jelölés külön. |

Nem készült teljes presence rendszer vagy új identity/binding szabály.

## 12. P4/B vizualizációs követelmények – nem implementáció

Saját, hierarchikus, UniFi ihletésű nézet; compound/group nodes, semantic zoom, minimap, pan/zoom, collapse, Focus Mode, Device Inspector és rétegenkénti Topology Diff. Független adat/projekció/layout/render rétegek. Stable ID és pozíciómegőrzés; kis változásnál dirty subgraph, rendezett komponenspacking; ciklus ne törjön bejárást és ne legyen automatikusan fizikai lánccá alakítva. Nagy hálózatnál virtualization/viewport-culling és aggregate szint kell, az elrejtett/omitted mennyiség látható jelzésével.

Ethernet folytonos, Wi-Fi szaggatott, Unknown pontozott; confidence/freshness más jelölést kapjon. A jelenlegi Cairo confidence-alapú dash tehát nem az új access-konvenció. Történeti hostname minden megfelelő nézeten explicit jelölést kapjon, a mentett név elsőbbségével. Node/gateway/logikai network/policy group/DNS út külön jelentés. Inspectoronként indok, forrás, idő, expiry, konfliktus és coverage; hiányzó adat ne legyen „nincs eszköz” állítás.

Külső layout-opciók kizárólag dokumentációs összevetése: [Graphviz dot](https://graphviz.org/docs/layouts/dot/) irányított, réteges rajzhoz jó jelölt, a termékbeli pozícióstabilitást külön kell igazolni. [ELK Layered](https://eclipse.dev/elk/reference/algorithms/org-eclipse-elk-layered.html) compound graph/port/edge-routing támogatása releváns, interaktív opciói sem helyettesítik az adatmodell és mentett pozíciók szerződését. Saját anchored grid/forest kevesebb függőséget jelent, összetett ciklus/port-routing ára viszont saját karbantartás. Egyiket sem telepítettük vagy mértük layout-versenyben. Függőség és tényleges UI külön döntés, elfogadott vizuális referencia után. P4/B nem indult el.

## 13. Implementációs és karbantartási költségbecslés

Mérnöki becslés egy, a kódot ismerő fejlesztőre, nem mért ráfordítás vagy határidőígéret:

| Lehetséges külön jóváhagyandó csomag | Becsült munka | Folyamatos költség/kockázat |
| --- | --- | --- |
| Identity index + revision invalidation + összehasonlító regresszió | 2–4 munkanap | Közepes; minden identity/registration séma változásánál oracle/conflict esetek frissítése. |
| Truncation closure, omission schema és renderer invalidation | 2–4 nap | Közepes; Engine/Monitor contract kompatibilitás és byte-budget tesztek. |
| Immutable graph + delta/full reconcile + bounded compaction | 5–10 nap | Magas; TTL/epoch/delete/concurrency tesztek, két útvonal tartós karbantartása. |
| DNS-admission valódi izolált Engine kísérlet/instrumentálás | 2–4 nap | Közepes; scheduler/OS/socket és deadline-mátrix. Nem production rollout. |
| Presence contract és közös olvasási projekció következő fázisban | 3–6 nap | Magas; hiteles forrás és Offline feltételek nélkül csak Unknown állítható. |
| P4/B elfogadott referencia utáni layout/render integráció | 5–12 nap | Magas; natív GTK, DPI, culling, accessibility és vizuális stabilitás. |

Függőségek/átfedések miatt ezek nem automatikusan összeadható tervszámok. Többplatformos natív elfogadás és production rollout külön keret.

## 14. Módosított fájlok, tesztek és Git-állapot

Új, elkülönített `benchmarks/p4a`: Core probe csproj/Program/IndexedIdentity, Python graph/DNS harness, research tests, publication packager, README és csak szintetikus results. Új jelen jelentés; CURRENT_STATE, ROADMAP, ARCHITECTURE, IDEAS_BACKLOG, KNOWN_LIMITATIONS aktuális összefoglalóinak frissítése. Root solution, rc2/termékforrás, Monitor runtime, konfiguráció és GOV változatlan.

Releváns validáció: benchmark Release build PASS, 0 hiba, hat meglévő Core CA1416 figyelmeztetés az első buildben; hat research unittest PASS, köztük 80 lépéses random oracle sequence; 60+7 C# indexed compatibility PASS; hálózat/link/gateway határreprodukciók PASS; tényleges Monitor validator összevetés a fent jelzett ismert visszautasításokkal. A prototípusban észlelt forráscsoport-váltási sorrendhibát a random teszt megfogta, kétfázisú update javította; a javított kódot mértük. Az idle TCP fixture címkézését korrigáltuk, végleges DNS-adatok újramérve. A korábbi terméksuite-ok indokolatlan ismétlése nem történt.

A fájllista-, diff-, adatvédelmi-, hivatkozás- és manifest-hash ellenőrzés PASS. A `verify_results.py` mind az 1037 timing case 200 mintájából újraszámolta a közölt percentiliseket, összesen 207400 nyers mintát ellenőrizve. A forrásblobok egyeznek a változatlan baseline-nal. Csak validált benchmark/dokumentáció kerül `dev/v3`-ra; a végső commit/távoli SHA az átadásban és a privát bizonylatban szerepel, nem írjuk bele előre saját commitazonosítóját a jelentésbe.

## 15. Tool Scope tényleges használata

Helyi forrás/docs olvasás és rg keresés; Git baseline/diff és engedélyezett dokumentáció/benchmark commit/push; .NET build és explicit Core hívások; Python standard library fixture, statisztika, gzip és hash. Helyi CPU-típus lekérdezése kizárólag környezetleíráshoz. Web csak elsődleges algoritmus/layout és Python dokumentációhoz; nincs külső rendszer a saját terméklogika helyett. Nincs SSH, production API, böngésző/app vezérlés, titok/userstore/runtime-adat olvasás, valódi DNS upstream, discovery, új tesztfiók vagy szolgáltatásművelet. A nyers adatok generált fixture-ök, nem korábbi production snapshotok. Nem futott Orchestrator/Auditor; az AGENTS és a feladat explicit határai vezérelték a munkát.

## 16. Minősítések

| Terület | Minősítés |
| --- | --- |
| P3/C korábbi lezárás | PASS, megőrzött hatókör/korlátok |
| P4/A source architecture, algoritmus- és limitfeltárás | PASS |
| Reprodukálható izolált harness / szintetikus nyers adatok | PASS a megadott módszertani korlátokkal |
| Kutatási index/delta ground truth egyezés | PASS a lefedett esetekre, nem production-ready |
| Network-reference truncation, omission és signature szerződés | REVISE jelöltek; termékjavítás nincs |
| 1000 device teljes production támogatás | UNVERIFIED; a fixture policy byte-budgeten kívül van |
| Valós Engine backpressure-alternatívák / GTK paint / tartós concurrency | UNVERIFIED |
| Történeti 86 DNS reject és teljes kliens DNS coverage | OPEN |
| P4/A végrehajtását akadályozó feltétel | Nincs BLOCK |

## 17. Konkrét következő implementációs javaslat és megállás

Külön felhatalmazásra javasolt első csomag: **semantikamegőrző identity-index + teljes snapshot konzisztencia/omission szerződés**, friss revision invalidation tesztekkel, változatlan terméklimitekkel és binding feltételekkel. Először a teljes indexed rebuildet validáljuk; delta, dinamikus layout vagy queue ne kerüljön vele automatikusan a termékbe. A DNS hot-path külön izolált Engine/loopback kísérleti tervet kapjon. P4/B csak elfogadott vizuális referencia és külön implementációs jóváhagyás után következhet; P5–P9 és minden korábbi backlogötlet megmarad.

A P4/A kutatás e jelentéssel lezárul. Termékarchitektúra-módosítás, deployment, P4/B/P5 és Orchestrator/Auditor aktiválás nem indul el.
