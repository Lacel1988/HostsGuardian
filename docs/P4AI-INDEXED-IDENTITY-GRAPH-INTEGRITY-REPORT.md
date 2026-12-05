# HOSTSGUARDIAN – P4/A-I INDEXED IDENTITY, GRAPH INTEGRITY & AISENA EVOLUTION REPORT

2026-12-05. Hatókör: célzott forrásimplementáció, izolált Windows/natív Linux validáció, a meglévő P4/A harness kiterjesztése, stratégiai dokumentáció és RC-előkészítés. Production telepítés, szolgáltatásművelet vagy konfigurációírás nem történt. A [P4/A kutatás](P4A-NETWORK-GRAPH-SCALABILITY-REPORT.md), 207400 korábbi mérési mintája és a P0–P3 bizonyítékai megmaradtak.

## 1. Friss repository baseline

A canonical repository `HostsGuardian`, ág `dev/v3`. Kezdő és távoli HEAD egyaránt `692a845f4dce83b169dd8bbf75c209824a33e619`; a munkafa tiszta volt. Az AGENTS és a releváns állapot-, architektúra-, roadmap-, backlog-, korlát- és kutatási dokumentumok alapján történt a munka. A validált implementáció commitja `07060a1d72f8b9a9eac3ec4f93bd553666795f11`. A publikálás a feladatban engedélyezett `origin/dev/v3` ágra korlátozódik.

## 2. HostsGuardian → AiSeNa stratégiai dokumentáció

Az elsődleges hosszú távú referencia a [HostsGuardian Evolution – AiSeNa Product Vision](PRODUCT_VISION.md). AiSeNa a jövőbeli teljes produktum központi vizuális és interakciós eleme. A háttérország → konszolidáció → egységes vizuális produktum irány nem merev soros munkafázis és nem automatikus implementációs felhatalmazás. A meglévő komponensek megőrzése és újrahasználata alapvető szempont. A [roadmap](ROADMAP.md), [backlog](IDEAS_BACKLOG.md), [architektúra](ARCHITECTURE.md), [állapot](CURRENT_STATE.md), [kutatási napló](RESEARCH_LOG.md), [korlátok](KNOWN_LIMITATIONS.md) és [validáció](VALIDATION.md) kölcsönösen hivatkozott kontextusforrások.

## 3. Vizuális és interakciós koncepció

Az [AiSeNa koncepció](AISENA_VISUAL_INTERACTION_CONCEPT.md) megőrzi a geoid/buborék identitást, glass hatást, információhordozó smooth animációt, állandó jelenlétet, vertikális navigációt és magyar/angol kattintás-, szöveg- és hanginterakciót. Legalább három későbbi, ténylegesen vizuális alternatíva szükséges, felhasználói választással. A [topológiai koncepció](TOPOLOGY_VISUALIZATION_CONCEPT.md) rögzíti a hierarchiát, stabil pozíciókat, semantic zoomot, minimapot, csoportokat, Focus Mode-ot, keresést, Inspectort, Diffet és fullscreen célt. Az Ethernet/Wi-Fi/ismeretlen stílus különbözik a bizonyíték minőségének jelölésétől. Új mockup, GUI-keretrendszer vagy teljes Monitor-átírás nem készült.

## 4. Egyhardveres célarchitektúra

A jövőbeli teljes produktum egy gépen is működhessen, egységes telepítéssel, megtartott modul- és jogosultsági határokkal. A platform, a Windows/Linux szolgáltatásmodell, validator-hordozhatóság, IPC/API, telepítés/frissítés/rollback és az elosztott mód megőrzése nyitott. A GUI/AiSeNa kiesése önmagában nem állíthatja le az Engine védelmét. Migráció nem történt.

## 5. Engine biztonsági és végrehajtási határa

Megfigyelés, elemzés, ajánlás, navigáció, műveletkezdeményezés, jogosultság-ellenőrzés, validáció és végrehajtás külön felelősség. Az Engine hitelesítés/RBAC/DeviceId-binding/policy/audit/privilege separation és szükséges felhasználói jóváhagyás határa kötelező. Külső adat nem válhat automatikusan végrehajtható utasítássá. A normalizált MAC/IP/hostname-index kizárólag megjelenítési korreláció; nem hoz létre validált bindingot, és nem dönt DNS-policy-ról. A binding completeness gate és az enforcement kód változatlan.

## 6. Implementált identity-index architektúra

A Core `IdentityProjectionIndex` normalizált registry MAC → immutable ownerhalmaz és másolt név/típus/csoport metaadat index. Többes tulajdonost megőriz; last-writer-wins nincs. Az egyértelmű regisztrációhoz továbbra is teljes bizonyíték, egy megfigyelt MAC, egy megfigyelési tulajdonos és egy registry-tulajdonos szükséges. A mentett név elsőbbsége, történeti hostname, privát MAC és konfliktusjelzések megmaradnak.

Az `ObservationProjectionIndex` minden kiolvasásból új MAC/address multiplicitást épít. Azonos címet több sor birtokolhat; DNS-korreláció csak egyedi tulajdonosnál történik. Az index nem őriz korábbi megfigyelési eredményt. A hálózati infrastruktúra-projekció és a discovery API a verziózott cache-t használja; a discovery korábbi kettős identity-projekciója megszűnt. A diagnostics/topology közös policy-olvasatot rögzít.

## 7. Cache-invalidáció és konkurencia

A komponensenként egyetlen aktuális entry kulcsa policy-object identity + instance + revision. Warm read Volatile-olvasás; új entry zárolt, ismét ellenőrzött publikálással készül. A kiolvasó a saját immutable indexét használhatja, miközben másik policy publikálódik. Az explicit invalidáció nem módosít régi indexet; visszaolvasott csoporttömb nem hivatkozik a cache belső tömbjére.

A store monoton observation generationt közöl, és a kiadott evidence/classification/provenance/rule-listák másolatok. Megfigyelés, association, hostname TTL, capture epoch vagy binding-eredmény nincs a policy-indexben cache-elve. Így a lejárat vagy új session nem örököl korábbi sikeres korrelációt. A 200 iterációs párhuzamos policy/invalidation próba saját policyhoz tartozó outputot ellenőriz; ez nem hosszú távú production terhelési bizonyíték.

## 8. Gráfintegritási hibák korrekciója

Az eredeti implementáció teszt-only másolata a baseline Git blobokra hivatkozik. A teszt előbb az eredeti hibát, utána a javított eredményt ellenőrzi.

| Reprodukált határ | Korábbi viselkedés | Javított eredmény |
| --- | --- | --- |
| 101 network-jelölt, 64-es keret | 37 dangling NetworkId | 0 dangling; 37 omitted network; elhagyott membership null |
| Node-plafonnál új gateway | Gateway kimarad, reported omitted node 0 | Omitted node 1 és az elmaradó él számlált |
| Node-plafonnál létező parent | Érvényes access él elveszik | Megmarad, ha mindkét endpoint megmarad |
| 260 link-jelölt, 256-os keret | Határeset megőrzött referenciaként | 256 megmaradt link, 4 omission |
| Csak network-name változik | Render signature változatlan | Signature változik; natív Cairo redraw igazolt |

A node/link/network jelöltek feloldása után a keretek együtt érvényesülnek. Csak megmaradt endpointok közti él és megmaradt networkre mutató membership kerül a snapshotba. Nem jön létre pótló, kitalált fizikai kapcsolat. A registry/provisional prioritás, bizonyítékidők és konfliktusvisszatartás megmarad. A 64 store / 128 node / 256 link / 64 network keret változatlan.

## 9. Omission-szerződés és kompatibilitás

Az optional schema-1 `Completeness` kiegészítés nem váltja le a meglévő gyökér/topology schema 1-et vagy a régi omitted mezőket. Hiányzó kiegészítés = ismeretlen részletes metrika, nem bizonyított nulla. A mezők jelentése:

| Mező | Hatókör |
| --- | --- |
| InputTruncated / InputTruncationExact | A store-nak ténylegesen átadott prefixen kívüli ismert rekordok összege a store élettartamában; a graph saját access/gateway/resolver batch-csonkolásával kiegészítve. Ismeretlen hosszú enumerable nem kerül korlátlan bejárásra, a számláló alsó korlát. |
| StoreEvictions | Kapacitás miatti store-kiszorítások a store élettartamában; normál expiry nem eviction. |
| OmittedNodes / OmittedLinks / OmittedNetworks | Aktuális graph-jelöltek és a ténylegesen megmaradt kimenet különbsége. LAN diagnostics compactionnél a saját omitted node/row számláló jelzi az elhagyott sorokat. |
| EvidenceOmitted | Megmaradt observationök ismert store-evidence-vesztesége és a publisher további evidence-compactionje; nem minden upstream provider teljes nyers bizonyítékszáma. |
| RetainedHistory | Az adott projection történeti hostname-et vagy öt percnél régebbi megfigyelést hordozó sorainak száma; nem külön presence-rendszer. A store readback emellett a lejárt frissességű megőrzött klasszifikációt is jelzi. |
| WholeGraphUnavailable / Reason | A teljes graph hiányzik; például `StatusByteBudget`. Nem teljes, üres hálózat. |

Az upstream OS/discovery/router teljes láthatósága nem állítható e számlálókból. Az eredeti provider-keretek, TTL és binding-completeness külön, fail-closed szerződések maradnak. A számlálók telítődnek a típus maximumán; a maximum sem korlátlan pontosságú mérés. Az evidence jelölések szemantikus összevonása és a node-részletező rövid megjelenítési kivonata nem nyers packet/evidence-leltár.

A teljes status továbbra is legfeljebb 131072 byte. Először a teljes graph távolítható el explicit unavailable/reason mellett, majd a LAN evidence és szükség esetén a sorok tömörülnek számlált omissionnel; ha így sem fér el, a publikáló hibával megáll az Engine leállítása nélkül. A szintetikus terhelt teszt 448 evidence-compactiont igazol. A 60 mérési fixture legnagyobb topology JSON-ja 156757 byte; 32 topology önmagában túllépi a status keretét. A legnagyobb teljes, bounded status 130453 byte. A nulla dangling referencia nem jelenti azt, hogy minden nagy gráf renderelhető marad a teljes statusban.

Az új Monitor fogadja a régi, extension nélküli payloadot, és láthatóan ismeretlen metrikát jelez. A régi Monitor ugyanazon 60 javított Core-topology payloadot és a korrigált network-boundaryt elfogadja; az ismeretlen mezőt figyelmen kívül hagyja. További 10 fixture-alapú mátrixellenőrzés igazolja a legacy/extended/unavailable status parse és a legacy/extended Device DNS parse elfogadását a baseline és új validátorokkal. A régi hibás dangling graph továbbra is fail-closed elutasítandó. A régi GUI nem tudja megjeleníteni az új omission-részleteket; a `topology:null` korábban is unavailable volt. Új major schema vagy kényszerített koordinált törő váltás nem szükséges, de az új jelzések elfogadásához az új Engine és Monitor együtt előkészített RC-je ajánlott. Production rollout külön mentés/rollback és engedély kérdése.

## 10. Regressziós eredmények

| Ellenőrzés | Környezet | Tényleges eredmény |
| --- | --- | --- |
| Aktív solution Release build | Windows, SDK 9.0.301, runtime 8.0.17 | PASS; 0 error, 6 örökölt CA1416 + 1 CS4014 warning |
| Teljes regresszió, az új csoportokkal | Windows | 390 csoport PASS |
| Végleges másolás/compaction javítás célzott újrafuttatása | Windows és natív Linux | 11 / 11 indexed-projection csoport PASS |
| Fingerprint/discovery/infrastructure | Natív Linux, SDK 8.0.134 | 62 csoport PASS |
| Binding/capture/refresh határ | Natív Linux | 64 csoport PASS |
| Monitor Python | Windows, Python 3.11 | 99 teszt OK, 27 környezetfüggő GTK/POSIX skip |
| Monitor Python/GTK/Cairo | Natív Linux, Python 3.12.3, GTK4/Wayland | 99 teszt OK, 0 skip |
| WPF binding / fingerprint projection | Windows, tényleges WPF projection | 21 / 35 check PASS |
| Meglévő research oracle-tesztek | Windows | 6 teszt PASS |
| Korábbi eredmények hash/kvantilis ellenőrzése | Windows | 207400 minta, 1037 timing case sértetlen |

A teljes 390-es futás után a másolt klasszifikációtömbök és saturating compaction végső változtatását a releváns 11 csoport külön ellenőrizte mindkét platformon; a teljes futás ismétlése nem szükséges e határon túl. A számok átfednek, nem egyedi tesztek összege. A preserved baseline-output összehasonlítás, policy instance/revision/add/delete/name, többes MAC/address, expiry/session/generation, párhuzamos olvasók, plafonok és byte-limit célzott assertionöket kaptak. A régi biztonsági assertionök nem gyengültek.

A Linux-futtatás elkülönített, felhasználói `/tmp` source/test stage-ben történt, ellenőrzött forráshash-ekkel, sudo és production szolgáltatásművelet nélkül. GTK tesztablak mockolt szolgáltatásklienssel futott. A régi modell hibáit nem új elvárásként rejtettük el: a baseline teszt-only másolata reprodukálja őket. Privát nyers logok, fixture-temporary könyvtárak és képek Git-en kívül maradnak.

## 11. Előtte/utána benchmark

A [meglévő harness](../benchmarks/p4a/README.md) explicit `implementation` / `--monitor-only --implementation` módja futott. Az eredeti kutatási mérések nem futottak újra. Hat méret × tíz fixture, öt warmup, 200 minta/timing case; C# és Monitor suite egymás után. A legacy és javított C# módszer ugyanabban a processzben, azonos inputon fut; a Monitor legacy/current validátor és signature is azonos exportot kap. A referencia commit `692a845`, a mért implementáció `07060a1`.

Az új [nyers minták, summaryk és hash-manifest](../benchmarks/p4a/results/20261205-implementation/manifest.json) 99600 C# és 48000 Monitor mintát, összesen **147600 mintát, 738 timing case-t** tartalmaz. Hash-ek és minden P50/P95/P99 nyers mintákból visszaszámolva PASS. A star fixture kivonata, millisecond:

| Registry-méret | Canonical admission | Legacy identity P50 | Új warm full identity P50 | Cold index P50 | Invalidation + rebuild P50 | Új full topology P50 | Legacy full topology P50 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 10 | Igen | 0.3589 | 0.0654 | 0.0335 | 0.0319 | 0.1010 | 0.1217 |
| 50 | Igen | 4.2975 | 0.2873 | 0.0960 | 0.1180 | 0.4513 | 0.4294 |
| 100 | Igen | 9.4857 | 0.1884 | 0.0840 | 0.0857 | 0.3557 | 0.5774 |
| 250 | Nem, research seam | 20.0245 | 0.2320 | 0.2084 | 0.2182 | 0.3731 | 0.3259 |
| 500 | Nem, research seam | 33.7650 | 0.1557 | 0.5069 | 0.4444 | 0.5318 | 0.3531 |
| 1000 | Nem, research seam | 65.5018 | 0.1648 | 1.0384 | 1.1293 | 1.0706 | 0.3287 |

A 100-as admitted fixture warm teljes identity-projekciójának mért P50-aránya kb. 50.3×. Ez módszerszintű, szintetikus eredmény, nem teljes Engine-gyorsulás vagy DNS-QPS/SLA. Az 554× kutatási részarány nem elfogadási követelmény. Nagyobb fixture-nél a store továbbra is 64 observationre korlátos; ezek nem 1000 egyidejű, engedélyezett production device mérési eredményei.

| 100-as star stage | P50 ms | P95 ms | P99 ms |
| --- | --- | --- | --- |
| Warm full identity | 0.1884 | 0.3917 | 0.7295 |
| Cold full identity, indexépítéssel | 0.2505 | 0.5680 | 0.7116 |
| Full topology | 0.3557 | 0.6797 | 1.1256 |
| Topology JSON | 0.4430 | 0.8514 | 1.4145 |
| Bounded publisher serialization | 11.2971 | 16.3838 | 23.8411 |
| Nyolc reader + invalidáció, teljes batch | 0.6905 | 1.7989 | 3.3036 |

Ugyanazon `topology-star-100.json` Monitor bemeneten:

| Monitor stage | P50 ms | P95 ms | P99 ms |
| --- | --- | --- | --- |
| Legacy validate | 7.3303 | 8.5459 | 9.6818 |
| Új validate | 7.4002 | 8.5607 | 9.1507 |
| Legacy render signature | 0.8456 | 1.3171 | 1.5641 |
| Új, network-aware signature | 0.9589 | 1.5010 | 1.6442 |

A helyesebb signature itt lassabb és nagyobb külön instrumentált traced peaket igényel (527588 vs. 171503 byte); ez korrekciós költség. Az új validate 200 hívásának CPU-blokkja 1468.75 ms, a signature-é 218.75 ms. Mind a 60 export és a corrected boundary kompatibilitási próba PASS. Ez nem GTK festési idő.

A warm lookup 0–0.0002 ms P50 a timer felbontásának közelében van, nem nulla költség. Az öt warmup, tiered JIT, desktop-zaj és egyetlen processz miatt a méretsor nem monoton és nem extrapolálható. A 200 minta P99-e körülbelül két tail-mintán alapul: leíró statisztika, nem stabil SLO vagy konfidenciaintervallum. Nincs affinity/frekvencialock; a háttér desktop-aktivitás nincs elnyomva. A natív Linux funkcionális elfogadás nem második platformon végzett teljesítménymérés.

## 12. CPU- és memóriaköltség

A C# allocation minden processzszálat számol, a nyolc-reader batch-et is; a wall/allocation intervallum nem tartalmazza a JSONL-kiírást, a CPU-blokk tartalmazza. A 100-as star 200 hívásának CPU-blokkja legacy identity 1953.125 ms, warm identity 46.875 ms, full topology 78.125 ms, bounded serialization 3250 ms és concurrent batch 531.25 ms. A coarse CPU-idő kis stage-nél nulla lehet; nem bizonyít költségmentességet.

Ugyanott a legacy identity allocation átlaga 9985720 byte/hívás, warm identity 224744, cold index 103992, cold full identity 328736. A warm cache-lookup megfigyelt allocationje 0. A teljes topology 376368 byte/hívás, bounded publisher kb. 3551049. A 1000-es research topology 1480312 byte-ot allokál a legacy 376888 helyett: a teljes candidate-számlálás ára látható, és P50-ben is lassabb. Helyességért vállalt költség, nem eltitkolt általános gyorsulás.

A mért processz maximális working setje 83111936 byte. Heap-before/after és RSS processzkontextus, nem a cache megtartott mérete és nem production memóriaigény. Python tracemalloc külön instrumentált egyetlen hívás net/peak értéke, nem kumulatív allocation/RSS. A Monitor pontos adatmezői a graph-summaryban szerepelnek. GTK/Cairo tényleges újrarajzolását funkcionálisan, időmérés nélkül ellenőriztük.

## 13. Fennmaradó szűk keresztmetszetek

A status byte-kerete és az ismételt serialize/compaction jelentős költség marad. Nagy registry-nél az összes graph-jelölt elkészítése többe kerül a korábbi, veszteséget elrejtő korai leállásnál. Újabb optimalizáció csak a korrekt omission/ref-closure megtartásával indokolt. A teljes snapshot az elsődleges út; delta opcionális későbbi mérésvezérelt optimalizáció. Nincs új DNS queue, hot-path változtatás vagy limitemelés. A történeti 86 DNS-elutasítás oka **OPEN**.

Shared presence, teljes topology history jelölés, switch/AP access collector, multi-vendor lefedettség, SmartBox/IPv6 identity és alternate DNS proof továbbra is külön képességfeladat. Nincs univerzális felderítési vagy teljes topológiai ígéret. AiSeNa neuro-symbolic/szimbolikus/adaptív/epizodikus/paraméteres megoldásai, Whisper/alternatívák és C#/Python feladatmegosztás nyitott kutatás.

## 14. Módosított fájlok és Git-állapot

A `07060a1` implementáció 37 fájlt érint: három új stratégiai dokumentum; roadmap/backlog/fejlesztőpreferencia; Core identity/observation indexek, readback és topology modellek/builder; Engine projection-composition/publisher; Monitor validáció/signature/note és tesztek; regressziós reference-fixture/célzott csoportok; meglévő benchmark-harness és RC-fázisparaméter. A záró dokumentáció az állapot/architektúra/korlát/kutatás/validáció és jelen jelentés; az új szintetikus eredménycsomag külön dátumkönyvtárba kerül.

GOV, Orchestrator/Auditor forrás, validator, binding producer/store, DNS UDP/TCP/forwarder/admission, policy-enforcement és authentication/RBAC forrás nem változott. Régi eredményfájl nem módosult. A forrás és publikáció diffje külön ellenőrzött; nyers runtime/credential/useradat nem kerül Gitbe. Az engedélyezett dokumentációs preferencia Sol + Medium/High, indokolt Extra High/Astra eszkaláció; nincs mérés nélküli tokenmegtakarítási állítás vagy állítólagos modellváltás.

## 15. Release candidate állapota

A natív Monitor-jelölt `0.4.3+p4ai.07060a1d72f8`, a csomag SHA256 értéke `aa0538da51565a7925c6176ef0cbe9d25cb99ff8f254fb68a762c0843fdfd515`. Felhasználói Linux package-build és a tényleges deb-extractionből indított `--smoke-check` PASS; applicationStarted=false, serviceActions=false, Cairo/topology import működik. Nincs csomagtelepítés vagy szolgáltatásvezérlés.

A közös candidate **HG-2.3.1-p4ai-rc.97d36645bd64**, teljes build-source commitja `97d36645bd6405b4b9d9b4405882e5789007607a`. Az implementációhoz képest ez csak elfogadási dokumentációt/szintetikus eredményeket ad; az `rc2`, `linux-monitor` és `packaging` termékforrás diffje üres. A Monitor fent megadott verziója a változatlan `07060a1` termékforrást azonosítja. A kibontott csomag mind a 13 telepített fájlja a Git-forráshoz ellenőrzött; a privát build-könyvtár 0700, a control-könyvtár dpkg által elfogadott 0775, az indító 0755.

A helyi RC a Git-en kívüli `local-artifacts/p4ai/HG-2.3.1-p4ai-rc.97d36645bd64` könyvtárban található. A `release.json` 50 fájlt fed le, SHA256 értéke `7a48f11f5c7e2eed552a48fdb6321034ad1b88adda39787d0a7058dbfa7b6e76`. Mind az 50 hash PASS; négy Engine/Core/WPF assembly ProductVersion értéke `2.3.1-p4ai-rc.97d36645bd64`. A launcher négy izolált ellenőrzése PASS: helyes csomag elfogadása, hibás verzió, path traversal és artifact-tampering elutasítása, alkalmazásindítás nélkül.

A tényleges RC WPF binárisai 21/35 projection checket teljesítettek. A tényleges RC Core/Engine DLL-ek natív Linuxon, elkülönített regressziós hostban mind a 11 indexed-projection csoportot teljesítették. A Windows→Linux átvitel utáni DLL-hash-ek megegyeznek: Core `c0ad0ea359e458e1f0e7c6ffec24d06a7b45d2ea0f36bc73d8288bf9bd116604`, Engine `7363260f73e8724559537b9e110797202064edac3451271d93b49d3cbee7144b`. Engine szolgáltatás nem indult. A privát candidate-receipt, build-inputs és natív package/source/launch receipt megmarad.

**RC-előkészítés: PASS.** A candidate nem production kiadásváltás. Telepítés, szolgáltatásreadiness és élő acceptance külön felhatalmazásra vár; a framework-dependent .NET 8 cél runtime-ját és a Monitor rendszerfüggőségeit egy későbbi rolloutnak is ellenőriznie kell.

## 16. Minősítések

| Terület | Minősítés és határ |
| --- | --- |
| Identity/invalidation/konkurens readback | PASS az izolált, célzott forráselfogadásban |
| Graph referenciaintegritás/omission/redraw | PASS; baseline-hiba és javítás külön reprodukált |
| Windows/natív Linux releváns regresszió | PASS; környezeti skip és átfedés fent dokumentált |
| Benchmark-integritás/kompatibilitás | PASS; 147600 új minta, 738 timing case, 60 javított export + boundary |
| Stratégiai dokumentáció és section 19 | PASS; tervezett képességek nem elkészültként állítva |
| RC-előkészítés és tényleges artifact-ellenőrzés | PASS; manifest/metadata/launcher/natív DLL/WPF/package-source |
| Production rollout/capacity/long-running concurrency | UNVERIFIED ebben a fázisban; production változatlan |
| 86 történeti DNS-elutasítás | OPEN |
| Jövőbeli platform/GUI/intelligencia/delta döntés | OPEN; nincs implementációs felhatalmazás |
| Biztonságot gyengítő vagy Orchestrator-aktiváló művelet | BLOCK a feladat hatókörén kívül |

**P4/A-I végső minősítés: PASS a jóváhagyott forrás-, stratégia-, izolált validáció- és RC-előkészítési hatókörben.** Nincs lezárást akadályozó REVISE vagy BLOCK. Ez nem teljes termékelfogadás, production deployment PASS vagy a dokumentált OPEN/UNVERIFIED képességek lezárása. A végső publikáció kizárólag jelentés/állapot/README dokumentációt ad a változatlan candidate-forráshoz; a helyi Git- és távoli branch-azonosság ellenőrzése a publikáció után történik.

## 17. Roadmap és termékvízió összhangja

P0–P9 számozása és történeti értéke megmarad. P4/A kutatás, P4/A-I célzott háttérképesség, P4/B vizuális referencia és architektúra után, P5 érzékelés, P6 intelligencia/interakció, P7 audit/konszolidáció. Egyhardveres működés és egységes telepítés/GUI külön stratégiai cél, nyitott technológiával. Az átmeneti Monitor teljes újraírása nem kötelező köztes lépés.

A későbbi section 19 felülírja az eredeti P8–P9 kötelező reintegrációs értelmezését: **DETACHED / INACTIVE / DEFERRED INDEFINITELY**. Megtartás, egyszerűsítés, újratervezés, részleges újrahasznosítás és végleges kivezetés mind nyitott kimenet. Nincs automatikus AiSeNa-kompatibilitási állítás. Normál fejlesztés, build/teszt, konszolidáció, GUI, AiSeNa és végső termékelfogadás sem függhet Orchestratortól. Forrás/GOV/történeti evidence megőrizve; Engine security kötelező.

## 18. Következő konkrét javaslat és megállási pont

Külön engedéllyel a candidate kontrollált telepítési/rollback-tervének és intended-environment elfogadásának előkészítése indokolt. Ezután a P4/B vizuális referencia és közös presence/adatszerződés scope-jának kijelölése következhet, az AiSeNa központi termékszerepével összhangban. A serializer/allocation költség következő optimalizálási jelölt, a helyességi számlálók megőrzésével; DNS admission külön vizsgálat marad.

A jelen jelentés, candidate-verifikáció és engedélyezett publikálás után a munka megáll. P4/B, migráció, AiSeNa vagy P5–P9 implementáció nem indul automatikusan.
