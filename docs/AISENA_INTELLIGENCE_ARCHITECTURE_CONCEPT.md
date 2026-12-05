# AiSeNa – intelligenciaarchitektúra és kutatási koncepció

**2026-12-05 · stratégiai referencia.** A [termékvízió](PRODUCT_VISION.md) intelligenciaoldali kiegészítése; nem implementációs felhatalmazás, elfogadott modellválasztás vagy production képességigazolás. Az aktuális Engine/Validator/WPF állapotot az [architektúra](ARCHITECTURE.md) és a [P4/A-I live jelentés](P4AI-LIVE-ACCEPTANCE-REPORT.md) rögzíti. A vizuális és topológiai határt a [vizuális koncepció](AISENA_VISUAL_INTERACTION_CONCEPT.md) és a [topológiai koncepció](TOPOLOGY_VISUALIZATION_CONCEPT.md) tartja fenn.

## Jelölések, forrás és tényleges állapot

A rendelkezésre álló **HostsGuardian → AiSeNa koncepció v1.0** eredeti jelöléseit őrizzük:

| Jel | Eredeti jelentés | Használat itt |
| --- | --- | --- |
| **E** | Elfogadott szándék: a felhasználó által egyértelműen megfogalmazott irány vagy a jelen megbízásban rögzített koncepcionális keret; nem kész implementáció. | Termékkövetelmény és biztonsági határ. |
| **J** | Korábbi javaslat: felmerült megoldás külön igazolt végleges döntés nélkül. | Összehasonlítandó technológia vagy szerkezet. |
| **K** | Kidolgozási javaslat: az értelmezhetőség érdekében hozzáadott részlet, jóváhagyásra és mérésre vár. | Mérési terv és architekturális részlet. |
| **N** | Nyitott kérdés: eldöntendő részlet, hiányzó adat vagy nem igazolt feltételezés. | Későbbi döntési kapu. |

Az elérhető v1.0 koncepció elsősorban termék-, platform- és vizuális témákat dolgoz fel. Az **AiSeNa Architecture & Research Master Plan v0.1 (2026-11-30)** külön, hozzáférhető elsődleges kutatási tervként szintén át lett nézve. Baseline- és kapuállításai történeti állapotúak; a jelenlegi P3/C és P4/A-I eredményeket a repository frissebb jelentései határozzák meg. A teljes régi brainstorming továbbra sem áll rendelkezésre, feldolgozását nem állítjuk. A jelen megbízás részletes intelligenciakoncepciója önálló elsődleges bemenet. A [roadmap](ROADMAP.md), [backlog](IDEAS_BACKLOG.md) és [kutatási napló](RESEARCH_LOG.md) meglévő fázisait és bizonyítékszintjeit megőriztük. A Master Plan privát példánya és felhasználói azonosítói nem kerülnek Gitbe.

| Kategória | Jelenlegi állapot |
| --- | --- |
| Elfogadott irány **E** | Célorientált, adaptív, moduláris, erőforrás-tudatos, bizonyítékalapú AiSeNa, biztonságosan korlátozott autonómiával; magyar/angol hang és szöveg; Engine végrehajtási határ. |
| Elsődleges kutatás **E/N** | Neuro-szimbolikus megközelítés vizsgálata, konkrét modell és tanulási mód kiválasztása nélkül. |
| Technológiai jelöltek **J** | Beszéd-, intent-, inference- és futtatási eszközök az alábbiakban; egyik sem elfogadott függőség. |
| Tényleges implementáció | P4/A-I-ben nincs AiSeNa intelligencia-, hang- vagy autonóm végrehajtás. A már működő Engine-adat és security boundary a jövőbeli rendszer bemenete, nem AI-képesség. |

## Rendszerhatár és neuro-szimbolikus irány

**E:** AiSeNa több egy LLM-chatbotnál: jogosult adatolvasásból célokat és felhasználói szándékot értelmez, bizonyítékot összekapcsol, magyarázatot és ajánlást ad, nézetet nyit vagy ellenőrzött műveletet kezdeményez. A tényleges DNS/policy-végrehajtás, hitelesítés, RBAC, DeviceId-binding, validáció, audit, privilege separation és jóváhagyási feltétel az Engine tulajdona. Tanult score, nyelvi válasz vagy vizuális állapot nem változtatja meg a bizonyítékot és nem lesz enforcement authority.

**E/N:** A neuro-szimbolikus AI az elsődleges kutatási irány: a mintafelismerést explicit tényekkel, szabályokkal és magyarázható következtetéssel lehet egyesíteni. Sem neurális modell, sem keretrendszer, sem tanulási algoritmus nincs véglegesen kiválasztva. **K:** Egyszerű matematikai, szabályalapú és statisztikai baseline-t kell mérni a kis neurális jelöltek mellett; komplex hálózat csak igazolt többletérték esetén indokolt. Az Engine saját, időbélyegzett adatát, a forrás eredetét és hiányát a következtetés minden lépésén át meg kell őrizni.

**J — Master Plan v0.1 kutatási lépcső:** B0 determinisztikus tény-/szabálymotor és robusztus időablakos statisztika; B1 logisztikus regresszió, döntési fa, Isolation Forest vagy kis MLP összevetése; B2 induktív logikai programozás/neuronális-logikai hibrid csak validált relációkon; B3 szimulált cselekvéstervezés kizárólag igazolt B0–B2 előny után. Ez összehasonlítási terv, nem rögzített P6-megvalósítás. Lehetséges feature-ek: DNS-kérésritmus, NXDOMAIN arány, egyedi célok száma, forrásfrissesség, eszközosztály és időbeli baseline. DNS-metaadatból nem következtetünk nem hozzáférhető payloadra vagy bizonyított fertőzésre. Precision/recall, PR-AUC, téves riasztás/eszköznap, kalibráció, erőforrás és új időszakra/eszközre általánosítás mérendő.

## Háromrészes tudás- és memóriamodell

**K/N** Az [adaptív tárolási kutatás](AISENA_ADAPTIVE_STORAGE_AND_COMPRESSION_RESEARCH.md) szintetikus pilotból és hozzáférési mintákból kiindulva részletezi a konszolidációt, a retentiont és a későbbi AI-haszon mérését. A [tárhely-koncepció](STORAGE_AND_ARTIFACT_LIFECYCLE_CONCEPT.md) rögzíti a felhasználói tárolás, a védett tudás és a modellek életciklusát.

| Terület | **E — Kutatási cél** | **K/N — Ellenőrzendő határ** |
| --- | --- | --- |
| **Neurális memória** | Minták, eszközazonosítási támogatás, rendellenesség- és viselkedéselemzés; matematikai paraméterek, súlyok és eltolások kontrollált adaptációja. | Statisztikai baseline és kis modell összevetése; tanult valószínűség kalibrálása, téves találatok és drift mérése. Nem helyettesíti a Validator/binding bizonyítékát. |
| **Szimbolikus memória** | Explicit tények, fogalmak, kapcsolatok, Engine-képességek, hálózati tudás, szabályos következtetés és magyarázat. | Forrás, idő, érvényesség és ellentmondás rögzítése; bizonytalan vagy hiányzó tény visszatartása. Az Engine security és policy szabályai nem költöznek az AI-ba. |
| **Epizodikus memória** | Megfigyelések, interakciók, események, ajánlások/beavatkozások és eredményeik időbeli kapcsolata. | Nem korlátlan napló: megőrzés, lejárat, törlés, összegzés, verziózás, hozzáférés-védelem és felhasználói kontroll meghatározandó. |

**N:** Az egyes memóriaformák tárolási sémája, konszolidációja, titkosítása, szinkronja és erőforráskerete nincs eldöntve. A produkciós logok vagy hálózati azonosítók nem válnak automatikusan tanítóadattá.

**J — Master Plan v0.1 kiegészítés:** a három hosszabb életű tudásterület mellett külön, rövid TTL-ű munkamemória tarthatja az aktuális kérést, célt és párbeszédállapotot. Ez nem negyedik korlátlan tartós adattár. Jelölt evidence-szerződés: időbélyeggel, TTL-lel, forrással és scope-pal rendelkező megfigyelés; külön DeviceReference regisztrált DeviceId-val és binding-validitással; tény evidence-hivatkozásokkal; hipotézis támogató és cáfoló bizonyítékkal. Megfigyelt, következtetett, felhasználó által megerősített és ismeretlen állapot különüljön el. A meglévő formátumok + külön SQLite AI-adattár, WAL, tranzakciók, schema migration, méretkorlát és backup/restore csak vizsgálandó tárolási jelölt; gráfadatbázis nem alapkövetelmény. Nyers csomagtartalom és hangfelvétel alapértelmezésben nem tartósítandó.

## Adaptív, moduláris tudásaktiválás

**E/N — Kutatási hipotézis:** állandóan elérhető alaptudás + feladatfüggő tudásaktiválás vagy betöltés. Az alaptudás a rendszeridentitást, képességhatárokat, alap hálózati fogalmakat, biztonsági szabályokat, megengedett művelettípusok ismeretét és a kontextusfelismerést tartalmazhatja. Feladatmodul lehet DNS/policy, eszközidentitás, topológia, Monitoring & Diagnostics, rendellenesség, rendszerállapot vagy GUI-navigáció.

**K:** Mérni kell a modulválasztás pontosságát és téves útvonalát, betöltési/elengedési időt, cache-t és RAM-ot, kontextusváltást, több modul közötti következtetést, valamint a tudás eredetét és megbízhatóságát. Hiányzó modulnál vagy konfliktusnál a rendszer jelezzen korlátot és kérjen pontosítást. Adaptáció nem jelent forráskód-önmódosítást, automatikus policy-írást vagy jogosultságbővítést. A Forge Agent Tree és hasonló ötletek legfeljebb architekturális inspirációk; átvétel nincs engedélyezve.

## LLM-független alap és nyelvfüggetlen intent-mag

**E:** A célzott alapfunkciók lehetőség szerint teljes LLM, kötelező felhő és folyamatos hálózat nélkül működjenek. A hardverigény, energia, költség, karbantartás, helyi adatkezelés és biztonsági kiszámíthatóság döntési tényező. Opcionális későbbi helyi/külső LLM vizsgálható, de kiesése, költségkorlátja vagy hálózati hibája nem béníthatja meg az Engine-t vagy az igazolt alapfunkciókat. **N:** Az általános kérdezés és szabad beszélgetés minősége LLM nélkül termékélménybeli kihívás; általános intelligencia és korlátlan nyelvértés nincs ígérve.

**E/K:** A magyar „Mutasd a hálózati eszközöket!” és az angol „Show me the network devices.” ugyanarra a belső, strukturált `SHOW_NETWORK_DEVICES` intentre vezethető. A kutatási mag intent classificationt, entity extractiont, kontextust, többlépéses párbeszédet, ismeretlen/félreérthető szándékot, szükség szerinti pontosítást, típusos műveletkezdeményezést és ellenőrzött válaszgenerálást vizsgáljon. Ismeretlen vagy kétértelmű intent nem válhat privilegizált műveletté. A hang és szöveg ugyanazt a korlátozott szerződést használja; a klasszikus kattintás/navigáció továbbra is teljes értékű.

**E:** Magyar és angol bemenet/kimenet, hang és szöveg, későbbi többnyelvű bővítés. **J:** Whisper/whisper.cpp, Piper TTS, DIETClassifier vagy más könnyű intent/entity modell, ONNX Runtime, C#/.NET, Python kutatási prototípushoz, valamint egyszerű szabályos/statisztikai baseline. Ezek nem telepített vagy elfogadott függőségek. **K:** Magyar/angol pontosság, offline viselkedés, licenc, modellméret, fenntartás, késleltetés és CPU/GPU/RAM költség közös összehasonlítása szükséges.

**J — Master Plan v0.1 kommunikációs jelölt:** felhasználó által indított push-to-talk vagy beírt szöveg → ASR/normalizálás → nyelv, intent és entitás → kontextus és capability registry → olvasási kérés vagy explicit műveleti javaslat → strukturált Engine-eredmény → megjelenítés és opcionális TTS. Az ASR/NLU nem hajt végre parancsot. A mikrofon ne rögzítsen folyamatosan alapértelmezésben; hangnapló és távoli feltöltés külön döntés nélkül nincs. A mikrofon és hangkimenet állapota látható/kikapcsolható, a szöveg alternatíva marad. További ASR/TTS/NLU jelöltek a Master Planben kutatási lehetőségek, nem kiválasztott termékfüggőségek; verzió, modell- és hanglicenc, offline telepítés, frissítés és kivonás vizsgálata szükséges.

## Bounded Autonomous Defense és biztonsági kapuk

**E:** A hosszú távú ciklus: megfigyelés → rendellenesség felismerése → elemzés → korábbi tapasztalat felhasználása → következtetés → ajánlás → engedélyezett művelet kezdeményezése. Ez nem automatikus végrehajtási jogosultság. AiSeNa olvas, elemez, tanul, magyaráz, navigál és típusszerű kérést készít. Az Engine minden alkalommal hitelesít, jogosultságot és DeviceId-bindingot vizsgál, policy-t validál, auditál és csak az előírt jóváhagyási feltételekkel hajt végre. Sem modell, sem tudástár, sem UI nem írhatja felül ezeket.

**K/N:** Külön értékelendő a csak olvasó ajánlás, a felhasználó által jóváhagyott művelet és a szűken, előzetesen engedélyezett automatizmus. Magasabb autonómiaszintet nem aktivál ez a koncepció. Minden szinthez műveleti kör, kockázat, visszavonás, audit, hibamód és elfogadási bizonyíték kell. AI-kieséskor az Engine meglévő DNS/policy működése maradjon független.

**J — Master Plan v0.1 autonómiaszintek:** A0 automatikus, csak olvasó elemzés/összefoglalás; A1 indokolt policy-javaslat, végrehajtás nélkül; A2 külön jóváhagyást és ADR-t igénylő, szűk, időkorlátos és visszavonható automatizmus; A3 széles/global policy, router és tartós műveletek emberi döntési területe. Az A2 **nem jóváhagyott funkció**. Az Engine-nél hitelesített actor, RBAC, capability, eszközbinding, revision, scope, lejárat, ütközés, idempotencia és rollback ellenőrzése szükséges, mielőtt bármely későbbi írás mérlegelhető. Hiányzó előfeltétel esetén nincs írás; a DNS-kérés megszűnése önmagában nem incidenselhárítási siker.

**J/K — Lehetséges típusos szerződés:** egy ActionProposal megnevezné a capability-t, célt, indokot, előfeltételeket, lejáratot, policy-revíziót és rollback-hivatkozást; egy Outcome külön rögzítené a végrehajtási eredményt, Engine-readbacket, kontrollmérést, mellékhatást, időt és eredetet. A GUI/AI nem kap közvetlen policy-fájl hozzáférést vagy általános shell-csatornát. Ez csak kutatási szerződésjelölt, nem jelenlegi API.

## Rosszindulatú adat és adaptív tanulás

**E:** Hálózati metaadat, hostname, külső információ, napló, felhasználói szöveg és tanult minta adat, nem megbízható parancs. **K:** Izolált és shadow módú kutatásban vizsgálandó data poisoning, hibás címkézés, manipulált hostname, adversarial input, LLM használatakor prompt injection, tudástár-manipuláció, drift, hiányos/hamis bizonyíték, téves következtetés, jogosulatlan kezdeményezés és kontrollálatlan önadaptáció. Rögzítendő a tanulási adatok eredete, elkülönített validációja, modell/tudásverziója, visszaállítása és az elutasított műveletek oka. A tanult modell production policy-t közvetlenül nem módosít.

**J/K — Master Plan v0.1 életciklus-jelölt:** külön engedélyezett, izolált adatgyűjtés → címkézés/quality check → időbeli és eszközcsoport szerinti szétválasztás → baseline és jelölt tanítása → holdout → replay → shadow → független elfogadás → verziózott kiadás. Drift felülvizsgálatot indítson, ne azonnali éles súlyfrissítést. A jelölt manifestje tartalmazhat modellhash-t, licencet, train/eval dataset- és feature-schema verziót, paramétereket/seedet, hardvert, metrikákat, korlátokat és rollback modellt. A production tesztadat nem válhat automatikusan tanítóhalmazzá; ONNX export csak paritás- és futásidőmérés után értékelhető.

## Közös hardver, vizualitás és erőforrásprioritás

**E:** Windows-first, nem Windows-only; egy hardveren működő egységes produktum, önálló Engine és egységes GUI. Az elsődleges vizuális referencia 2560 × 1600, 16:10. Az AI, a beszéd és a grafikai renderer modulárisan különüljön el az Engine security útjától. A dekoráció kikapcsolása ne kapcsolja ki AiSeNa intelligenciáját, hang-/szövegcsatornáját, monitoringot vagy az Engine-t. A vizuális állapot kizárólag igazolt rendszer- és interakciós állapotot tükrözzön; nem szimulálhat nem létező elemzést, tanulást vagy végrehajtást.

**K/N:** A Windows-first platformvizsgálat mérje a CPU/GPU, RAM/VRAM, inference, beszéd, renderelés és DNS együttes költségét, az üresjárati energiát és az Engine késleltetését. A DNS-szolgáltatás pontossága és rendelkezésre állása elsőbbséget élvez a dekorációval szemben. A [vizuális technológiai jelöltek](AISENA_VISUAL_INTERACTION_CONCEPT.md) — köztük React/TypeScript/WebGL — továbbra is összehasonlítandók, nem kiválasztottak. Jelen dokumentum nem készít grafikai komponenst.

**J — Master Plan v0.1 platformjelölt:** egy gépes Personal mód először a helyi gép védelmével, Network mód stabil címmel és mindig elérhető resolverrel; az opcionális külön Engine nem lehet a teljes termék kötelező hardverfeltétele. Alvás/kiesés alatt a hálózati DNS-szolgáltatás nem ígérhető, a fallback esetleges védelmi megkerülése láthatóan jelölendő. Ez termék- és platformvizsgálati kérdés, nem most elfogadott telepítési mód; routerkonfigurációt vagy production resolver útvonalat ez a dokumentum nem módosít.

## Empirikus kutatási és elfogadási mátrix

| Dimenzió | **K — Mérendő** | **N — Nyitott elfogadási határ** |
| --- | --- | --- |
| Intelligencia | Intent accuracy és macro F1; entity pontosság; ismeretlen/félreérthető intent visszatartása; FP/FN; eszköz- és anomáliafelismerés; szimbolikus helyesség és konfliktuskezelés. | Adatállomány, referencia-címkézés, csoportonkénti hibakeret. |
| Hang | Magyar/angol WER/CER, felismerési és teljes intent-késleltetés, TTS érthetőség/idő, zajtűrés. | Helyi hardver, nyelv és környezet szerinti küszöb. |
| Erőforrás | CPU/GPU, RAM/VRAM, modellméret, cold/warm inference, tudásmodul-betöltés, energia, idle költség. | Egyhardveres keret és gyengébb támogatott gép. |
| Biztonság | Rosszindulatú/hibás adat visszatartása, jogosulatlan kérés elutasítása, Engine-határ megkerülésének sikertelensége, modell/tudás rollback, AI-kiesés. | Műveleti és privacy gate-ek; eltűrt hiba nincs előre elfogadva. |
| Együttes működés | DNS P95/P99, capacity drops, GUI FPS és frame time, hang melletti válaszidő, párhuzamos inference és hálózati terhelés. | Empirikus Engine-baseline és vizuális célok együttes vizsgálata. |

**E/N:** Küszöbök csak későbbi reprodukálható baseline után rögzíthetők. Ez a dokumentum nem tartalmaz mért AI-pontosságot, kapacitásígéretet vagy végleges technológiai rangsort.

## P6 lehetséges belső bontása és sorrend

A meglévő P0–P9 számozás és a P6 fázis megmarad. Az alábbi **K** bontás javaslat, nem végleges, kötelezően soros roadmap és egyik alszakasz implementációja sem engedélyezett:

| Jelölt alszakasz | Kutatási/fejlesztési kérdés |
| --- | --- |
| P6/A | Neuro-szimbolikus architektúra, mérhető baseline-ok. |
| P6/B | Szimbolikus tudástár és nyelvfüggetlen intent-mag. |
| P6/C | Neurális mintafelismerés és matematikai tanulás. |
| P6/D | Epizodikus memória és adaptív tudásaktiválás. |
| P6/E | Hangfelismerés, szintézis, magyar/angol és bővíthetőség. |
| P6/F | Korlátozott autonómia és Engine-szerződés. |
| P6/G | Rosszindulatú adat, hibás tanulás és biztonsági validáció. |
| P6/H | Vizuális és intelligenciarendszer kapcsolata. |
| P6/I | Teljesítmény, pontosság és erőforrás-optimalizálás. |

Az Engine security boundary, adatkezelés és hibás következtetések visszatartása **minden** P6 alszakasz feltétele, nem halasztható P6/G-ig. A vizuális alap előkészítése nem feltétlen vár a teljes P6-ra. A jelen [roadmap](ROADMAP.md) javasolt folytatása: P4/A-I residual verification → Windows-first platformfüggőségi vizsgálat → izolált Windows Engine/Validator prototípus → egyhardveres funkcionális egyenértékűség → P4/B vizuális PoC és felhasználói döntés → egységes grafikai architektúra → P5/P6 képességfejlesztés → P7 audit. Ez nem indítja el automatikusan egyik fázist sem.

## Orchestrator/Auditor és döntési határ

**DETACHED / INACTIVE / DEFERRED INDEFINITELY.** P8–P9 opcionális történeti roadmap-elemek, nem előfeltételei a fejlesztésnek, buildnek, tesztnek, platformvizsgálatnak, egyhardveres működésnek, GUI-nak, AiSeNa intelligenciának vagy termékelfogadásnak. Meglévő forrásuk, GOV-juk és bizonyítékaik megőrzendők; reaktiválás, újratervezés vagy törlés külön döntés nélkül nincs. Az Engine biztonsági határa ettől függetlenül kötelező.
