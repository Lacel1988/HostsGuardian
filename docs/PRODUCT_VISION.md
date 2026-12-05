# HostsGuardian Evolution – AiSeNa Product Vision

Elfogadott hosszú távú termékszándék, 2026-12-05. Ez a verziókezelt stratégiai referencia a munkamenetek és fejlesztőmodellek közötti folytonosságot őrzi. Nem GOV, nem automatikus implementációs felhatalmazás, és nem helyettesíti a [roadmapot](ROADMAP.md). A ténylegesen elkészült képességeket az [architektúra](ARCHITECTURE.md), az [aktuális állapot](CURRENT_STATE.md) és a [validáció](VALIDATION.md) írja le.

## Termékcél és evolúció

A HostsGuardian fokozatosan egységes, intelligens hálózatvédelmi, diagnosztikai és elemző produktummá fejlődjön. AiSeNa a teljes termék központi vizuális és interakciós eleme: a képességek egységes, érthető és vonzó megjelenítője, folyamatosan elérhető szereplő. Nem külön chatbotként, oldalsó AI-panelként vagy kizárólag háttérszolgáltatásként határozzuk meg a célját.

Elsőként a megbízható háttérországot építjük: Engine/Core, hálózati érzékelés, identitás/kategorizálás, gráf/adatfeldolgozás, jelenlét/aktivitás, infrastruktúra, biztonság/jogosultság és mérhető diagnosztika/elemzés. Ezt követi a közös adat- és kommunikációs szerződések konszolidációja, az egyhardveres működés és az egységes vizuális produktum/AiSeNa-integráció. Ez stratégiai irány, nem minden esetben szigorúan soros munkafázis. A meglévő komponenseket önmagában az új vízió miatt nem dobjuk el és nem írjuk újra.

## Egyhardveres cél, megőrzött modulhatárok

A teljes termék működésének ne legyen előfeltétele két fizikai gép. Engine, Core, Validator, Monitoring & Diagnostics, GUI és AiSeNa képességei egyetlen gépen is működhessenek, egységesen telepíthető produktumként. Ez nem ír elő monolitot, egyetlen processzt vagy nyelvet, és nem szünteti meg a privilege separationt, az IPC/API és felelősségi határokat. Az elosztott működés megőrzése külön döntés.

Az Engine önálló háttérszolgáltatás maradjon. A GUI/AiSeNa hibája, bezárása vagy újraindítása önmagában ne állítsa le az alapvető védelmet. Külön vizsgálandó a Windows/Linux szolgáltatásarchitektúra, a validator hordozhatósága, helyi DNS-telepítés, IPC/API, jogosultságkezelés, egységes telepítés/frissítés/rollback és helyi erőforrásigény. Konkrét célplatform, technológiai migráció és migrációs sorrend nincs elfogadva; a P4/A-I nem végez egyhardveres migrációt.

## Engine: végrehajtási és biztonsági határ

AiSeNa jogosultan megfigyelhet, elemezhet, ajánlhat, GUI-navigációt és műveletkezdeményezést végezhet. Ezek külön lépések a jogosultság-ellenőrzéstől, validációtól és tényleges végrehajtástól. A végrehajtást az Engine ellenőrzi és hajtja végre az alkalmazható szerződések szerint. AiSeNa nem kap korlátlan végrehajtási hatalmat és nem kerülheti meg az RBAC-ot, hitelesítést, DeviceId-bindingot, policy-validációt, auditot, privilege separationt vagy a szükséges felhasználói jóváhagyást.

Az autonómia későbbi határait külön kell meghatározni. A cél a szükségtelen emberi közreműködés csökkentése, kontrollálatlan automatizmus nélkül. Külső adat, felderített hostname, napló vagy rosszindulatú tartalom nem válhat automatikusan végrehajtható utasítássá. Az identity/gráf-index megjelenítési háttérképesség, nem új policy-enforcement authority.

## Intelligencia: megőrzött kutatási irányok

Neuro-symbolic AI; szimbolikus szabályok és bizonyítékalapú következtetés; adaptív tudástár; hálózati összefüggések és anomáliák/potenciálisan rosszindulatú adatok elemzése; bizonytalan identitások másodszintű értelmezése; magyarázható ajánlások; hang- és szöveginterakció; erőforrás-tudatos helyi működés.

Teljes méretű helyi LLM vagy kötelező külső LLM-szolgáltatás nem előírt megoldás. Súly/paraméter-adaptálás, szimbolikus tudástár, epizodikus memória és kombinációik összehasonlítandók. Beszédfelismerés/szintézis, Whisper és más alternatívák pontossága, késleltetése, hardverigénye és költsége mérendő; a C#/Python feladatmegosztás is nyitott. Nincs végleges tanulási mechanizmus vagy modellarchitektúra, és P4/A-I-ben nincs intelligencia-/hangvezérlés-implementáció.

## Orchestrator/Auditor stratégiai státusz

**DETACHED / INACTIVE / DEFERRED INDEFINITELY.** A P8–P9 történeti elemek megmaradnak, de nem kötelező fejlesztési vagy termékelfogadási fázisok. A jelenlegi Orchestrator-architektúra kompatibilitását az AiSeNa célarchitektúrával nem feltételezzük. Egy későbbi újraértékelés egyaránt vezethet megtartáshoz, egyszerűsítéshez, újratervezéshez, részleges újrahasznosításhoz vagy végleges kivezetéshez; egyik eredmény sem előre eldöntött.

Az Orchestrator nem előfeltétele a normál fejlesztésnek, buildnek/tesztelésnek, egyhardveres konszolidációnak, egységes GUI-nak, AiSeNa működésének vagy a végső termékelfogadásnak. Meglévő forrása, GOV-ja és történeti bizonyítékai megőrzendők; e feladat nem aktiválja, törli vagy alakítja át. Háttérbe helyezése nem gyengíti az Engine kötelező biztonsági határát.

## Tartós kontextus és nyitott döntések

[AiSeNa vizuális/interakciós koncepció](AISENA_VISUAL_INTERACTION_CONCEPT.md), [topológiai koncepció](TOPOLOGY_VISUALIZATION_CONCEPT.md), [roadmap](ROADMAP.md), [architektúra](ARCHITECTURE.md), [állapot](CURRENT_STATE.md), [backlog](IDEAS_BACKLOG.md), [kutatási napló](RESEARCH_LOG.md), [korlátok](KNOWN_LIMITATIONS.md), [validáció](VALIDATION.md) együtt adják a projekt tartós kontextusát. A tervezett és megvalósított képességeket mindig külön kell jelölni. Ellentmondó későbbi feladatnál a konkrét eltérést jelezni kell; a stratégiai célt nem módosítjuk hallgatólagosan. A technológia, UI-keretrendszer, autonómia és migráció nem válik elfogadottá pusztán ettől a dokumentumtól.

## Windows-first cél és bizonyítandó konszolidáció

Elfogadott termékkövetelmény, hogy a felhasználó a Settings Storage & Memory területén kiválaszthassa a konfigurálható alkalmazásadatok helyét, megtekintse a kategóriánkénti fogyasztást, és szabályozhassa az opcionálisan növekvő adatok méretét és megőrzését. A védett állapot, karbantartási előnézet és ellenőrzött adathely-váltás követelményeit a [tárhely-koncepció](STORAGE_AND_ARTIFACT_LIFECYCLE_CONCEPT.md) rögzíti. A [Windows-first vizsgálat](WINDOWS_FIRST_ARCHITECTURE_ASSESSMENT.md) az egyhardveres prototípus bizonyítási kapuit részletezi.

Az [AiSeNa intelligenciaarchitektúra-koncepció](AISENA_INTELLIGENCE_ARCHITECTURE_CONCEPT.md) különíti el az elfogadott intelligenciairányt, a kutatási hipotéziseket, a technológiai jelölteket és a ténylegesen nem implementált P6-képességeket.

Az elsődleges célkörnyezet a Lenovo 2560×1600, 16:10 asztali kijelző és egy Windows gépen működő, egységesen telepíthető termék. Ez **Windows-first, nem Windows-only**: a Linux működést és hordozható modulhatárokat meg kell őrizni. A teljes működéshez ne legyen kötelező külön Linux hardver. A Windows Service, platformadapter és helyi folyamatközi kommunikáció jelölt megoldás, nem elfogadott terv. Előbb a jelenlegi Engine/Validator OS-függőségeit, DNS-útvonalat, jogosultságokat, IPC/API/RBAC szerződést, telepítést és rollbacket kell bizonyítani izolált Windows prototípussal. A GUI bezárása vagy hibája mellett a védelmet az önálló Engine tartsa fenn. Az egy gép nem szünteti meg a security és privilege separation határait.

A megőrzött P4/A és P4/A-I adatszerződések az egységes felület alapjai. A teljes snapshot szerializációja és tömörítése lehetséges későbbi szűk keresztmetszet; delta bevezetése csak méréssel indokolható. Az [élő elfogadás](P4AI-LIVE-ACCEPTANCE-REPORT.md) részleges eredményei nem tesznek minden kliensre vagy bindingra érvényes védelmi ígéretet.
