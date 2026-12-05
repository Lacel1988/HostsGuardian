# AiSeNa – tárhely és artifact-életciklus

2026-12-05 · A jelenlegi checkout és Lenovo célzott, read-only felmérése; a tárolási elrendezés javaslat. A platformhatárokat a [Windows-first vizsgálat](WINDOWS_FIRST_ARCHITECTURE_ASSESSMENT.md), a formátumokat és a kvótamodelleket az [adaptív tárolási kutatás](AISENA_ADAPTIVE_STORAGE_AND_COMPRESSION_RESEARCH.md) tárgyalja.

## Lenovo leltár

| Kötet | Kapacitás, GB | Foglalt, GB | Szabad, GB | Fizikai tároló |
| --- | ---: | ---: | ---: | --- |
| C | 511,054 | 182,282 | 328,772 | Külön 512 GB SK hynix NVMe SSD, GPT 3. partíció |
| D | 1 000,186 | 458,793 | 541,393 | Külön 1 TB Kingston NVMe SSD, GPT 2. partíció |

Mindkettő NTFS, 4 KiB-os allokációs egységgel és Healthy állapottal a lekérdezés pillanatában. Ezek OS-kötetértékek. Az alábbi részhalmaz célzottan projektútvonalakat mér; az összegek decimális MB-ban, fájlszintű adatfolyamokon. Tárolósebesség és egészségi előrejelzés egy külön mérést igényel.

| Elhelyezés / szerep | Logikai MB | Lefoglalt MB | Leltári besorolás |
| --- | ---: | ---: | --- |
| C, canonical, külön privát artifact nélkül | 57,16 | 59,50 | ACTIVE. Ebből kb. 41,6 MB bin/obj |
| C, canonical local-artifacts | 159,36 | 162,27 | REQUIRED EVIDENCE / UNKNOWN, vegyes tartalmú |
| C, P1 bizonyíték és korábbi cél-checkout | 481,05 | 484,61 | REQUIRED EVIDENCE / ARCHIVE. Az archív cél korábbi tartalommal |
| C, régi Codex-projektkörnyezet és ellenőrző telepítések | 8 489,18 | 8 547,78 | REQUIRED EVIDENCE / ARCHIVE / REPRODUCIBLE, külön ellenőrzendő |
| C, eredeti P1/B linked worktree | 81,55 | 83,49 | ARCHIVE / REQUIRED ROLLBACK |
| C, két WPF runtime release | 16,26 | 16,45 | ACTIVE és REQUIRED ROLLBACK, kb. 8,26 és 8,20 MB |
| C, WPF állapot, release/állapotmentés, demo és történeti pilot runtime | 594,44 | 601,93 | ACTIVE / REQUIRED ROLLBACK / UNKNOWN |
| D, régi repository és hivatkozott Git-adminisztráció | 10 665,23 | 10 669,86 | ARCHIVE; a megőrzött linked worktree Git common dir-je |
| D, P1/B mentés | 12 267,57 | 12 294,59 | REQUIRED ROLLBACK / REQUIRED EVIDENCE |
| D, release és transfer | 145,94 | 146,56 | REQUIRED ROLLBACK / REQUIRED EVIDENCE / UNKNOWN |
| D, történeti projektanyagok | 51,44 | 51,76 | ARCHIVE |
| **C összesen** | **9 878,99** | **9 956,04** | **42 952 fájlobjektum** |
| **D összesen** | **23 130,18** | **23 162,76** | **20 039 fájlobjektum** |

A leltár read-only Git/worktree, folyamat, ütemezett feladat, szolgáltatás és projektindító egyeztetést tartalmazott. A futó WPF az új release alól jött, a korábbi verzió rollbackként maradt. Windows HostsGuardian/AiSeNa vagy Npcap szolgáltatás nem volt látható; a korábbi Orchestrator-feladat letiltott. A célzott asztali és Start-menü gyökérben egy alkalmazásindító CMD szerepelt, névazonos .lnk nem. A private leltár tartalmazza a launcher-metadata és az elavult/ellenőrzendő jelölteket. A Vivo production és rollback státusza a [meglévő evidence-ből](P4AI-LIVE-ACCEPTANCE-REPORT.md) ismert; friss távoli méret- vagy szolgáltatáslekérdezés nem történt.

A méret összegezése kötet- és NTFS fájlazonosító szerint egyedi. Reparse pointokat nem követünk; a hardlink neveit egy fájlobjektumhoz számítjuk, az összes név elengedése előtt visszanyerhető területet nem becsüljük belőle. A fájlhandle-ből külön EOF és NTFS allocation size értéket kértünk. A névtelen adatfolyam allokációja becslés a ténylegesen felszabadítható fürtökre; könyvtár-, MFT/NTFS metadata, ADS, snapshot, megnyitott handle és hardlink megszűnési időpont nincs benne. A scope, hibák, összegzés és file ID/Git-határok auditálhatóak az ignored privát leltárban. [Microsoft FileStandardInfo](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_standard_info)

Azonos méretű jelöltekből célzott SHA-256 olvasás történt, azonos file ID egyszer szerepel. A kiválasztás kihagyta az érzékeny állapotot, logokat, gyakori adatfájl-formátumokat és 4 KiB alatti elemeket; a beolvasás felső kerete 3 GiB volt. **85 SHA-256 csoport**, **2 355,20 MB** többletallokáció a mért mintában, csoportonként egy legnagyobb allokációjú példány megtartásával. Ez tartalmi azonosságot igazol a mintára; mentési cél, release-szerep és aktív függőség miatt nem törlési keret. A nem hash-elt vagy eltérő hash-ű objektumoknál a leltár önálló tárhelyhasználatot mutat; teljes tartalmi egyediség az előbbiekre UNVERIFIED. A végső scan nem talált hardlinket, reparse pointot, sparse vagy NTFS-szinten tömörített fájlt a célzott gyökerekben, és nem jelzett fájl- vagy hash-olvasási hibát. A pontos útvonalak, digesztek és cleanup-review a Git által kizárt local-artifacts területen vannak. A kötetek és célzott fájlszintű leltár **PASS**; a teljes gép minden másolata, aktív lock/intermittens függőségek és fizikai visszanyerés **UNVERIFIED**.

## Fejlesztői artifact-életciklus

| Besorolás | Teendő és kilépési feltétel |
| --- | --- |
| ACTIVE | Kijelölt checkout, aktív release/bináris, aktuális policy és állapot. Csak verzióváltási vagy alkalmazásművelet kezeli |
| REQUIRED ROLLBACK | Legalább az elfogadott előző release, hozzátartozó kompatibilis állapot és helyreállítási recept; csak sikeres utód- és restore-elfogadás után vizsgálható felül |
| REQUIRED EVIDENCE | Ismételhetetlen futási/log/elfogadási bizonyíték, fixture-provenance, manifest és replay. Külön hozzáférési és retention feltétel |
| ARCHIVE | Történeti Git/privát projektanyag és release. Restore-próba és megőrzési cél szerint felülvizsgálható |
| REPRODUCIBLE | Kiindulási forrás, eszközverzió, függőségek és generáló parancs ismert; bizonyíték esetén a proof és az output manifest megmarad |
| TEMPORARY | Egy futás birtokában lévő staging, scratch és generált fixture. Tulajdonosjelzés és lezárt futás szükséges cleanup előtt |
| CLEANUP CANDIDATE | Csak megvizsgált reprodukálható vagy már elfogadott archivált tartalom; próbálható restore, aktív referenciák kizárása és külön jóváhagyás után |
| UNKNOWN / MANUAL REVIEW | Vegyes vagy ismeretlen állapot, build-cache alakú régi evidence, elavult indító, történeti service/task vagy backup-maradék |

Első kézi felülvizsgálati körben a canonical build cache és a korábbi Codex checkoutek/futtatások bizonyítható, újra előállítható bin/obj/.vs részei. Ezek C-n **996,41 MB** allokációt jelentenek a két csoportban együtt; a megtartható release-ek és rollback/diagnosztikai evidence marad. A régi D repository, a P1/B mentés és a korábbi C checkout nagyobb hozamot ígérhetne, de komponensfüggőség, worktree common-dir, történeti rollback és ismételhetetlen adatok miatt védett felülvizsgálati halmaz. A proof nélküli eltávolítás becsült, igazolt felszabadítható értéke **0 MB**; a C build cache **feltételes felső korlát**, a hash-minta többlete átfedhet vele, ezért nem adhatók össze. Az aktív audit/evidence log, backup és installer payload külön ciklusú. Kézi jegyzék és manifest elegendő a fejlesztői lifecycle-hoz. A felhasználói Settings csak az AiSeNa saját kategóriáit kezeli.

## Elhelyezés és hordozhatóság

| Logikai gyökér | Windows alap/Lenovo javaslat | Szerep és határ |
| --- | --- | --- |
| InstallRoot | Program Files/AiSeNa, rendszerlemez | Aláírt, versioned bináris; szolgáltatás olvas, updater/installer ír |
| EngineStateRoot | ProgramData/AiSeNa/Engine, rendszerlemez | Boot-konfiguráció, policy, regisztráció, séma, kötelező audit/evidence. Engine SID ACL, védett konfigurációs mutató; nincs függés az opcionális kötet elérhetőségétől |
| CredentialRoot | Gépszintű cert/key store és védett Engine storage; GUI saját user scope | Kulcs ACL, helyreállítási kör, rotáció; a titkok kezelése account- és célfüggő |
| UserStateRoot | LocalAppData/AiSeNa | User prefs, kliensállapot és költségkimutatás; opcionális szinkron külön döntés |
| OptionalDataRoot | Alaphelyen szerep szerinti helyi mappa; Lenovo D javaslat | Models/, Knowledge/, Episodes/, Diagnostics/, Cache/ logikai részek; külön ACL, schema és kvóta. A szükséges indulási intelligenciaállapotnak rögzített, védett példányt kell biztosítani |
| DevelopmentWorkspace | Egyetlen C canonical checkout | Az [ADR-0001](ADR-0001-single-active-repository.md) aktív Git döntése érvényes |
| ReleaseArtifactRoot / BackupRoot / ArchiveRoot | D kiválasztott, hozzáférésvédett gyökereiben | Helyfüggetlen build/release és proof manifest, rollback-cache és hosszú távú archívum külön. A bootkritikus telepített/előző release helyi, mindig elérhető példánya külön tartható |

A D szabad kapacitása kb. 212,6 GB-tal több, és fizikailag külön NVMe. Az aktív nagy adatok D-re helyezése javaslat, feltétele a boot és a volume elvesztése utáni degradáció, service-account ACL, teljesítménymérés, titkosítás/hozzáférés és restore-próba. Azonos fizikai lemez két mappája egy meghibásodási tartomány; a C és D külön lemez, de közös gép- és adminisztrációs tartomány. Szükséges a helyreállítható, titkosított, verziózott és időnként offline/off-host mentés, külön credential- és restore-kontrollal. Git nem tárol privát runtime mentést. Az ADR későbbi kiegészítése csak az archiváló és az aktív opcionális alkalmazásadat szerepét pontosítsa az akkori engedélyezett állapot ismeretében. Egyetlen canonical és nincs C–D fejlesztői szinkron.

**E/K** A Settings alatt kiválasztható alkalmazásadat-gyökér. Javasolt első megoldás egy opcionális data root; kategória-override csak igazolt többkötetes igény esetén. Platform adapter adja az alapértelmezést és a jogosultságellenőrzést. Windows alatt Known Folders és volume identity/final handle path; Linuxon XDG felhasználói és disztribúció szerinti service state. A konfiguráció logikai gyökér-azonosítót és relatív kategóriát használjon, a Windows drive letter csak feloldás. Az Engine állapota és a titkok külön jogosultságú rootban maradnak.

## Settings – Storage & Memory

**E** Írható beállítások: hely, opcionálisan növekvő adatok méretkerete és retention ideje, automatikus karbantartás ki/bekapcsolása. Olvasható: teljes fogyasztás, kategória-/kötetbontás, védett adatok, opcionális változás, helytartalék és karbantartási állapot. Manuális cleanup esetén előnézet, becsült fizikai nyereség, ténylegesen felszabadított bájt, kihagyott/hibás tételek és műveleti nyugta. A védett adatok és aktív modellek külön kerettel rendelkeznek, törlésükhöz saját szerződés szükséges.

**K** A kijelzés MB/GB/TB szerint decimális, a belső korlát egzakt bájt. Opcionális technikai MiB/GiB külön jelöléssel. A vizsgált 5 GB a növekvő opcionális adatokra vonatkozó példa; külön számít a program, Engine critical, AI-modell, compaction scratch és minimálisan szabad hely. A 7/30/90/180/365 nap, méretkorlát és idő+méret együtt külön modell. Szabad kapacitás miatti opcionális collect pause aktív maradhat automata cleanup OFF mellett. Látható státusz, számlált drop/skip és lassú újraengedés; a kötelező audit és a védett állapot külön hibaszerződést kap.

**K** Opcionális kategóriánkénti kvóta, napi/havi trend és megtelési előrejelzés, eseménypin, export/archívum, megőrzött aggregátum és tudásmodul kezelés. Az eredményes cleanup kisebb alacsonyabb szintű célra vagy lezárt partíciókra dolgozzon, frissített állapotellenőrzéssel. Lejárt vagy invalid binding nem válik érvényessé hosszabb retention miatt. Felhasználói preference rejtett storage-hibára vagy aktív DB/segment törlésére nem ad engedélyt.

## Tranzakciós adathely-váltás

1. A védett konfiguráció tulajdonosa zárolja a migrációt; feloldja és ellenőrzi a kötet, FS és végső canonical útvonal azonosságát. UNC, removable, opportunistic/cloud-only root és reparse lánc csak külön támogatott szerződéssel; induló jelölt csak fix helyi kötet. Ellenőrizni kell a cél owner/ACL-t, user és szolgáltatás jóváhagyott hozzáférését, tiltott gyökereket és a race elleni handle-alapú ellenőrzést.
2. Kapacitás-preflight a célon bájtban, teljes staging/restore tartalékkal és workfile/WAL mérettel. A forrás dataset timestamp/schema/version megőrzése. Snapshot vagy írók rövid quiesce állapota; SQLite-nál támogatott backup-snapshot és integritásellenőrzés, aktív DB/WAL ad hoc másolása helyett.
3. Másolás stagingbe, ACL újraalkalmazása, flush, manifest/hash, rekordszám és séma ellenőrzése. Zárolt vagy félbeszakadt művelethez tartós migrációs journal és idempotens folytatás. Kötet- vagy jogosultságváltozásnál átváltás blokkolása.
4. A védett szolgáltatáskonfigurációban atomi verziózott mutató az ellenőrzött célra. Startup/read/write probe tényleges user/service identity alatt, újraindítás utáni volume/marker egyezés. A commitig a korábbi root az authority; a cél megnyitási hibája explicit, a két író kizárt.
5. Egyező readback és elfogadás után kijelölt megőrzési idő. A kiindulási példány addig érintetlen. Új írások után rollback előtt journal replay vagy kontrollált export szükséges, a felhasználó által elfogadott helyreállítási ponttal. Újra-elérhető D automatikus split-brain nélkül kapcsolható vissza. Végső cleanup külön jóváhagyással, mérhető nyugtával.

## Egységes installer és uninstall

Install: manifest/aláírás/verzió, ACL-próba szolgáltatásfiókkal, bináris/adat szétválasztása, boot preflight, health és saját tűzfal-scope ellenőrzése. Update: előző kompatibilis release/állapot megőrzése, side-by-side staging, schema compatibility és verziózott pointer, readiness- és hash-readback. Rollback: működő előző bináris, kompatibilis policy/RBAC adatok, konfiguráció és route restore, ellenőrzött hibakód. Cleanup: csak az installer által birtokolt és inaktív, lejárt őrzési követelményű payload; manifest és számlált eredmény. Uninstall: szolgáltatás és saját tűzfalszabály eltávolítása későbbi engedélyezett műveletként, nyitott fájl és rollback ellenőrzése, felhasználói, policy/kulcs, audit és archívum külön export/megőrzés vagy külön jóváhagyott törlés. Közös könyvtár, másik release és felhasználói adat megőrzendő, amíg a tulajdon és a jóváhagyás nincs tisztázva.
