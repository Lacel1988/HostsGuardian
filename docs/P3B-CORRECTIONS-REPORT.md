# HOSTSGUARDIAN – P3/B CORRECTIONS & RELEASE CANDIDATE REPORT

2026. november 29. Kiindulás: `cd22d4d488066447df171f7e3ecd7fe24cade047`, canonical `dev/v3`. Nyers bizonyítékok és kiadások a Git által kizárt `local-artifacts/p3b` könyvtárban; személyes hálózati adat nem része a jelentésnek.

## 1. Executive Summary

Elkészült az Engine közös routeres névprojekciója, a megőrzött health-figyelmeztetések magyarázata és a hash-/verzióellenőrző kiadási indító. A limitek változatlanok. Friss Windows és natív Linux izolált tesztek sikeresek; production kiadásváltás nem történt. A kiadás konkrét commitját és SHA-256 értékeit a privát RC `release.json` tartalmazza.

## 2. Igazolt hibaokok

A discovery API hozzákapcsolta a routeres neveket, a Monitor diagnosztikai snapshotja kihagyta ezt. A régi desktop indító történeti munkafából, fájldátum alapján választott más WPF-binárist. Az éles kapacitás-elutasítások forgalmi eredete továbbra sem igazolt. A grafikon általános hibájára nincs bizonyíték.

## 3. Egységes routeres névprojekció

A meglévő NetworkInfrastructureDiscovery.Project egyesíti a bounded névcache és a DeviceIdentityProjection használatát. A háttérgyűjtő tárolja a helyi útvonaladatokat; a közös projekció nem végez OS- vagy hálózati I/O-t, nem módosít policy-t. Az ApiServer ugyanezt kapcsolja az Engine-diagnosztikához; így a discovery API/WPF és a Monitor Device/DNS/topológia azonos szemantikájú LAN-sorokat kap. A névprojekció és LAN-megfigyelés a DNS-számlálók gate-jén kívül fut. A Monitor továbbra is a korlátozott, tulajdonos számára olvasható status snapshotot kapja, nem a teljes privileged API-t.

## 4. Adatforrás és TTL szemantika

A forrás, eredeti idő, router, TTL és megjelenítési lejárat megmarad. TTL=0 esetén a név történeti megfigyelés; nem friss DHCP-lease vagy kézi alias. A meglévő konfliktus-/MAC-/prefix-/lejáratkezelés megmarad. A név nem igazol online állapotot, kategóriát vagy bindingot. A mentett alias külön mező. Az útvonalcache a meglévő 15 másodperces háttérciklussal frissül; a hiányzó cache nem ad új nevet.

## 5. Kapacitáskorlátok tényleges működése

UDP: alapérték 16 párhuzamos feldolgozás, konfigurálható 1–64 között. A fogadó loop az elkészült taskokat eltávolítja, majd megtelt kapacitásnál az új csomagot eldobja. Nincs alkalmazásszintű várakozási sor vagy korlátlan Task.Run. A kernel socketbuffer külön, itt nem mért sor. A capacityDropped a rejected részhalmaza; a kódban a UDP admission út növeli. TCP: 16 aktív kapcsolat, 16-os listen backlog, kapcsolatonként soros framed feldolgozás, 30 másodperces olvasási/írási határidő. A visszautasított TCP-kapcsolat külön számláló, nem received DNS-kérés.

Az UDP-hely az upstream várakozás és válaszküldés végéig foglalt. Az upstream timeout 10–10000 ms, retry 0–2; az opcionális fallback újabb próbálkozásokat adhat. Emiatt rövid burst vagy lassú upstream is megtöltheti a kapacitást. Fingerprinting/multicast külön bounded háttérablakban fut; infrastruktúra-frissítés legfeljebb 16 kérdés/perc, négy párhuzamos kérdéssel és 500 ms határidővel. A javítás a korábbi LAN-observation műveletet is kivitte a counter gate-ből. Közvetlen bizonyíték nincs arra, hogy a korábbi éles elutasítást ezek okozták. Nem történt limitemelés vagy backpressure-gyengítés.

## 6. Reprodukált és nem reprodukált események

Szintetikus loopback Engine: 1000 soros tiltott kérés, majd 200 kéréses burst szándékosan néma loopback upstream felé (50 ms timeout, retry 0). Windows és Linux: 1200 received, 1000 blocked, 16 failed/timeout, 184 capacity drop. A 92%-os burst-drop arány ehhez a mesterséges telítéshez tartozik. A következő normál kérés sikeres; a párhuzamosság csúcsa 16, a leállítás után 0. Külön valódi TCP-kapcsolati teszt ellenőrzi a 16-os korlátot és a framed kérés elszámolását. A történeti 86 éles elutasítás eredete ebből nem következik. A rövid 14:52:44–54 production mintában hat kiolvasás mellett 2 received és 0 capacity-drop növekmény volt; PID 1345, policy 151, Healthy. Ez nem reprezentatív hosszú távú mérés.

## 7. Teljesítménymérések

| Környezet, 1000 loopback tiltott kérés | Throughput | P50 | P95 | P99 | Process CPU-idő | RSS |
|---|---:|---:|---:|---:|---:|---:|
| Windows, végleges teljes regresszió | 10907 q/s | 0,077 ms | 0,140 ms | 0,212 ms | 265,6 ms | 144756736 byte |
| Natív Linux, végleges diagnosztikai futás | 6400 q/s | 0,137 ms | 0,249 ms | 0,336 ms | 540 ms | 115986432 byte |

A CPU-idő teljes process-idő különbsége, nem CPU-százalék. A percentilisek a sikeresen válaszoló soros blokkolási fázis kliensidejét mérik; nem reprezentálják a burst eldobott kéréseit. A sor kapacitása az alkalmazásban 0; a kernel sorhossza nincs mérve. A Linux-mérés ugyanazon gépen, elkülönített portokon futott, ezért nem független hardverbenchmark. Nincs throughput-SLA vagy történeti teljesítményjavulási állítás. A nyers LOAD/PERF sorok privátak és megismételhetők a `--diagnostics-tests` kapcsolóval.

## 8. WPF indító megoldása

A `packaging/Start-HostsGuardianRelease.ps1` a saját kiadási könyvtárának release.json fájlját használja. Ellenőrzi az artifactok SHA-256 értékét, a forráscommit alakját, a WPF ProductVersion egyezését és a kötelező EXE/DLL jelenlétét. Elutasítja a könyvtárból kilépő útvonalat és a közvetlen reparse artifactot. Nincs történeti munkafa- vagy dátumkeresés. A manifest és a kiadási könyvtár megbízható telepítési input, nem digitális aláírás vagy új biztonsági rendszer. Négy izolált ellenőrzés PASS: helyes csomag, hibás verzió, útvonalkilépés, módosított artifact. A tényleges desktop indító változatlan. Visszaálláskor a korábbi teljes kiadás és saját indítója választható.

## 9. Monitoring/Health korrekciók

A grafikon nem lett átírva. A komponens állapotának kezdőideje megjelenik; az upstream figyelmeztetés mellett szerepel, hogy tartós jó megfigyelések szükségesek és ritka forgalom megőrizheti a figyelmeztetést. Ez nem állítja, hogy minden adott eset oka alacsony forgalom. A kapacitáskiesés és TCP-kapcsolatelutasítás indulás óta összesített, érthető szöveget kap, a rejected részhalmazára figyelmeztetéssel. A hiányzó/zero latency, restart/reset és health-hiszterézis meglévő tesztjei megmaradtak.

## 10. Windows- és Linux-validáció

| Friss készlet | Eredmény |
|---|---|
| Windows teljes solution Release | PASS; kezdeti teljes build 7 örökölt figyelmeztetés, 0 hiba; végső inkrementális build 0 hiba |
| Windows teljes regresszió | 378 csoport PASS |
| Windows fingerprint/infrastruktúra célzott | 35 csoport PASS, az új közös projekciós csoporttal |
| Binding automation | 63 csoport PASS |
| HTTPS/RBAC integráció | 117 ellenőrzés PASS |
| WPF binding/fingerprinting | 21 / 35 ellenőrzés PASS |
| Valódi WPF + izolált HTTPS | 99 ellenőrzés PASS |
| Külön Engine/WPF folyamatú visszaolvasás | PASS: kézi kategória és tiltott listaelem megmaradt |
| Natív Linux Core/Engine/teszt build, SDK 8.0.134 | PASS |
| Natív Linux diagnosztika/dual-stack | 48 csoport PASS, UDP/TCP, IPv4/IPv6, status jogosultság és kapacitás/helyreállás |
| Natív Linux névfelderítés/projekció | 35 csoport PASS |
| Natív Linux Python/GTK | 88 teszt PASS, nincs skip |
| Natív Monitor .deb és közvetlen launcher smoke | PASS, nem telepített csomag |

A készletek átfednek, nem összegezhetők egyedi tesztszámként. Az első Windows teljes futás egy meglévő 5 másodperces TCP-restart tesztben timeoutolt; változatlan elvárásokkal a későbbi teljes futások sikeresek. A külön diagnosztikai kapcsoló a meglévő SecurityTests tanúsítvány-előkészítését is futtatja. A Linux-csomag első buildjéből hiányzott a katalógus és a sortörésszabály; javított átadás után sikerült. Egy szerkesztési kódolási hiba javítva. A meglévő adatvédelmi teszt általános `credential` szókeresése helyett konkrét titokútvonal-/private-key-/Bearer-kizárás történik. A GTK-fixture mockolja a control előtti status olvasást; szolgáltatásműveletet nem hajt végre.

## 11. DeviceId/RBAC/policy regresszió

A routeres név nem módosít regisztrációt vagy validált kötést. A közös projekció TTL=0, lejárat, mentett alias, két tulajdonos, eltérő observation ID és a counter gate elengedésének esetét ellenőrzi. A korábbi MAC/prefix-konfliktustesztekkel együtt PASS. A topológia neve is ellenőrzött. P2 kategóriareset és kézi/automatikus elkülönítés a teljes és WPF tesztekben megmarad. Admin/Operator/Observer ellenőrzések valódi, elkülönített HTTPS munkameneteket használnak; ez nem production szerepkör-elfogadás.

## 12. IDEAS_BACKLOG és RESEARCH_LOG

Elkészült a két egyszerű fejlesztési dokumentum és a ROADMAP hivatkozása. A P4/A–B, közös presence, P5–P9 ötletek és technikai adósságok megőrzöttek. A november 20–27-i kutatási állítások az átadott heti jelentésből származóként jelöltek; nincs önálló kutatási ellenőrzési állítás vagy roadmap-irányváltás.

## 13. Commit és remote push

A javítások és dokumentumok tételes diff-/titokellenőrzés után commitolva: `2cbadb411c16667634db0f3a281ca0b360fccad6`. Az RC ebből a forráscommitból készült. A kiadási lezárás külön dokumentációs commit; a két commit az engedélyezett origin/dev/v3 ágra kerül, a végleges távoli SHA-egyezés az átadásban és privát bizonylatban szerepel. Artifact és nyers bizonyíték nem kerül a public repositoryba.

## 14. Release candidate és artifactok

A `packaging/New-ReleaseCandidate.ps1` tiszta, commitolt forrásból készít új, külön könyvtárat, közös információs verzióval Engine/WPF publish kimenetet, natív Monitor .deb másolatot, Monitor-forrást és SHA-256 manifestet. A Windows SDK 9.0.301; a natív validáció SDK-ja 8.0.134/Python 3.12.3. A manifest megőrzi a forráscommitot és a release ID-t; a privát buildinput-bizonylat megőrzi az SDK/runtime és dependency-verziókat. Az Engine framework-dependent net8.0, a WPF net8.0-windows; megfelelő .NET 8 és Desktop runtime szükséges. A Monitor Python 3/GTK4 és a meglévő cairo bridge környezetet használja. Elkészült: `HG-2.3.1-p3b-rc.2cbadb411c16`, Engine/WPF `2.3.1-p3b-rc.2cbadb411c16`, natív Monitor `0.4.1+p3b.2cbadb411c16`. A release.json 50 artifactot ellenőriz; SHA-256: `5d7dd958cebe02d608476f3754cef8dee8bf71d4f353685c8f446bb308205c63`. Az indító VerifyOnly PASS; az Engine verziója egyezik, a csomagolt WPF újra 35 fingerprinting és 21 binding ellenőrzést teljesített. A manifest tartalmazza a build-inputs.json és a natív .deb hash-ét is. A végleges Monitor-forráson 88 natív GTK teszt PASS, majd az abból épített és kicsomagolt .deb közvetlen launcher smoke PASS.

Az Engine RC framework-dependent IL publish Windows alatt készült, a forrás natív Linuxon lefordult és tesztelt. A végső Engine publish bináris külön natív újrafuttatása nem történt; a readiness nem production elfogadás. A privát artifactok a repository Gitből kizárt `local-artifacts/p3b/HG-2.3.1-p3b-rc.2cbadb411c16` könyvtárában vannak. A csomagolt .exe Windows apphost; Linuxon az Engine a `dotnet HostsGuardian.DnsEngine.dll` belépéssel futtatható. A meglévő, géphez kötött runtime-adatok nem részei a kiadásnak. Ez előkészített release candidate, nem telepített production release.

## 15. Deployment- és rollback-terv

Külön engedélyezett karbantartási ablak: policy, privát userstore/trust/cert és aktuális kiadás külön megőrzése; a release manifest/hash ellenőrzése; Engine verziókönyvtár, WPF verziókönyvtár és Monitor-csomag kompatibilis átadása. A megőrzött jó kiadás `HG-2.3.1-v3-sync-e0708a1a-b88ad05aff18`. A történeti váltóscriptek adott géphez kötött útvonalait ellenőrizni kell; a retired Orchestrator release scriptje linked-worktree feltételezése miatt nem használható változtatás nélkül. A meglévő runtime kiadási könyvtár-váltás és megőrzött előző kiadás a rollback alapja; új automatikus production vezérlés nem készült.

Readiness: listener UDP/TCP IPv4/IPv6, TLS és session/RBAC, policy schema/revision/filtering, friss owner-only status, közös nevek, kis DNS-kontroll. Hibás policy-visszaállítás, listener/TLS/filtering vagy inkompatibilis snapshot esetén az előző teljes kiadásra visszaállás és eredeti privát adatok megőrzése szükséges. Visszaállás nem törölhet teszteletlenül új állapotot. A desktop indító tényleges átállítása és restart csak ebben az ablakban történhet.

## 16. Nyitott problémák

A történeti 86 kiesés oka; tényleges hosszú távú kapacitásprofil; éles SmartBox kategóriaeset és névmegjelenítés a javított kiadással; production restart utáni név/kategória; időzített eszközpolicy és éles Operator/Observer elfogadás. A teljes dependency-lock és bitazonos build továbbra is technikai adósság. A release nem állítja a régi incidensek mindegyikének megoldását.

## 17. Production érintetlensége és Orchestrator inaktivitása

Nem történt production policy-/RBAC-/DeviceId-/konfigurációírás, kiadásváltás, restart vagy desktopindító-átállítás. A natív terhelés kizárólag szintetikus, loopback/high-port fixture volt, saját ideiglenes state/userstore/cert használatával. Production forgalom vagy böngészési név nem került tesztfixture-be. Az Orchestrator/Auditor nem lett aktiválva; GOV és későbbi fázisok változatlanok.

## 18. P3/B PASS / REVISE / BLOCK

Izolált implementáció és validáció: PASS. Artifact-előkészítés és manifest/indító ellenőrzés: PASS. A commit/push és távoli SHA-egyezés végső bizonylata az átadásban szerepel. Élő production elfogadás: nem történt. A történeti kapacitáseset nyitottsága nem teszi sikertelenné a bizonyított célzott korrekciót.

## 19. Következő engedélyezendő production művelet

Egyeztetett karbantartási ablakban a konkrét, hash-sel azonosított RC telepítése, szolgáltatásrestart és a verzióhoz kötött desktop indító aktiválása, readiness és rollback-kontroll mellett. A P3/C élő elfogadás külön feladat; a jelen munkával nem kezdődik el.

A biztonsági automatikus ellenőrzés a teljes forrásátadást, majd a szűkített csomagot is elutasította. A felhasználó ezután kifejezetten jóváhagyta a 199 fájlt, majd a két hiányzó buildinputot és a szükséges frissítéseket. Egy későbbi elutasítás után ezt a meglévő, szó szerinti felhatalmazást igazoltuk; a jóváhagyott szűk csomag átadása sikerült. Production forrás- vagy environment-export nem történt.
