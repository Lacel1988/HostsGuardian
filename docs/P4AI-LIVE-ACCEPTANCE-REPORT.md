# P4/A-I live acceptance és deployment recovery — 2026-12-05

A részletes privát runtime-minták, azonosítók és root-mentési receipt-ek a Git által kizárt `local-artifacts/p4ai-live-20261205` területen maradnak. Az [izolált RC-zárójelentés](P4AI-INDEXED-IDENTITY-GRAPH-INTEGRITY-REPORT.md) és ez az éles jelentés külön bizonyíték.

## RC és regresszió — PASS

Az ellenőrzött RC `release.json` SHA256: `7a48f11f5c7e2eed552a48fdb6321034ad1b88adda39787d0a7058dbfa7b6e76`; 50/50 manifest-fájl egyezett. A version-bound launcher pozitív és három negatív izolált esete PASS; az RC-forrás ZIP-ből végzett Windows regresszió 390/390 PASS. A termékforrás változatlan, új RC nem készült.

## Baseline, mentés és helyreállítás — PASS

Az eredeti P3/B Engine a manuális systemd `reset-failed` és indítás után egészségesen futott; Validator aktív és READY, Monitor 0.4.2, a négy helyi DNS-útvonal válaszolt. A policy revision 155, SHA256 `753a01953f430605942f3ec90cca547eec5a8ce139cd0863b2b1a6f6cf42dde4`. A root-védett első Vivo backup **mind a 25 fájlja** közvetlenül ellenőrzött (`P4AI_BACKUP_25_PASS`), könyvtára 0700 maradt. A helyreállító rollout külön 25 fájlos mentést készített és ellenőrzött. A Windows régi release 54 fájlja, launcher és helyi konfiguráció privát, hash-ellenőrzött mentésben maradt.

Az első rollout hibájának közvetlen oka: az `umask 077` alatt létrehozott release-szülőkönyvtár 0700 root:root lett. Az Engine service user nem érte el a WorkingDirectory-t; a systemd `200/CHDIR` hibát adott. A generikus readiness timeout ezt elfedte. A rollback utáni automatikus indítást systemd start-limit gátolta; a felhasználó Vivo termináljában végzett manuális helyreállítás visszaállította a P3/B állapotot.

A javított privát segéd a tényleges systemd User/Group nevében vizsgálja a teljes release-útvonalat, WorkingDirectory-t és kilenc Engine artifact olvashatóságát **az Engine leállítása előtt**. Csak a szükséges nyilvános release-könyvtárakat állítja 0755-re és artifactokat 0644-re; backup, credential, policy és más privát terület jogosultságát nem lazítja. A `200/CHDIR` és más közvetlen startup hiba azonnal látható. Hibánál célzott `reset-failed` után a rollback valódi szolgáltatás-, DNS-, Validator- és policy-readiness ellenőrzést végez. Az elkülönített, `/tmp` fixture-es root teszt kétszer `P4AI_RECOVERY_ISOLATED_PASS`: 0700 elutasítás, célzottan javított release elfogadása, azonnali startup hiba, start-limit rollback, 0700 privát backup és Monitor-folyamat ellenőrzés. Nem vezérelt production szolgáltatást.

## Kontrollált rollout — PASS

A felhasználó a Vivo saját termináljában egyszer futtatta a hash-ellenőrzött recovery parancsot; eredmény `P4AI_REMOTE_PASS`. A távoli receipt: eredeti backup 25/25, új backup 25/25, service-user útvonal és kilenc artifact preflight PASS. Az új Engine az ellenőrzött P4/A-I RC-ből fut; telepített Engine/Core hash egyezik az RC-vel. A release könyvtár 0755, a privát backup védett. Az új Monitor `0.4.3+p4ai.07060a1d72f8`, `dpkg -V` tiszta, új GUI-folyamat és D-Bus tulajdonos él. A Validator ugyanazzal a PID-del aktív és READY; policy hash és revision 155 változatlan. Az Engine journalban management, UDP/TCP DNS és `Startup complete`; `NRestarts=0`, `Result=success`. A régi release és a rollback-csomag megmaradt. Sikeres váltás után éles rollbacket nem indítottunk.

A Lenovo gépen a megőrzött régi launcher és 54 fájlos mentés ellenőrzése után az asztali indító atomikusan az RC WPF release-re váltott. A tényleges WPF-folyamat az új release-ből fut. A felhasználó saját Admin-fiókjával manuálisan belépett; a Dashboard és a következő olvasási nézetek friss Engine-forrást mutattak. Jelszó nem került parancsba, fájlba, naplóba vagy Gitbe.

## DNS, policy és Validator — részleges PASS

Az új Engine alatt a négy helyi IPv4/IPv6 × UDP/TCP DNS-útvonal válaszolt; szintetikus nem létező név NXDOMAIN lett. Az előre meglévő globális tiltás azonos domainre mind a négy útvonalon `0.0.0.0` sinkhole A-választ adott, míg egy nem tiltott publikus domain valós A-választ. A `NOERROR` válaszkód önmagában ezért nem jelenti azt, hogy a domain engedélyezett. Az upstream állapot `Response`. A policy SHA és revision 155 változatlan; a WPF policy-nézet ugyanazt a revíziót és az Engine döntéseit olvasta. A globális helyi policy-hatás **PASS**, a valódi klienshez kötött DNS-hatás **UNVERIFIED**. Policy-írást vagy szabályváltást nem végeztünk.

A Validator aktív, újraindulás nélkül fut. Az éles WPF diagnosztika azonban `Bindingok: 0`, `Védelmi bizonyíték: nem igazolt`, IPv6 eszközszintű védelem: nem támogatott állapotot jelzett. A folyamat-együttműködés működési jelei PASS; a validált per-device binding, enforcement és teljes kliensoldali resolver-lefedettség **UNVERIFIED**. A történeti 86 DNS-elutasítás okvizsgálata **OPEN**.

## Identitás, topológia és Monitor — részleges PASS

Az Engine-owned éles snapshotot a telepített Monitor parser és topológia-validator olvasta; a gráf referenciaérvényes. A mintában 12 node, 5 link, 1 network; 3 regisztrált, 6 provisional, 2 gateway és 1 Engine node. Input/store/node/link/network/evidence omission: 0; `wholeGraphUnavailable=false`; a történeti evidencia külön jelölt. Minden node access állapota Unknown, így fizikai kapcsolatra nem következtetünk. A WPF Devices nézetben megerősített és javasolt/automatikus eszközök, történeti hostname és ismeretlen jelenlét külön látható. A WPF lista és Monitor diagnosztika különböző vetület, nem számszerűen azonos lista. A Monitor csomag/parser és GUI-folyamat PASS; a natív vizuális redraw, a `WholeGraphUnavailable` éles UI-esete és a WPF bezárása melletti Engine-függetlenség **UNVERIFIED**. Izolált kompatibilitási próbáik az RC-zárójelentésben szerepelnek.

## Rövid teljesítménymegfigyelés — korlátozott PASS

Három, körülbelül 10 másodperces státuszmintában ugyanaz az Engine PID, CPU 0,18–0,36%, working set körülbelül 142 MiB; státuszfájl 54–55 KiB. DNS received 104, az ablakban változatlan; failed, rejected, capacityDropped 0; újraindulás 0. A diagnosztikai processing p95 körülbelül 214–217 ms, upstream p95 14–17 ms, kis mintán. A publikáció körülbelül 4–6 másodpercenként frissült. Ez rövid nyugalmi smoke, nem terheléses kapacitás, SLA, P99 vagy grafikus frame-time elfogadás.

## Minősítés és határ

RC-integritás, mentés, korrigált deployment, új Engine/Monitor és WPF indítás, alap DNS, helyi globális policy-hatás és sértetlenség, valamint referenciazárt topológia **PASS**. Kliensenkénti policy-hatás, validált binding, natív Monitor redraw, ritka teljes gráfhiány UI, GUI-bezárási próba és terhelés/performance SLA **UNVERIFIED**; történeti 86 elutasítás **OPEN**. Ez nem általános security vagy kapacitás-elfogadás. A külön AiSeNa brainstorming-fájl feldolgozása nem igazolt. Termékforrás, új RC, Windows migráció, P4/B vagy grafikai implementáció nem történt. Orchestrator/Auditor: **DETACHED / INACTIVE / DEFERRED INDEFINITELY**.
