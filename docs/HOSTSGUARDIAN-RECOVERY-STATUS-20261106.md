# HostsGuardian helyreállítási állapot — 2026-11-06

> Történeti feljegyzés. A korabeli Orchestrator- és governance-feltételek az akkori futásra vonatkoznak. Az aktuális fejlesztési útmutató a munkafa gyökérszintű AGENTS.md fájlja.

**PARTIAL.** A D: munkafa és a két V231 build elkülöníthető, az RC.2 Engine elérhető, a meglévő fingerprint binárisok célzott izolált ellenőrzése sikeres. A termékforrás írása és a managed próba blokkolt. Kiadásváltás és valós LAN-elfogadás nem történt.

## Munkakörnyezet

- A Git egyetlen regisztrált munkafát mutat a `D:\Project_munka\HostsGuardian\HostsGuardian` útvonalon, `codex/hybrid-fingerprinting-v2`, HEAD `769556d`. A vizsgálat elején 28 módosított vagy nem követett útvonal és 199 figyelmen kívül hagyott RC.2 útvonal volt. Az aktív munkafa helyi V3 fejlesztési állapotot tartalmaz, ezért tiszta stabil forráskiadásnak nem minősíthető.
- A C: megadott `outputs\HostsGuardian-binding-6a339019` könyvtára futtatható csomag, PDB-kkel és futási/UAT állományokkal. Teljes fejlesztési checkout vagy buildelhető forrás nem igazolt. A tervezett C: WORKING / D: STABLE felosztás így még nem áll fenn.
- A `.git\workspace-recovery-20261106` mentési könyvtárban a manifest és a ZIP-ek jelen vannak. A korábban jelentett 335 fájlos összevetést és az archívumok restore-próbáját ebben a körben nem ismételtem meg. Meglévő forrást és mentést nem írtam felül.
- A gyökér `AGENTS.md` betöltve. A dokumentum Fingerprinting és Binding GOVERNANCE STOP-ot rögzít, az általa előírt mérvadó worktree már nem létezik. A gitben megmaradt Orchestrator-ág nem helyettesíti a kijelölt útvonalat. Technikai kikényszerítés NOT VERIFIED.

## WPF buildazonosság

| Vizsgált csomag | Bizonyíték | Állapot |
|---|---|---|
| C: `HostsGuardian-binding-6a339019\HostsGuardian.V231.exe` | Termékverzió `2.3.1-hybrid-v3-development-candidate+769556d2e9a183da272e4f3a114eafe37165498b` | PROVENANCE UNKNOWN. A könyvtárnév önmagában nem bizonyítja a forrás-commitot. |
| D: `rc2\source\HostsGuardian.Wpf\bin\Release\net8.0-windows\HostsGuardian.V231.exe` | Azonos apphost SHA-256 és termékverzió, eltérő alkalmazás-DLL, Core DLL és runtimeconfig | Izolált fingerprint UI PASS. A teljes helyi forrással való buildazonosság NOT VERIFIED. |
| D: `HostsGuardian.Wpf\bin\Release\net8.0-windows10.0.17763.0\HostsGuardian.Wpf.exe` | `0.4.0+6038615e2cfc121dfd9c3e8682c049304c7be25f` | Külön, korábbi termékvonal. |

Közös V231 apphost SHA-256 `d68ffce2d8e7cccfa5fb20ae5ca4434b9c3864a86652e26445a5eee02b2cd15c`.
V231 DLL C: `51dd40476d3369f18b07909512d1dfcd62fd83e7cd019fd73bd58ba4bff8b3f`, D: `6d37951cb5e72a412893e975875cc93db34b9215c63313663fe97a75096b9545`.
Core DLL C: `49a5f03db9252bf05eaaca0458cd3e03b4ba0b3fb66e6f9c7d47e5c7b36a2240`, D: `888be05c517ae7be9bf6605a93213ae29b5748a3393210a622b21743b7c84341`.

A fingerprint UI-val ténylegesen ellenőrzött indító a D: V231 a fenti RC.2 útvonalon. A C: DLL-ben az izolált tesztkapcsoló nem volt megtalálható, ezért az alkalmazást nem indítottam el. A C: és D: teljes Devices, Domains, Activity és AI Analyst képernyőinek összevetése, valamint a legfrissebb jóváhagyott build kijelölése NOT VERIFIED.

## Linux Engine és kompatibilitás

- SSH-n a `hostsguardian-engine.service` és a hálózati validator aktív. Engine PID 1452, ExecStart release `HG-2.3.1-RC2-20261102-0b501e3e0439`. Az effektív WorkingDirectory másik release alatt van, `/opt/hostsguardian/releases/c74c828e1e9a4680/engine`. Ezt egy későbbi cutovernél párként kell kezelni.
- UDP/TCP 53 figyel, API TCP 3000 a `192.168.1.193` címen. A Windowsról küldött hitelesítés nélküli HTTPS GET `/health` HTTP 401-et adott. Ez elérhetőséget igazol. A próba nem ellenőrizte a szerver tanúsítványát vagy az alkalmazás hitelesített kapcsolatát.
- Statikusan a D: WPF külön vetíti a `/v2/discovery` megfigyeléseket, a `/v2/policy` regisztrációkat és a `/v2/bindings` adatokat. A frissesség hiányát megjelöli. Az élő API → Engine → V3 és a C: alkalmazás végpontja, az éles policy, a bindinglista friss állapota és az eszközszintű hálózati hatás NOT VERIFIED.

## Fingerprint V3

A meglévő implementáció szabályprofilra épülő eszköztípus-becslést, bizonyítékkezelést és WPF megjelenítést tartalmaz. A becsült kategória, a jelenlét és a binding külön állapot. A `deploy_v3.py` meglévő `PENDING APPROVAL` módosítása megvan, SHA-256 `705fe1b11e4e1533b322d9ebc84f5fb306c6ae22d714b5b19d4ab05514ef5e86`.

- Meglévő D: regressziós bináris, `--fingerprint-tests` **49 csoport PASS**, exit 0. Ide tartoznak a Core, a felismerési és a discovery fixture-ök.
- Meglévő D: WPF bináris, `--verify-fingerprinting` **26 PASS**, exit 0. Bizonyíték `%TEMP%\HG-recovery-wpf-05fefe6f564d47b68b65299f23cb351c\checks.json`.
- Meglévő D: regressziós bináris, `--rbac-regression` **55 csoport PASS**, exit 0. Izolált integrációs és negatív HTTPS/RBAC esetek. A hibás tanúsítványra és foglalt portra vonatkozó fixture-naplók a teszt részei.
- Friss build és valós LAN-elfogadás nem futott. A bizonyítékok a meglévő binárisokra vonatkoznak. A következő termékegység írása BLOCKED.

## Orchestrator és G5

Az Orchestrator forrás egy része elérhető a `codex/orchestrator-g3` ágon (`bbc98b66bd0698c65a06ff99875073c9cc138ea4`), a korábbi aktív runtime worktree nincs meg. Az ág tartalma önmagában nem igazolja a teljes korábbi, helyi futtatókörnyezet visszaállíthatóságát. Új managed E2E BLOCKED.

| Kapu | Történeti bizonyíték | Ebben a körben |
|---|---|---|
| G1–G2 | Az eredeti `b21acd96668446ed807168fce28f4d95` ledgerben engedélyezett és forráshoz kötött dispatch | Új futás nem történt |
| G3 | Developer-művelet sikeres | Új futás nem történt |
| G4 | Jóváhagyott utóállapot PASS, a segédprogram jelenlegi hash-e egyezik | Fájlhash-ellenőrzés PASS, teljes új G4 nem történt |
| G5 | BLOCKED a Reviewer-válasz szerződésének ellenőrzésén | Élő futás és gyökérokjavítás nem történt |
| G6 | PENDING, a meglévő elfogadási út hitelesített G5 completion bizonylatot vár | Operátori elfogadás nem történt |

A korábbi G5 futás a négy bizonyított judgmentet és üres `uncertainties` listát követelő PASS-validáción állt meg. A nyers válasz hiányában az érintett mező, az esetleges szemantikai bizonytalanság és az esetleges téves elutasítás NOT VERIFIED. Nincs bizonyíték arra, hogy a G4 forrása eltért vagy a Reviewer-bemenet hibás volt. A korábbi izolált szerződésteszt az elutasítási osztályt reprodukálta. Az adott élő választ nem reprodukálta.

## Erőforrások és következő lépések

Új managed futás, Reviewer, újrapróbálkozás, klón és worktree **0**. A tesztek elkülönített ideiglenes kimenetet használtak. Audit-specifikus token- és memóriaadat nem áll rendelkezésre.

1. Az operátor rendezze a tényleges D: munkafa GOVERNANCE STOP-ját és a hiányzó mérvadó útvonalat, vagy jelöljön ki meglévő, engedélyezett forrásmunkafát.
2. A C: csomaghoz igazolja a build-manifestet és a forrásállapotot, mielőtt WORKING vagy kiadási jelölt szerepet kap.
3. Engedélyezett forrásból ellenőrizze az új buildet és a V3 módosításokat, majd végezzen hitelesített, olvasási API-összevetést.
4. A valós LAN-elfogadás és a kiadási döntés külön kapu marad.
