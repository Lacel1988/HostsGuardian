# Hybrid Device Fingerprinting v2.0 — végső fejlesztői elfogadás

2026-11-04. **DEVELOPMENT CANDIDATE – NOT APPROVED RELEASE.**

## A. Kiindulás és Gate 0

- Repository közös Git-metaadat: `D:\Project_munka\HostsGuardian\HostsGuardian\.git`.
- Egyetlen módosított worktree: `C:\Users\Lacel\.codex\worktrees\hostsguardian-rc2-release-sync\HostsGuardian`.
- Branch: `codex/hybrid-fingerprinting-v2`.
- HEAD: `769556d2e9a183da272e4f3a114eafe37165498b`.
- A forrás **dirty**: a korábbi, nem commitolt A0/A/B/C fejlesztés megmaradt.
  Ez a HEAD önmagában nem azonosítja a candidate-et.
- Korábbi jelentés: [A0/A/B/C átadás](hybrid-device-fingerprinting-v2.md).
  Annak PASS-ai történetiek; az alábbi futások külön, mostani ellenőrzések.

Az induló fájlhash-ek és Git-státusz a privát `final-acceptance/initial-source.json`
artifactban szerepelnek. A lezáró `source-state.json` az induló állapothoz képesti
új eltéréseket, a HEAD-hez képesti teljes módosított/új fájllistát, a forráshash-eket,
a build idejét és a futtatható állományok hash-eit külön rögzíti.

| Követelmény | Meglévő implementáció / bizonyíték | Valós hiány / beavatkozás |
|---|---|---|
| ARP/NDP, bounded mDNS/SSDP, OUI | PassiveIdentityEvidence, LanDiscoveryRefresh, FingerprintDiscovery; meglévő regressziók | Új collector nem indokolt. DHCP capture nincs; nem került be. |
| Multicast-only láthatóság, TTL, dedup | LanObservationStore és korábbi HybridFingerprintTests; jelenlegi célzott tesztek | Már megoldott; új discovery-pipeline nem készült. |
| Registry és provisional sorok | DeviceIdentityProjection, RegisteredMacCorrelation, EngineProjection | Megmaradt. A két policy-regisztráció nem a discovery teljes eszközszáma. |
| Identitás/kategória különválasztás | Külön session GUID, registry ID, user metadata és binding adatút | Binding/enforcement fejlesztés nem történt. |
| Konzervatív osztályozás | FingerprintRuleProfile.Default, DeviceClassifier, ClassificationReadModel | Generic renderer/casting/OUI marad Unknown; ismételt provider nem emel független supportot. |
| Laptop hostname | DeviceTypes tokenizálás | Az összetett ASUSLaptop alak nem adott szóhatárt. Általános CamelCase/acronym határolás, eredeti tokenek megőrzésével; csak Low javaslat. |
| Konfliktus | Classifier Unknown-t adott, de a prezentáció történeti kategóriát tarthatott meg | Aktuális konfliktusnál Unknown ikon/kategória; a user-megerősítés továbbra is elsőbbséget élvez. |
| Név és felismerési állapot | EngineProjection, EngineDevicesPage | Friss regisztrált alias prioritása, evidence-hostname fallback, semleges név, jól látható felismerési állapot és helyi idő. |
| Közös ikonok | DeviceTypes vector path, DeviceIconPresentation | Új ikonkészlet nincs. Világos témában az ikon a téma szövegkontrasztját használja. |
| Felhasználói megerősítés | Core ConfirmType és Admin full-policy CAS API már létezett | WPF mentési művelet hiányzott. Meglévő Részletek → kategóriaválasztó és igazolt mentés. |
| UX és verzió | Meglévő témák/Devices oldal, közös Release kimenet | Öt elsődleges oszlop; technikai adatok részletekbe kerültek; candidate ablakcím és assembly-verzió. |

## B. Tényleges új változtatások

- `DeviceTypes`: generikus CamelCase/acronym szétválasztás és eredeti tokenek
  együttes használata. A laptop/desktop javaslat Low marad; nincs ASUS-, VivoBook-
  vagy konkrét gépnévre szabott szabály. A PlayStation korábbi névhint megmarad.
- A történeti Printer/TV stb. nem fedheti el az aktuális, nem feloldott konfliktust:
  a lista ilyenkor Unknown. A korábbi summary megmaradhat háttérben; nem aktuális
  kategóriabizonyíték. Explicit felhasználói Unknown/egyéb típus megmarad.
- A Devices főoszlopai: név, kategória/ikon, IP-címek, felismerés, utolsó megfigyelés.
  Állapotok: Megerősített, Javasolt, Ismeretlen, Elavult megfigyelés.
  ID, binding, evidence, rule/support, MAC, session-időpontok és TTL a Részletekben
  láthatók. Hosszú nevek/címlisták a meglévő ellipszis/tooltip és görgetés révén
  olvashatók. Nem készült új oldal vagy arculat.
- Új `DeviceCategoryEditor.cs`: a meglévő Admin `/v2/policy` és
  `/v2/policy/replace` útvonalat használja, friss instance/revision CAS-szal.
  Csak egy már létező, egyértelműen kiválasztott regisztráció metadata kategóriája
  változhat. Az összes többi policy-JSON, eszköz, MAC/IP, szabály és binding megmarad;
  ezt a valódi loopback HTTPS/WPF teszt is összehasonlítja. Visszaolvasás nélkül
  nincs sikerjelzés. Provisional sorhoz érthető tájékoztatás jár, rejtett
  regisztráció nélkül. Operator/Observer nem kap Admin műveletet.
- A 2-es legacy adatséma nem tud kategóriát tárolni: a felület ezt jelzi,
  a mentés megtagadott; nincs automatikus migráció. A fixture az RC.2-nek megfelelő
  4-es sémát használja. A 3-as és 4-es séma támogatott.
- A meglévő headless és HTTPS–WPF suite bővült. Az utóbbi azonosítja a UI hibáját
  az API/fixture hibájától; a hibajelentés stack trace-et is őriz. A régi Block List
  fókuszteszt csupán diagnosztikai adatot kapott, működési szabályt nem változtattunk.

Elutasított bővítések: új collector, új kategória/ikonkatalógus, általános PC/IoT
fallback, vendorból konzol, binding/policy-enforcement módosítás, AI/RAG/Orchestrator,
automatikus sémaemelés, új adatbázis, aktív LAN-refresh és production deployment.

## C. Ellenőrzések — Gate 1–4

| Ellenőrzés | Aktuális eredmény |
|---|---|
| Fingerprint/discovery célzott regresszió | 46 csoport PASS |
| Teljes Core/Engine regresszió | 362 csoport PASS; a végső tokenizer-finomság után ismét ellenőrizve |
| Pinned HTTPS/API/RBAC | 83 ellenőrzés PASS |
| Headless WPF | 25 ellenőrzés PASS, benne HU/EN ikonok, dark/light kontraszt, hosszú név, IPv6-lista, legacy séma, metadata-only változtatás |
| Izolált HTTPS–WPF | 63 ellenőrzés PASS; mentés/readback, változatlan szabályok/bindingok, provisional tiltás, Operator/Observer tiltás, négy nyelv/téma kombináció, keresés és szelekció |
| Teljes Release solution | PASS; a megmaradó CS4014/CA1416 jelzések örökölt figyelmeztetések |
| git diff --check | PASS |

A 63-as WPF kör után a meglévő ikonszín kontrasztját és a régi CamelCase brandhint
megőrzését célzottan ellenőriztük; a végső headless és Core eredmények ezekre is
vonatkoznak. A tesztszámok nem minőségi százalékok és nem valós felismerési arányok.

Korábbi hibás futások megőrzése és értelmezése:

1. A felhasználó nyitott WPF-példánya DLL-lockot okozott; az operátor bezárta,
   utána a normál build sikeres. Nem alkalmazáskód-hiba, nem készült új buildhely.
2. Egy örökölt automatikus fókuszellenőrzés hibázott. Ugyanazon állítás a sikeres
   teljes körben aktív ablakkal és igazolt elő-/utófókusszal PASS; production UI-
   vagy DNS-módosítással nem kerültük meg. A külön hiba oka nem bizonyított.
3. A modal vizuális fájára túl korán kérdező új tesztet layout-várással javítottuk.
4. A régi 2-es fixture-séma elutasította a metadata-t. A production sémát nem
   migráltuk: explicit UI guard és reprezentatív schema-4 fixture készült.
5. Egy új headless kontrasztteszt leválasztott, Window nélküli template-en várt
   élő erőforrás-frissítést. A valódi témaváltás oldalt épít újra; a teszt ezt
   reprodukálja. Nem lazítottuk az elvárt színegyezést.

Nem indult korlátlan javítási ciklus. Az izolált fixture-ek és tesztablakok
szabályosan leállnak; nem marad felügyelet nélküli teszt-Engine.

## D. Valós LAN — Gate 5: NOT TESTED

Nem történt aktív scan, explicit discovery refresh vagy production-módosítás.
A szokásos V231 connection fájl nem volt elérhető, és a futtatáshoz nem állt
rendelkezésre hitelesített production felhasználói session. Ez nem bizonyítja,
hogy a Linux Engine nem elérhető; csak az engedélyezett, hitelesített mérési út
hiányát rögzíti. Production credentialt/sessiont nem találtunk ki vagy kerültünk meg.

A korábban látott nyolc Monitor device/source sor és két policy-regisztráció
történeti megfigyelés, nem új eredmény. Fizikai eszközszámot, pontossági százalékot
és új élő felismerési PASS-t nem állítunk. A mobiltelefon és DNS-megkerülés nem
része az elfogadásnak. A korábbi DNS block–restore checklist e feladatban nem követelmény.

## E. Candidate — Gate 6

- Build: Release, `net8.0-windows`, a meglévő
  `rc2/source/HostsGuardian.Wpf/HostsGuardian.DesignPrototype.csproj` projektből.
- Build befejezése: **2026-11-04 18:52:47 Europe/Budapest**.
- EXE: `C:\Users\Lacel\.codex\worktrees\hostsguardian-rc2-release-sync\HostsGuardian\rc2\source\HostsGuardian.Wpf\bin\Release\net8.0-windows\HostsGuardian.V231.exe`.
- EXE SHA-256: `995DB886E2CEA0A403AFCAEE0DE9A536349691A4974BB342BE2B5AB7327BC8F2`.
- WPF DLL SHA-256: `0E7E770437B3062989CA3EAE732884B9B372C94FDE033D5F339E730098998646`.
- InformationalVersion: `2.3.1-hybrid-v2-development-candidate`;
  az ablakcímben is megjelenik: **DEVELOPMENT CANDIDATE – NOT APPROVED RELEASE**.
- Az EXE .NET apphost; önmagában a hash-e nem írja le az összes végrehajtott kódot.
  A `source-state.json` a WPF DLL, Core DLL és további runtime fájlok hash-eit is
  rögzíti. Az EXE-t a meglévő teljes buildkönyvtárból kell futtatni.
- Az induló candidate runtime egyszeri archívuma `previous-candidate.zip` a privát
  evidence-könyvtárban maradt. Jóváhagyott release-archívumot nem írtunk felül.
  Nincs új buildrendszer vagy indokolatlan EXE-másolatgyűjtemény.
- A forrás nem commitolt; nincs Git commit, push, merge vagy deployment.

## F. Döntés és Gate 7

Gate 0/1/2/3/4/6: **PASS a dokumentált fejlesztői és izolált hatókörben**.
Gate 5: **NOT TESTED**. Gate 7: **fejlesztői szinten lezárt, emberi elfogadásra kész**.
Végleges kiadás / production-ready minősítés nincs: hiányzik a hitelesített valós
LAN-megfigyelés és az operátor elfogadása. Az Orchestrator managed állapota változatlan
NO-GO; nem használtuk vagy javítottuk.

## G. Következő emberi lépés — legfeljebb három

1. A fenti candidate-et a teljes buildkönyvtárból indítsd, ellenőrizd az ablakcímet;
   meglévő, megbízható Engine-kapcsolattal Admin/Observerként jelentkezz be. Aktív
   refresh nélkül rögzítsd a `/v2/discovery` jogosult sorait és a keresés nélküli WPF
   listát; külön jelöld a registry-, discovery- és megtartott/elavult sorokat.
2. Fizikailag azonosítsd az Asus VivoBookot, az ismert TV-t és Windows PC-t,
   valamint legalább egy Unknown sort. Jegyezd fel a kategóriát, állapotot,
   releváns evidence-t, esetleges hiányt/duplikációt és UI-problémát. Low laptop
   javaslat elfogadható; generikus renderer/OUI alapján biztos TV/konzol nem.
   Hiányzó eszköz: NOT TESTED; indokolt Unknown nem hiba.
3. Csak már regisztrált eszközön, Adminnal próbáld ki a Részletek → kategória
   megerősítését, majd frissítést és új WPF-indítást. A mentett kategória maradjon
   meg; provisional sor ne regisztrálódjon. Egyeztesd az eredményt a jelentéssel,
   majd külön dönts a kiadási elfogadásról. DNS-, binding- és router-művelet nem kell.
