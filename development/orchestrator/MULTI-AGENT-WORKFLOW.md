# Human-in-the-Loop Multi-Agent Development Workflow

Tervezési döntés, 2026. november 3. **A teljes célarchitektúra nincs implementálva.**
A külön engedélyhez kötött, managed completionhöz kötelező Independent Reviewer-adapter
határait az [integrációs leírás](INDEPENDENT-REVIEWER.md) rögzíti. Fixture-validációja
nem új valódi managed modellpilot és nem G6 ACCEPT.
A Development AI Orchestrator külön fejlesztésirányítási eszköz. Nem része a
telepített Engine/WPF/AiSeNa futásidejének. Ez a dokumentum nem ad végrehajtási,
commit-, push-, merge-, recovery- vagy új szolgáltatástelepítési engedélyt.

## Operátori lezárás (2026-11-04)

**HUMAN DECISION: PROCEED WITH HOSTSGUARDIAN DEVELOPMENT.** Az operátor a
jelenlegi Orchestrator-fejlesztési szakaszt és hibajavítási ciklust dokumentált
korlátozásokkal lezárta. Állapot: **PHASE CLOSED — AWAIT NEXT DEVELOPMENT TASK**.
Ez fázislezárási döntés; nem G6 ACCEPT és nem teljes integrációs elfogadás.

- A managed workflow **NO-GO** marad. Sikeres teljes G5-integráció nem igazolt;
  a külön-külön sikeres komponensek nem jelentenek teljes E2E PASS-t.
- G6 továbbra is külön, kifejezett emberi jóváhagyás. A Mandatory Independent
  Review Policy és a G1–G6 szabályok változatlanok; kötelező ellenőrzés nem
  kerülhető meg, a nem igazolt managed review nem helyettesít független review-t.
- A korábbi Stage 2 `RuntimeError` gyökéroka **INCONCLUSIVE**. A friss Reviewer
  runtime autentikációja **NOT_VERIFIED**. A konfiguráció-előkészítés OFFLINE PASS
  eredménye nem bizonyít autentikációt vagy élő integrációt.
- A korábbi bizonyítékokat és konfigurációkat meg kell őrizni. A korábbi élő-
  és hálózati engedélyek nem öröklődnek új futásokra.
- További E2E-próba, Reviewer-/modellindítás vagy automatikus javítás nem indul.
  Commit, push, merge és deploy külön engedély nélkül tilos.
- A HostsGuardian további fejlesztése folytatható a kötelező ellenőrzések
  megtartásával; a következő konkrét feladatot külön emberi utasítás határozza meg.

A lezáráskor megőrzött R1–R9 besorolások változatlanok:

| Szabály | Állapot |
|---|---|
| R1 – Fail-closed | IMPLEMENTED |
| R2 – Fail-stop | PARTIAL |
| R3 – Korlátozott hibajavítás | MISSING |
| R4 – Hatókörvédelem | PARTIAL |
| R5 – Arányos ellenőrzés | PARTIAL |
| R6 – Független ellenőrzés | NOT_VERIFIED |
| R7 – Emberi döntési pont | IMPLEMENTED |
| R8 – Bizonyítékok integritása | PARTIAL |
| R9 – Erőforrás- és költségkontroll | PARTIAL |

Az előző vizsgálat forráshivatkozásai és korlátai a változatlan, külső
végső helyi állapotjelentésben
találhatók. A lezárás nem jelent új tesztfuttatást vagy új PASS-bizonyítékot.
Az alábbi korábbi tervezési és validációs feljegyzések történeti kontextusként
maradnak meg; következő lépéseik nem végrehajtási engedélyek.

**STOP — PHASE CLOSED — AWAIT NEXT DEVELOPMENT TASK.**

## 1. Ellenőrzött kiindulópont és döntés

- A megadott `<projektkönyvtár>` tárolókönyvtár, nem Git-gyökér.
  A primary checkout: `<projektkönyvtár>/HostsGuardian`.
- Újrahasznált linked worktree: `<projektkönyvtár>/worktrees/orchestrator-g3`.
  Branch: `codex/orchestrator-g3`; induló HEAD:
  `a4f44873efeed9af651a0ab81a4ff1d8055b6c2a`; induló status és index tiszta.
- A primary checkout `feature/ai-gate1-foundation` ága módosított, nem követett
  termékfájlokat is tartalmaz. Kizárólag read-only Git-vizsgálat történt rajta;
  a szerzőjük státuszból nem bizonyítható. Új worktree nem szükséges.
- Elolvasott alapok: [M1](MILESTONE-1.md), [README](README.md),
  [G1/G2 governance](G1-G2-GOVERNANCE.md), a G1–G6 validációs dokumentumok és
  [Requirements Baseline](../../docs/REQUIREMENTS.md).
- G6 történeti scoped eredménye: 184 tesztből 183 PASS, 1 örökölt symlink SKIP;
  külön G3 7/7, G4 12/12, G5 11/11, G6 14/14. Nem futtattuk újra, a külső nyers
  bizonyítékokat nem hitelesítettük újra. Nem teljes rendszeracceptance.

**Döntés:** natív Codex-chatek/alügynökök végzik az elemzést; a meglévő
Orchestrator marad a determinisztikus managed műveletek kontrollpontja.
Nem készül párhuzamos scheduler, ledger, adatbázis, LangGraph/CrewAI vagy daemon.
A natív eszközök jelenleg a Codex-munkamenetben érhetők el; a Python Orchestrator
nem kapott általános natív chatvezérlési képességet. A külön Reviewer-adapter
kizárólag egy izolált app-server turn és eredmény átvételére ad opcionális utat.

## 2. Szerepek, kommunikáció és jogosultság

| Szerep | Felelősség és megengedett kommunikáció | Határ |
|---|---|---|
| Operator | Cél, scope, követelmény, budget és kritikus döntés; konkrét eredmény elfogadása | Végső döntési joga nem delegálható |
| Codex 1 / Developer | Jóváhagyott feladat, változás, releváns tesztek, evidence-hivatkozások | Nem bővíti a scope-ot; worker-szöveg nem engedély |
| Codex 2 / Reviewer | Független diff-, baseline-, biztonság-, duplikáció- és komplexitásvizsgálat | Alapértelmezésben read-only; PASS nem emberi elfogadás |
| Nova | Közérthető összefoglaló, kockázatok, alternatívák és célzott operátori kérdések | Nem adhat saját jogon engedélyt; jelen ChatGPT-chat nem igazolt natív Codex-ügynök |
| Orchestrator | G1–G6 scope, jogosultság, budget, postcondition, evidence és human gate | Meglévő local managed edit/diff-check határ; nem általános AI-felügyelet |

Kommunikációs rend:

1. Operator → koordináló Codex-chat: feladat és külön azonosítható jóváhagyás.
2. Codex 1 → Orchestrator: meglévő, pontos profilhoz/source/operation identityhez
   kötött, operátor által ellenőrzött bemenet. AI-javaslat nem lehet saját engedélye.
3. Orchestrator → közös külső evidence: ledger, summary, G4 és G5 hivatkozások.
4. Codex 2 a kijelölt fejlesztő chatet natív `read_thread` útján olvassa,
   a konkrét diffet és evidence-t közvetlenül ellenőrzi. A chat összefoglaló
   keresési segítség, nem önmagában PASS-bizonyíték. Lapozni kell, ha a releváns
   felhatalmazás vagy döntés a visszakapott részben nincs benne.
5. Későbbi engedélyezett delegáláskor `spawn_agent` / `send_message` / `wait_agent`
   átadhatja a pontos ticketet és hivatkozásokat. Külön meglévő Codex-chathez
   `wait_threads` szolgál állapotkövetésre. Ezek nem azonos életciklusú eszközök.
   Más chatnek küldött új feladat/üzenet csak kifejezett emberi felhatalmazással;
   üzenetet olvasni nem jelent végrehajtási vagy visszaküldési engedélyt.
6. Reviewer → koordináló chat: strukturált findingok vagy kötött review PASS;
   Nova szerepű összefoglaló → Operator. Az Operator döntését az eredeti
   hivatkozással és pontos hatállyal kell továbbítani a G6-bemenethez.

A Codex 1–2 átadás közös fájl-/evidence-hivatkozásokkal és natív chatolvasással
nem igényel kézi szövegmásolást. A koordináló Codex-chatben elvégzett kommunikációs
szerep azonban nem azonos a jelenlegi Nova-beszélgetés automatikus bekötésével.

### Read-only reviewer

A reviewer csak kijelölt source/diff/evidence olvasást és engedélyezett read-only
ellenőrzést kapjon. Nem írhat source-ot, indexet, authorizációt vagy G5/G6-bemenetet;
nem commitolhat, pusholhat, merge-elhet, indíthat javítást vagy automatikus tesztet.
A tesztfolyamat is írhat artifactot: külön feladatban, külön engedélyezett
kimeneti helyre futhat, eredménye külön evidence.

A jelen munkamenet korlátlan fájlrendszer-hozzáférése nem technikai írásvédelem.
A szerepprompt és a G1/G2 gate csak az ismert managed útvonalat korlátozza;
közvetlen shellt/eszközhozzáférést nem szigetel el. A célzott reviewer-profilban
read-only sandbox/eszköz-allowlist tényleges rendelkezésre állását és tiltott
írások megtagadását izolált fixture-rel kell igazolni. Enélkül felügyelt,
trusted-process reviewként jelölendő; kikényszerített read-onlyként NO-GO.

Ha a reviewer külön felhatalmazott javító feladatot kap, ahhoz új scope és
source-bound engedély kell. A saját változását nem minősítheti független PASS-nak;
új, a javítást nem végző reviewer vizsgálata szükséges. Külön kontextus növeli
az ellenőrzés függetlenségét, nem jelent szervezeti vagy modellfüggetlenséget.

## 3. Állapotok és kapuk

A következő üzleti fázisok **tervezett metadaták**, nem újonnan implementált
TaskState enumok. A [meglévő állapotgép](orchestrator/model.py) megmarad;
G5 technikai COMPLETE és G6 emberi elfogadás két külön állapotdimenzió.

| Üzleti fázis | Meglévő állapothoz rendelés | Továbbhaladás feltétele |
|---|---|---|
| Scope előkészítés | PLANNING | Azonosított ticket, baseline, scope és nyitott döntések |
| Jóváhagyásra vár | WAITING_FOR_HUMAN | Konkrét operátori felhatalmazás; hiánya blokkol |
| Ütemezhető | QUEUED → WAITING_FOR_WORKER | Friss G1/G2 és rendelkezésre álló worker/budget |
| Fejlesztés | RUNNING | Egy engedélyezett writer, pontos művelet |
| Teszt és ellenőrzés | TESTING / VERIFYING | Releváns külső teszt-evidence és managed G4/G5 |
| Független review | VERIFYING üzleti fázis | A vizsgált source/diff és evidence kötése |
| Technikai eredmény lezárt | COMPLETE + külön review/G6 státusz | G5 certificate; önmagában nem végső elfogadás |
| Operátori eredménydöntés | G6 PENDING / ACCEPT / REJECT | Meglévő külön G6-rekord; nincs COMPLETE → WAITING átmenet |
| Hiba / megszakítás | FAILED / CANCELLED | Terminális; nincs automatikus újranyitás |

Célfolyamat: jóváhagyás → G1/G2 → fejlesztés → teszt/evidence → független review →
összefoglaló → Operator elfogadás/elutasítás → külön Git-műveleti engedélyek.
Review FAIL célzott javítási javaslatot ad. Újraengedélyezett javítás csak új
source/operation bindinggal, előre rögzített véges iterációkereten belül indulhat.
A G3 csak a managed dispatch próbálkozásait határolja: a teljes AI review/javítási
ciklusszámláló még nincs implementálva. Az operátor ticketenként véges maximumot,
összes időkeretet és stopfeltételt választ; hiányukban nincs automatikus ciklus.
Kimerüléskor WAITING_FOR_HUMAN vagy terminális hiba, soha önálló keretnövelés.

A managed profil jelenleg kizárólag edit/diff-check műveletet enged. TESTING enum
létezése nem engedélyez build/test parancsokat ezen a határon. Ezek külön
felhatalmazott Codex-feladatban, explicit környezetben adnak evidence-t; későbbi
adapterük új tervezési és acceptance-feladat.
Az explicit review-plan ezen Developer-műveletek sikeres G4-ellenőrzése után
enged egyetlen Reviewer-dispatcht, ugyanazon G3 időkeretben, a meglévő ledgerbe
kötve. Nem bővíti az általános Developer-parancskészletet.
A `hg-mandatory-independent-review-v1` policy alatt review-plan és igazolt,
független, élő Reviewer PASS nélkül G5 BLOCK marad. A v2 completion certificate
policy-, review- és függetlenségi receipt-kötését a verifier is kikényszeríti;
legacy certificate nem teljes workflow-PASS. A G6 diff-check kivétel megszűnt.
Az inspect nem indít műveletet, a read-only verifikáció nem emberi elfogadás.

## 4. Evidence és ellenőrizhető folytatás

A következő minimális **tervezett átadási szerződés** a meglévő task/ledger/G4/G5/G6
rekordokra hivatkozik, nem párhuzamos adatbázis vagy jelenleg működő új séma:

- Ticket/task ID, felelős chat és worker; kanonikus worktree, branch, teljes HEAD.
- Jóváhagyott scope, komponensek, követelményverzió és pontos engedélyhivatkozások.
- Source-, profil-, operation- és releváns dependency/interface-hash-ek;
  dirty diff/index azonosság, érintett külső vagy ignored inputok külön leltára.
- Utolsó érvényes ellenőrzés: parancs, környezet/eszközverzió, kilépési kód,
  vizsgált revision/hash, eredmény, G4/G5 certificate és trusted referencia.
- Review státusz és findingok, G6 státusz és külön döntésreferencia, nyitott
  döntések, maradó budget és következő engedélyezett lépés.

Újrahasználat csak akkor: a bizonyíték eredete/hivatkozása ellenőrzött, az adott
állítás összes releváns inputja változatlan, és a vizsgált scope megfelel az új
kérdésnek. G5 integritás nem frissesség, nem aláírt emberazonosság. A teljes source
identity elavulása új G1/G2-engedélyt igényel akkor is, ha egy célzott, változatlan
modulteszt beszámolója megőrizhető. Függőség/interface változásakor az érintett
ellenőrzést újra kell futtatni; nincs igazolatlan teljes vagy transzitív PASS.

Külső evidence az operator-owned, minden worktree-n és Git-metadaton kívüli
helyen marad. Reviewer a lezárt csomagot olvassa, külön review-kimenetre írhat
csak engedéllyel. Nem írja át a sealed G5 summary/certificate-et. A bizalmi
referenciát nem az AI által ugyanott gyártott hash önmagában igazolja.

Megszakítás után friss read-only Git/source/evidence vizsgálat hasonlítja össze
az átadási állapotot a ténnyel. RUNNING/UNCERTAIN nem COMPLETE; hiányos, sérült,
elavult állapot vagy hiányzó engedély célzott tisztázást és STOP-ot okoz.
Terminális/lezárt run nem replayelhető; folytatás új, kapcsolt, operátor által
engedélyezett task lehet. Nem generálunk recovery-rekordot vagy új budgetet
automatikusan. GOV-REC-01 változatlanul DEFERRED.

## 5. Párhuzamos munka, Git és adatéletciklus

Worktree-nként egy writer; review idején rögzített forrásállapot, minden aktív
módosítás esetén review invalidálás. A natív alügynökök közös fájlrendszert
használhatnak, indításuk nem hoz létre automatikusan izolált worktree-t.
Meglévő alkalmas worktree az első választás; más munkamenet dirty fái nem
módosíthatók. Új worktree csak igazolt izolációs szükséglet és kijelölt tulajdonos
esetén tervezhető. Nincs automatikus stash/reset/rebase/konfliktusfeloldás.

Párhuzamos ticketek komponens-, közös függőség- és interface-leltárt kapjanak.
Írási átfedésnél sorosítás és operátori egyeztetés; nem átfedő brancheken is újra
kell vizsgálni az integrációt érintő közös szerződéseket és teszteket. A jelenlegi
point-in-time G1/G4 ellenőrzések nem cross-process lockok. Ütközés vagy váratlan
HEAD/index/source drift esetén STOP; nincs másik session módosításának felülírása.

Commit koherens, ellenőrzött munkacsomaghoz kötött, nem órához vagy tokenlimithez.
Commit előtt pontos fájl-allowlist, diff/staged diff és evidence-freshness ellenőrzés;
commit után HEAD-kötés frissítése, a korábbi eredmények nem címkézhetők át új SHA-ra.
A commitengedély külön hatályú; egy régi egyszeri engedély nem általános politika.
Alapértelmezésben minden push és minden merge külön operátori jóváhagyás.
A G6 ACCEPT nem engedélyez commitot/pusht/merge-et, a reviewer PASS sem.

| Adat | Cél és megőrzés | Ellenőrzött kivezetés |
|---|---|---|
| Worktree | Tulajdonoshoz és nyitott tickethez kötött munkaterület | Tiszta/mentett állapot és aktív használat vizsgálata; külön cleanup-döntés |
| Build-artifact / ideiglenes napló | Konkrét teszt reprodukciója, szükséges review végéig | Lezárt eredményből hivatkozások ellenőrzése, felülvizsgált törlési lista |
| Ledger / G4–G6 / approval | Audit és folytatás bizonyítéka | Operator által kijelölt megőrzés; aktív hivatkozás nem törölhető |
| Mentés / átadási csomag | Konkrét helyreállítási vagy átadási cél | Redundancia és visszaállíthatóság ellenőrzése, külön törlési engedély |

Minden tételhez tulajdonos, hely, indokolt megőrzési esemény/idő és méretfelülvizsgálat
kell. Új számszerű retenció nincs elfogadva; hiányzó szabály nyitott döntés,
nem korlátlan tárolási felhatalmazás. Automatikus visszafordíthatatlan törlés tilos.
Törlés előtt kanonikus célút, workspace-határ, aktív használat és evidence-függőség
ellenőrzése; lista és operátori döntés rögzítése. E feladat nem végez cleanupot.

## 6. FIN-01 – architekturális költségkorlát és indulási kapu

**0 Ft többletköltség a meglévő ChatGPT-előfizetésen felül.** Ez itt tervezési
korlát, nem új Requirements Baseline azonosító; felvétele külön jóváhagyás.
Fizetős API, külső workflow/AI szolgáltatás, kreditvásárlás/feltöltés és automatikus
kapacitásbővítés tilos. Új keretrendszer vagy API még ingyenes kreditre hivatkozva
sem része a kiválasztott megoldásnak.

Az előfizetéses Codex-használat támogatott, de korlátos; az API-kulcsos használat
külön számlázású. Lásd [hivatalos pricing](https://learn.chatgpt.com/docs/pricing).
A pontos account/plan, már vásárolt kreditek fogyasztása, automatikus vásárlás,
workspace-túlfogyasztás és provider-fallback ebben a felmérésben nem lett igazolva.
**A 2026-11-03-i felmérés nem adott FIN-01 operational GO-t.**
A 2026-11-04-én jóváhagyott, alább rögzített pilotfeltételek kizárólag a
korlátozott natív próbára módosítják az indulási bizonyítékok követelményét.

### Általános indulási feltételek

A korlátozott piloton kívüli induláshoz operátor által ellenőrzött, titkokat
nem tartalmazó bizonyíték kell:

1. Aktív ChatGPT sign-in és a meglévő csomag jogosultsága; nincs API-key vagy
   más fizetős provider/CI/plugin végrehajtási útvonal az engedélyezett profilban.
2. A tényleges kliens/agent konfigurációban a key-alapú fallback kizárása;
   kulcsok/secret store/API billing elérésének megtagadása a workernek.
   Csak a változónevek/jogosultságok vizsgálhatók, secret tartalom nem naplózható.
3. Account/workspace beállítás vagy igazolt hozzáférési kontroll kizárja az
   extra kreditfogyasztást, automatikus recharge-ot és utólagos túlszámlázást.
   Ha ezt a használt csomagban/kliensben nem lehet bizonyítani, nincs dispatch.
4. A worker nem fér hozzá vásárlási művelethez vagy billing-módosításhoz;
   a tiltás hozzáférési szinten is ellenőrzött, nem csak promptban szerepel.
5. Limitelérés/hiányzó státusz hibája fail-closed: mentett állapot, várakozás az
   igazolt resetig vagy operátori STOP; nincs polling-vihar, modell/provider/key
   fallback, új account, vásárlás vagy fizetős alternatíva.

Ez ellenőrzési terv, nem már beállított pénzügyi védelem. A natív multi-agent
munka is fogyasztja a rendelkezésre álló keretet; ezért előbb szekvenciális,
egy developer/egy reviewer szerepű folyamat javasolt, korlátozott iterációval.

### Korlátozott natív pilot indulási feltételei

**Operátori jóváhagyás: 2026-11-04, a jelen Codex-chatben.** A módosítás oka:
a konkrét, egyszeri natív próba arányos bizonyítási feltételei. A 0 Ft-os cél
változatlan; nem jön létre FIN-01-A vagy új Requirements Baseline-követelmény.
Ez a rész a pilot pénzügyi kapujában az általános feltételek helyébe lép;
azon kívül az általános feltételek maradnak érvényben.

1. Elfogadható indulási bizonyíték az aktív Plus-előfizetés és ChatGPT-auth,
   a helyi konfiguráció/környezeti változónevek titokmentes ellenőrzése, valamint
   az operátor kifejezett nyilatkozata arról, hogy nincs bekötött fizetős API
   vagy más, előfizetésen felüli költséget okozó végrehajtási útvonal.
2. Egy developer, egy reviewer, egyetlen review- és átadási kör engedélyezett,
   kizárólag rögzített dokumentációs revisionön vagy izolált fixture-ön.
   Nincs automatikus javítás, újabb alügynök-lánc vagy korlátlan várakozás.
3. Fizetős API-hívás, modell/provider/key fallback, kreditvásárlás, automatikus
   feltöltés bekapcsolása, billing-módosítás és új szolgáltatás indítása tilos.
4. Limitjelzés, fizetési felszólítás, bizonytalan végrehajtási út vagy releváns
   account/config/source/evidence drift esetén STOP. Nincs automatikus recovery,
   keretnövelés vagy másik végrehajtási út keresése.
5. A reviewer technikailag kikényszerített read-only izolációja külön kötelező
   kapu marad. Pénzügyi GO önmagában nem engedélyez reviewer-dispatch-et.

**Elfogadott bizonyítékok és döntés, 2026-11-04:**

- `codex login status`: `Logged in using ChatGPT`.
- Natív accountlekérdezés: `planType=plus`, `hasCredits=false`, `balance=0`.
- A bemutatott képek Plus-előfizetést és Google Play által kezelt havi
  8 999 Ft-os díjat mutatnak. Ezek önmagukban nem technikai költési tiltások.
- A vizsgált felhasználói konfigurációban nincs explicit model/provider vagy
  kikényszerített ChatGPT-auth; a vizsgált folyamatkörnyezetben nincs releváns
  API-kulcs/token változónév. Credentialtartalom nem lett kiolvasva.
- Operátori nyilatkozat a jelen chatben: „Sem fizetős api sem más nem áll a
  rendszer szolgálatában jelenleg, ami bármikor is túlléphetné a keretet,
  igazolom!” A fenti módosítást az operátor „oké, érvényesítsük az elképzelést”
  utasítással jóváhagyta.

**FIN-01: GO kizárólag e korlátozott pilot pénzügyi kapujára.** A döntés a
felsorolt ellenőrzéseken és az elfogadott operátori nyilatkozaton alapul;
nem igazol technikai billing/credential-hozzáférési tiltást vagy általános,
jövőbeli költségmentességet. Auto-recharge és minden fallback technikai kizárása
nem lett teljeskörűen igazolva. A reviewer és az átadási pilot még nem futott;
a következő fázis külön read-only kapuja változatlanul teljesítendő.

## 7. Natív megvalósíthatóság és Nova nyitott integrációja

| Képesség | Tényleges ellenőrzés | Következtetés |
|---|---|---|
| Másik worktree/Git olvasása | worktree list, status, branch, HEAD és fájlolvasás sikerült | Közös forrás és diff elérhető |
| Codex-chat előzménye | list_threads/read_thread: `01a1a36a-e26f-7de0-bcce-c7323054ae55` és `01a1a2f5-10dd-77a2-9be2-3fb3743584b5` | A felmérés és baseline-lezárás lekérhető részei olvashatók; nem teljes belső memória |
| Nova/ChatGPT-chat olvasása | read_thread: `6ae8f133-c030-83eb-808b-234dba2ceac0`, legutóbbi turn sikeres | Egyirányú, kérésre végzett olvasás bizonyított; régebbi részekhez lapozás kell |
| Alügynökök | spawn_agent, send_message, wait_agent, interrupt_agent elérhető eszközséma | Elérhetőség igazolt; indítás/üzenet/folytatás E2E próbája nem történt |
| Chatek követése/üzenet | wait_threads és send_message_to_thread eszközséma elérhető | Nem futtatott képesség; üzenethez külön emberi felhatalmazás kell |
| Orchestrator → natív Codex API | Nincs implementált adapter a dokumentált G1–G6 scope-ban | Nem állítható automatikus vezérlés |
| ChatGPT ↔ Codex eseményhíd | Nincs kétirányú E2E bizonyíték | Nyitott, nem acceptance PASS |

A [hivatalos subagent dokumentáció](https://learn.chatgpt.com/docs/agent-configuration/subagents)
megerősíti a natív delegálást. Ez nem igazol automatikus Nova-routingot vagy
operátori jóváhagyások hiteles továbbítását. A számlázást külön kell ellenőrizni.

Nova megoldási sorrend, növekvő változtatási igénnyel:

1. **Első választás:** a koordináló Codex-chatben kommunikációs szerepű
   összefoglaló, közvetlen emberi döntéssel. Ez nem a jelen Nova személyazonosságának
   vagy teljes ChatGPT-kontextusának átvitele. A régi Nova-chat kérésre olvasható.
2. **Feltételes natív kétchat-út:** kijelölt cél-chat, explicit üzenetengedély,
   korrelációs ticket/run ID, kézbesítés-válasz-visszaolvasás és eredeti emberi
   döntés ellenőrzése. Egy későbbi izolált pilotban igazolandó; a jelen feladatban
   nincs üzenetküldés vagy automatizálás. Események automatikus fogadása nyitott.
3. **Csak bizonyított hiány esetén:** a hivatalos
   [Codex app-server](https://learn.chatgpt.com/docs/app-server) ChatGPT sign-in,
   account- és rate-limit felülete további vizsgálati jelölt. A dokumentált auth
   nem jelent hozzáférést a meglévő Nova-chathez; költségmentessége, helyi verziója,
   jogosultságai és szükségessége külön bizonyítandó. Nem telepítendő most.

Nyitott döntések: a Nova konkrét célfelülete és kétirányú útja; technikailag
read-only reviewer profil; account/extra-credit kontrollok; ticketenkénti ciklus-
és időkeret; evidence-retenció; trusted döntésreferencia kezelése. Ezek hiánya
az érintett dispatch kapuját zárja, nem akadályozza a dokumentáció lezárását.

## 8. Minimális, fokozatos megvalósítási terv

| Lépés | Változás és előfeltétel | Kilépési bizonyíték |
|---|---|---|
| 0. Tervezés | Jelen dokumentáció és CONT-01/EFF-01 lezárása | Dokumentációs diff; operátori architektúra-felülvizsgálat |
| 1. Read-only pilot | Külön jóváhagyott egy ticket; előbb FIN-01 és reviewer hozzáférési kapu | Rögzített revision/evidence, önálló reviewer findingok; nincs kódírás |
| 2. Minimális átadási szerződés | Egy kis fixture-re a 4. rész mezői; meglévő ledger/snapshot/verifierek újrahasznosítása | Stale HEAD/interface/evidence és hiányzó engedély blokkol; változatlan evidence újrahasználható |
| 3. Natív delegálási pilot | Külön engedély, egy developer és egy read-only reviewer; véges ciklusbudget | Másolás nélküli átadás; FAIL célzott javítás; budget-limit STOP; külön emberi ACCEPT |
| 4. Nova opcionális pilot | Csak ha a koordináló chat nem elég; felhatalmazott konkrét kommunikációs út | Kétirányú E2E és döntéseredet; ha hiányzik, kézi operátori döntéssel marad |

A 2–3. lépés új implementációja csak külön fejlesztési utasításból indulhat.
Negatív ellenőrzések izolált fixture-ön: reviewer írásmegtagadás, source drift,
hiányos/hamis PASS, lejárt jogosultság, közös interface-változás, limit és
megszakítás utáni STOP. E2E nélkül nincs multi-agent rendszeracceptance.
Nem szükséges teljes termékregresszió egy dokumentációs diffhez; a későbbi
változásoknál a kötelező biztonsági ellenőrzések megmaradnak.

Követelmény-lefedés: CONT-01/1,3,6 → 4. rész; /2 → 4–5.; /4–5 → 5.; /7 → 4.
EFF-01/1,7 → 1.,8.; /2–3 → 4.,8.; /4–5 → 5.; /6 → 3.,6.; /8 → 2–3.,5–6.
Ez tervezési traceability, nem implementációs megfelelőségi PASS.

## 9. E felmérés forrásai és validációs határa

- Jelen operátori utasítás: Codex-chat `01a1a371-29dc-7d30-9afd-e0b129a75f15`.
- „Követelménybaseline előkészítése”: `01a1a2f5-10dd-77a2-9be2-3fb3743584b5`;
  lekért lezárás: a korábbi commitengedély kizárólag a már elkészült
  `a4f4487` baseline-commitot engedte, nem általános commitpolitikát.
- „Felmérés a Codex-munkamenetek átadásáról”: `01a1a36a-e26f-7de0-bcce-c7323054ae55`;
  lekért korábbi read-only felmérés. A lényeges állításokat Gitből újraellenőriztük.
- „HostsGuardian orechstrator + independent auditor”:
  `6ae8f133-c030-83eb-808b-234dba2ceac0`; legutóbbi turn olvasása.
- Hivatalos dokumentáció: a 6–7. rész közvetlen oldalai, 2026-11-03-i lekérés.
  Platformképességet írnak le, nem helyi runtime- vagy billing-acceptance-t.

E fázis csak dokumentációt módosít. Nem indult alügynök, szolgáltatás, API-alapú
modellhívás, új worktree, termékteszt, recovery, commit, push vagy merge.
A dokumentációellenőrzés nem független Codex 2 review és nem G6 acceptance.

Dokumentációs ellenőrzés: a követelményszövegek és mind a 15 kritérium egyezése
a jelen utasítással; UTF-8, helyi fájlhivatkozások és anchorok; pontos háromfájlos
hatókör; üres index; változatlan branch/HEAD ellenőrizve. Whitespace-ellenőrzés
a tracked diffen és az új fájlon külön is sikeres. Termékteszt nem szükséges
e kizárólag dokumentációs változáshoz, új runtime PASS nem állított.
