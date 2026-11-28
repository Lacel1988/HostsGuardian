# HostsGuardian – Requirements Baseline

## 1. Hatókör és alapelvek

Phase 2B dokumentációs baseline, CONT-01 / EFF-01 lezárással, 2026. november 3.
Ellenőrzött forrásállapot: `codex/orchestrator-g3`,
`a4f44873efeed9af651a0ab81a4ff1d8055b6c2a` (e dokumentációs változtatás előtt).

A katalógus a követelmények jelentését és eredetét rögzíti. A követelmény
jóváhagyása nem igazolja a megvalósítás megfelelőségét. A termék- és
architektúrakövetelmények elkülönülnek a fejlesztési governance-től.
Ez a dokumentum nem engedélyez új funkciót, Guard-átalakítást, automatikus
blokkolást vagy új számszerű erőforrásküszöböt. Nem állít teljes Orchestrator-
vagy production readiness állapotot.

## 2. Forrásminősítés és jóváhagyási státuszok

A két mező egymástól független:

| Mező | Érték | Jelentés |
|---|---|---|
| Forrásminősítés | `RECONSTRUCTED` | Történeti összefoglalóból rekonstruált; nem igazolt szó szerinti eredeti szöveg. |
| Forrásminősítés | `DOCUMENTED_APPROVED` | Meglévő, elfogadott projekt-specifikációból dokumentált. |
| Forrásminősítés | `SOURCE_NOT_FOUND` | A pontos definícióhoz nincs elegendő forrás. |
| Forrásminősítés | `NEWLY_AGREED` | A jelenlegi tervezési egyeztetésben újonnan elfogadott definíció; nem történeti rekonstrukció. |
| Jóváhagyási státusz | `APPROVED_BY_OPERATOR` | A jelentést az adott rekordhoz hivatkozott operátori utasítás kifejezetten elfogadta. |
| Jóváhagyási státusz | `APPROVED_IN_SOURCE` | A meglévő governance-specifikáció dokumentált jóváhagyása; nem új implementációs engedély. |
| Jóváhagyási státusz | `NOT_APPROVED` | Nyitott tétel, nem része az elfogadott baseline-nak. |

Az implementációs és acceptance-státusz külön mező. A `NOT_EVALUATED` itt azt
jelenti, hogy ez a dokumentációs fázis nem állapít meg követelménymegfelelőséget;
nem törli a meglévő teszt- vagy scoped acceptance-bizonyítékokat.

## 3. Jóváhagyott termék- és architektúrakövetelmények

Az alábbi kilenc rekord közös mezői, minden rekordra külön érvényesen:

- Forrásminősítés: `RECONSTRUCTED`.
- Jóváhagyási státusz: `APPROVED_BY_OPERATOR`.
- Implementációs státusz: `NOT_EVALUATED`.
- Acceptance-státusz: `NOT_EVALUATED`.
- Forráshivatkozás: [S1], a Phase 2B utasítás 2–3. része; történeti előzmény [S2–S3].

### ARCH-01 – Komponenshatárok

Hatókör: Engine, WPF, Diagnosztika/AiSeNa és kapcsolataik.

Az Engine, WPF és Diagnosztika/AiSeNa felelősségi határait meg kell őrizni. Kerülni kell az indokolatlan határátlépést, funkcióduplikációt és párhuzamos implementációt.

A konkrét komponensfelelősségek meghatározásakor a repository jóváhagyott architektúrája az irányadó.

Kapcsolódó forrás: [aktuális architektúra](ARCHITECTURE.md#responsibilities).

### UX-01 – Információhierarchia

Hatókör: felhasználói felületek információmegjelenítése.

A felület a felhasználó számára releváns információkat világosan, érthetően és szerepkörének megfelelő részletességgel jelenítse meg.

A részletesség a felület céljától és a felhasználó szerepkörétől függjön. Ez önmagában nem követel új nézeteket vagy szerepköröket.

### UX-02 – Funkcionális elhelyezés

Hatókör: felhasználói felületek funkciói, információelhelyezése és munkafolyamatai.

A funkciók és információk elhelyezése legyen logikus, következetes és támogassa a tényleges munkafolyamatokat.

Kerülendő a szükségtelen navigáció és az indokolatlan zsúfoltság.

### UX-03 – Vizuális minőség

Hatókör: felhasználói felületek vizuális és gyakorlati minősége.

A felület legyen modern, olvasható, praktikus és vizuálisan következetes.

A vizuális megoldásokat tényleges képernyő vagy prototípus alapján kell értékelni. A látvány nem írhatja felül a használhatóságot.

### UX-04 – UX-kutatás és inspiráció

Hatókör: UX-döntések és az azokat támogató kutatás, inspiráció.

UX-kutatás és külső inspiráció akkor alkalmazható, ha konkrét felhasználói probléma megoldását segíti.

A választott megoldás legyen indokolható. Kerülendő az indokolatlan másolás, komplexitás és bizonyítatlan átalakítás.

Nem szükséges minden kisebb változtatás előtt külön UX-kutatást végezni.

### PERF-01 – Mérhető hozzáadott érték

Hatókör: új algoritmikus megoldások és optimalizálások az érintett komponensekben.

Az új algoritmikus megoldások és optimalizálások hozzáadott értékét a változtatás jellegének megfelelő, arányos módszerrel kell igazolni.

A teljesítményelőny nem alapulhat kizárólag feltételezésen. A helyesség és az erőforrásköltség is vizsgálandó, amikor releváns.

### DATA-01 – Adatéletciklus

Hatókör: alkalmazásadatok és a fejlesztési rendszer tárolt adatai, beleértve az evidence-t.

Az alkalmazás és a fejlesztési rendszer által tárolt adatok célja, helye, megőrzési ideje, méretkezelése és törlési viselkedése legyen meghatározott.

A termékadatok és a fejlesztési evidence eltérő adatkezelési szabályokat igényelhetnek.

Ne vezess be új retenciós értéket operátori jóváhagyás nélkül.

### SEC-01 – Adatok és műveletek védelme

Hatókör: adatok, interfészek és műveletek a tényleges termék- és fejlesztési rendszerhatárokon belül.

Az adatokat, interfészeket és műveleteket védeni kell a releváns belső és külső támadási lehetőségekkel szemben.

A védelmi intézkedések a tényleges rendszerhatárokhoz, jogosultságokhoz és fenyegetésekhez igazodjanak.

### SEC-02 – A védett környezet biztonsága

Hatókör: HostsGuardian működése, a védett hálózat és eszközök.

A HostsGuardian működése ne hozzon létre indokolatlan támadási felületet, és ne tegye lehetővé a védett hálózat vagy eszközök jogosulatlan támadási közvetítőként történő felhasználását.

A megfelelőséget konkrét, vizsgálható fenyegetési esetek alapján kell értékelni.

Ne állíts abszolút sérthetetlenséget.

## 4. Dokumentált governance-követelmények

E két rekord forrásminősítése `DOCUMENTED_APPROVED`, jóváhagyási státusza
`APPROVED_IN_SOURCE`. Az eredeti [governance-specifikáció][S4] az irányadó;
az alábbi összefoglalók nem bővítik annak hatáskörét.

### GOV-UI-01 – Hiteles döntésmegjelenítés

- Hatókör: fejlesztési Orchestrator, JSON-, ledger- és szöveges státuszkimenetek.
- Implementációs státusz: `DOCUMENTED_IMPLEMENTED` az eredeti managed scope-ban;
  [Decision implementáció](../development/orchestrator/orchestrator/decisions.py).
- Acceptance-státusz: `NOT_EVALUATED` ebben a követelménykatalógusban.
- Forráshivatkozás: [eredeti GOV-UI-01](../development/orchestrator/G1-G2-GOVERNANCE.md#gov-ui-01), [S1] 4. rész.

A Decision a JSON, ledger és szöveges státuszmegjelenítés egyetlen hiteles
forrása. A renderer Unicode-ot, opcionális terminálszíneket és plain ASCII
fallback módot (`--plain`) támogat. A megjelenített mezőkben a sortörések,
ANSI- és bidi-vezérlők escape-elendők. A worker szövege nem határozhatja meg
a státuszt. Minden PASS pontosan megnevezi az ellenőrzött tartalmat és
bizonyítékra hivatkozik. A teljes renderer policy-, következő lépés- és
referenciaadatokat is közöl. A dispatch engedélyezése nem végső acceptance.

### GOV-REC-01 – Halasztott recovery-specifikáció

- Hatókör: a managed fejlesztési folyamat későbbi recovery-mechanizmusa.
- Implementációs státusz: `DEFERRED`; nincs igazolt recovery-implementáció.
- Acceptance-státusz: `NOT_EVALUATED`; implementációs vagy recovery-acceptance nem állított.
- Forráshivatkozás: [eredeti halasztott specifikáció](../development/orchestrator/G1-G2-GOVERNANCE.md#deferred-gov-rec-01-specification), [S1] 4. rész.

Kizárólag specifikáció, az eredeti forrás szerinti külön G1/G2 acceptance-kapuval.
Későbbi implementáció esetén G2 a meglévő felhatalmazásra és hatókörre korlátozza
a javítást; G3 korlátozza a próbálkozásokat és időt; G4 újraellenőrzi az eredeti
feltételeket és acceptance-t; G5 rögzíti a döntéseket, felhatalmazást, javításokat
és eredményeket; G6 megőrzi a szükséges emberi jóváhagyást.

Az eredeti „should include” alapján **ajánlott**, nem e katalógussal kötelezővé
tett recovery-rekordmezők: reason code; igazolt ok vagy hipotézisként jelölt ok;
következő lépés; automatizálási engedély; érintett hatókör és felhatalmazás;
ellenőrzési és rollback-követelmények.

Nem engedélyezett jogosultságbővítés, biztonsággyengítés, védett branch vagy
production javítása. Ezek megvalósítását az eredeti forrás sem állítja.
A későbbi G1–G6 scoped acceptance nem igazolja recovery implementálását.

## 5. Újonnan elfogadott fejlesztési követelmények

A korábbi baseline-ban CONT-01 és EFF-01 `SOURCE_NOT_FOUND` / `NOT_APPROVED`
rekordok voltak. Az eredeti történeti forrás továbbra sem került elő.
Az alábbi definíciók új, jelen tervezési egyeztetésben elfogadott követelmények;
nem történeti rekonstrukciók és nem visszamenőleges forráshelyreállítások.

### CONT-01 – Ellenőrizhető fejlesztési folytonosság

- Hatókör: kizárólag a Development AI Orchestrator fejlesztési folyamata.
- Forrásminősítés: `NEWLY_AGREED`; jelenlegi tervezési egyeztetés, [S5].
- Jóváhagyási státusz: `APPROVED_BY_OPERATOR`, a jelen feladat lezárási utasítása alapján.
- Implementációs státusz: `NOT_EVALUATED`.
- Acceptance-státusz: `NOT_EVALUATED`; az alábbi kritériumok véglegesek,
  teljesülésük nincs e dokumentációs munkával igazolva.

A Development AI Orchestrator biztosítsa, hogy a fejlesztési folyamat megszakítás, munkamenetváltás vagy párhuzamos fejlesztés esetén ellenőrizhető állapotból folytatható legyen, az eredeti hatókör, jogosultságok, jóváhagyások és bizonyítékok tiszteletben tartásával.

Kötelező elfogadási kritériumok:

1. A folytatáshoz azonosítható legyen a feladat, a branch, a HEAD commit, az engedélyezett hatókör, az utolsó érvényes ellenőrzési állapot és a nyitott döntések.
2. Párhuzamos fejlesztésnél a közös függőségek és érintett interfészek változását célzottan újra kell ellenőrizni.
3. Az érvényes bizonyítékok újrahasznosíthatók; elavult bizonyíték nem alapozhat meg új PASS eredményt.
4. A Git-commit koherens, ellenőrzött munkacsomaghoz kötődjön, ne időalapú ütemezéshez.
5. A push és merge külön engedélyezési szabályokhoz kötött. Alapértelmezésként minden push és merge külön operátori jóváhagyást igényel.
6. Hiányzó állapot, bizonyíték vagy jogosultság esetén a folytatás álljon meg, és kérjen célzott tisztázást.
7. A követelmény nem engedélyezi automatikus recovery-szolgáltatás bevezetését. A GOV-REC-01 továbbra is DEFERRED.

### EFF-01 – Arányos fejlesztési erőforrás-felhasználás

- Hatókör: kizárólag a Development AI Orchestrator fejlesztési folyamata.
- Forrásminősítés: `NEWLY_AGREED`; jelenlegi tervezési egyeztetés, [S5].
- Jóváhagyási státusz: `APPROVED_BY_OPERATOR`, a jelen feladat lezárási utasítása alapján.
- Implementációs státusz: `NOT_EVALUATED`.
- Acceptance-státusz: `NOT_EVALUATED`; az alábbi kritériumok véglegesek,
  teljesülésük nincs e dokumentációs munkával igazolva.

A Development AI Orchestrator a fejlesztési feladat tényleges szükségleteihez és kockázatához igazítsa az elemzési, végrehajtási, ellenőrzési és tárolási erőforrásokat, elkerülve az indokolatlan komplexitást, újraelemzést, duplikációt és tartós adatfelhalmozódást.

Kötelező elfogadási kritériumok:

1. Új komponens, szolgáltatás, modell, adatbázis vagy keretrendszer bevezetése előtt ellenőrizni kell a meglévő megoldások újrahasznosíthatóságát.
2. A tesztelés legyen változás- és kockázatalapú; a kötelező biztonsági ellenőrzések nem hagyhatók el.
3. A korábbi, még érvényes bizonyítékok és jelentések újrahasznosíthatók.
4. Az ideiglenes worktree-k, build-artifactok, naplók, mentések és egyéb fejlesztési adatok rendelkezzenek meghatározott céllal, indokolt megőrzéssel és ellenőrzött törlési eljárással.
5. Automatikus, visszafordíthatatlan törlés nem engedélyezett.
6. A párhuzamos AI-munkamenetek és javítási iterációk legyenek korlátozottak, ne induljanak végtelen ellenőrzési ciklusok.
7. Az AI által javasolt változtatásnak legyen igazolható értéke a hozzáadott komplexitáshoz és fenntartási költséghez képest.
8. A szükséges emberi jóváhagyásokat nem szabad hatékonysági okból megkerülni.

A célarchitektúra és a kritériumok tervezett lefedése:
[multi-agent workflow](../development/orchestrator/MULTI-AGENT-WORKFLOW.md).
A FIN-01 ebben a munkában kizárólag architekturális korlát; nem új baseline-rekord.

## 6. Acceptance és evidence státuszok

Az 5. rész új CONT-01 / EFF-01 kritériumai [S5] alapján véglegesítettek.
A Phase 2A és 2A.1 részletes acceptance-javaslatai nem kaptak automatikus
jóváhagyást. Nem részei az elfogadott acceptance-baseline-nak; e dokumentum
nem hoz létre belőlük új tesztkötelezettséget. Véglegesítésük külön operátori
döntést igényel. A követelményszövegben kifejezetten előírt értékelési elvek
ettől megmaradnak.

A [G1–G6 validáció](../development/orchestrator/G6-VALIDATION.md#final-verification--2026-11-03)
történeti scoped bizonyíték: 183 sikeres teszt és egy örökölt SKIP; külön
G3 7/7, G4 12/12, G5 11/11, G6 14/14 acceptance. Ezek nem jelentenek
automatikus megfelelőségi PASS-t a katalógus követelményeire. Ebben a fázisban
nem történt tesztfuttatás vagy új implementációs acceptance.

## 7. Források és jóváhagyási hivatkozások

- **[S1]** A felhasználó „Phase 2B – Approved Requirements Baseline” című,
  2026. november 3-i operátori utasítása ebben a Codex-beszélgetésben.
  A 2–3. rész a kilenc rekonstruált követelmény jelentésének explicit
  jóváhagyása és a fenti szövegek forrása; a 4–5. rész a GOV- és nyitott
  tételek kezelését, a 6–7. rész a dokumentálást és acceptance-korlátokat adja.
  A beszélgetési jóváhagyás nem aláírt hitelesítési rekord; nincs hozzá
  repositorybeli eredeti beszélgetésexport.
- **[S2]** Phase 2A – Requirements Recovery jelentés és felhasználói melléklet,
  ugyanebben a beszélgetésben. Történeti rekonstrukciós forrás.
- **[S3]** Phase 2A.1 – Requirements Recovery Supplement melléklet és jelentés,
  ugyanebben a beszélgetésben. Az UX-hozzárendelések és ARCH-pontosítások
  történeti összefoglalói, nem szó szerinti eredeti jóváhagyások.
- **[S4]** [G1/G2 governance-specifikáció][S4], az ellenőrzött HEAD-en;
  dokumentált előzmény: `37715caae63e6622cf3bc56432a67802af3ec8b2`.
- A felhasználó teljes Orchestrator-munkaterve stratégiai, történeti forrás.
  G3–G6 tervezési státuszai nem aktuálisak; az aktuális repositorybeli scoped
  acceptance elsőbbséget élvez. Általános elvei önmagukban nem igazolnak
  követelményazonosító-hozzárendelést.

- **[S5]** „HostsGuardian Development AI Orchestrator – CONT-01 / EFF-01 lezárás
  és Multi-Agent Workflow Architecture”, 2026. november 3-i felhasználói utasítás,
  Codex-chat: `01a1a371-29dc-7d30-9afd-e0b129a75f15`, 2–3., 8–9. rész.
  Újonnan elfogadott definíciók és dokumentációs lezárási felhatalmazás;
  nem az elveszett eredeti forrás. A 4. rész FIN-01 korlátját nem emeli új
  Requirements Baseline azonosítóvá. A felhasználói melléklet a chathez tartozik,
  nem repositorybeli beszélgetésexport vagy aláírt acceptance-rekord.

[S4]: ../development/orchestrator/G1-G2-GOVERNANCE.md

## 8. Követelményegyeztetés, 2026-11-12

Az alábbi státuszok a kijelölt C: karbantartási munkafa implementációját jellemzik.
A történeti követelményszövegek és teszteredmények változatlan hatókörűek.
Az IMPLEMENTED kódbeli megvalósítást jelent. A PARTIAL hiányos lefedést,
a MISSING hiányzó képességet, a CONFLICT konkrét ellentmondást,
a NOT_VERIFIED bizonyítatlan megfelelést, a NOT_APPROVED jóváhagyás hiányát jelöli.

A CONT-01/EFF-01 definíciók az f2bd45c commitban szerepelnek. Az S5 chat
előnézete az a9af12a8-4370-4a03-a4e4-da58df4ce8a1 azonosítójú felhasználói
mellékletre mutat. A melléklet 3. részének zárása kifejezetten újonnan elfogadott
követelményként rendeli kezelni a két definíciót, a 8–9. rész engedélyezi
dokumentációs véglegesítésüket. Ez az operátori szöveg alapján igazolt
dokumentációs jóváhagyás; implementációs acceptance továbbra sincs.

Az alábbi implementáció- és tesztutak a development/orchestrator alatt értendők.
Az acceptance-oszlop a követelmény teljes lefedését jelzi. A 2026-11-10-i
276 tesztes futás 273 sikeres, 2 történeti pilot-hibás és 1 kihagyott esetet
tartalmazott. A történeti tesztek későbbi kihagyása és az új belépés-elutasítási
teszt sikere célzott eredmény, teljes zöld regresszió nincs állítva.

| Követelmény | Verziózott forrás | Implementáció | Teszt | Státusz / acceptance | Szükséges javítás |
|---|---|---|---|---|---|
| ARCH-01 | a4f4487, 3. rész | governance.py komponens-scope, külön tooling csomag | test_governance.py cross_component, non_ui | PARTIAL / NOT_VERIFIED | Teljes komponenshatár-acceptance hiányzik |
| UX-01 | a4f4487, 3. rész | decisions.py renderer, managed.py kimenet | test_governance.py status_consistency | PARTIAL / NOT_VERIFIED | Operátori információhierarchia használhatósági ellenőrzése |
| UX-02 | a4f4487, 3. rész | managed CLI és README | test_retired_entry.py | PARTIAL / NOT_VERIFIED | Belépési pontok és döntési út használhatósága |
| UX-03 | a4f4487, 3. rész | decisions.py Unicode/plain renderer | test_governance.py CLI és ASCII esetek | PARTIAL / NOT_VERIFIED | Tényleges képernyőértékelés hiányzik |
| UX-04 | a4f4487, 3. rész | governance.py komponensfüggő alkalmazhatóság | test_governance.py non_ui_change | IMPLEMENTED szűk alkalmazhatósági határ / NOT_VERIFIED teljes UX | Konkrét UI-feladat esetén célzott indoklás |
| PERF-01 | a4f4487, 3. rész | budget.py időmérés; általános optimum nincs igazolva | test_governance.py overhead_measurement | PARTIAL / NOT_VERIFIED | Változtatáshoz kötött előny/költség mérés |
| DATA-01 | a4f4487, 3. rész | ledger.py, külső evidence, munkafolyamat megőrzési elvek | test_g5.py, test_managed_evidence.py | PARTIAL / NOT_VERIFIED | Retenció és tartós preimage/karantén hiányos |
| SEC-01 | a4f4487, 3. rész | governance.py útvonal/engedély, windows_roles.py, reviewer.py | test_governance.py, test_reviewer.py, test_mandatory_review.py | PARTIAL / NOT_VERIFIED OS-határ | Közvetlen írás és runtime-izoláció igazolása |
| SEC-02 | a4f4487, 3. rész | Termékszintű, jelen tooling-változásban nincs új termékmegvalósítás | E körben nincs termékteszt | NOT_VERIFIED | Külön termékscope bizonyíték szükséges |
| GOV-UI-01 | 7c9fed1, G1-G2-GOVERNANCE.md | decisions.py, egységes döntésmodell | test_governance.py status_consistency | IMPLEMENTED szűk renderer-határ / történeti scoped bizonyíték | Teljes operátori UX külön értékelendő |
| GOV-REC-01 | 7c9fed1 és a4f4487, 4. rész | egy root G1-G2 ellenőrzése, review_continuation.py, supervisor singleton | test_review_continuation.py; teljes példány/recovery teszt hiányzik | PARTIAL részfunkciók, MISSING tartós recovery / NOT_VERIFIED | Worktree, folyamat, mentés külön kezelése; karantén és duplikált író ellenőrzése |
| RA-01 | 6.zip/RA-01.md történeti delta; verziózott baseline-bejegyzés hiányzik | research.py offline, hálózat és kísérlet tiltva | Aktív test_research.py hiányzik | PARTIAL / NOT_VERIFIED; általános hálózati engedély NOT_APPROVED | Megőrzött teszt és engedélyeredet visszakötése |
| CONT-01 | f2bd45c, 5. rész, S5 operátori melléklet | review_continuation.py, ledger.py kötött evidence | test_review_continuation.py, test_g5.py | PARTIAL / NOT_VERIFIED | Teljes átadás, függőségváltozás és recovery hiányos |
| EFF-01 | f2bd45c, 5. rész, S5 operátori melléklet | budget.py, egy review, újrahasznált ledger | test_g3.py, test_mandatory_review.py | PARTIAL / NOT_VERIFIED | Teljes iteráció-, tárolás- és fogyasztásmérés |
| G1-G2 | 7c9fed1, G1-G2-GOVERNANCE.md | governance.py, managed.py | test_governance.py, test_no_go_regressions.py | IMPLEMENTED szűk trusted-process határ / teljes GO NOT_VERIFIED | Friss kötés és példánykezelés |
| G3 | ad1da9d, G3-VALIDATION.md | budget.py, workers.py | test_g3.py, acceptance_g3.py | IMPLEMENTED kooperatív határ / offline regressziós bizonyíték | OS-szintű korlátot nem igazol |
| G4 | ad1da9d, G4-VALIDATION.md | governance.py utóállapot | test_g4.py, acceptance_g4.py | PARTIAL / offline regressziós bizonyíték | Tartós karantén és preimage-kezelés |
| G5 | ad1da9d történeti alap; helyi mandatory policy | ledger.py, reviewer.py | test_g5.py, test_reviewer.py, test_mandatory_review.py | PARTIAL / élő acceptance NOT_VERIFIED | Friss auth, izoláció, kötött élő review |
| G6 | ad1da9d történeti alap; helyi kötelező policy | human_acceptance.py | test_g6.py | IMPLEMENTED külön döntési út / élő acceptance NOT_VERIFIED | Pontos certificate és védett operátori döntés |

Az R1–R9 döntési lista a MULTI-AGENT-WORKFLOW.md 2026-11-04-i helyi lezárásában
szerepel. A bbc98b6 verziózott célarchitektúra és a helyi későbbi lezárás külön
forrás. A lezárás eredeti bizonyítéka az ott hivatkozott assessment.json.
Hatályon kívül helyezésre nincs új bizonyíték. A megőrzött státuszok
R1 IMPLEMENTED, R2 PARTIAL, R3 MISSING, R4 PARTIAL, R5 PARTIAL,
R6 NOT_VERIFIED, R7 IMPLEMENTED, R8 PARTIAL, R9 PARTIAL.
R1/R4 a governance és negatív tesztek, R2/R9 a budget és G3 tesztek,
R3 a hiányzó recovery, R5 az alkalmazhatósági teszt és a célzott tesztelés,
R6 a reviewer és mandatory-review tesztek, R7 a G6 tesztek, R8 a ledger és
G5 tesztek köréhez kapcsolódik. A történeti IMPLEMENTED státusz OS-szintű
kikényszerítést vagy aktuális teljes acceptance-t nem bizonyít.

Az újabb kötelező review-policy felülírja a történeti review nélküli
diff-check completion/G6 kivételt. A logikai pilot policy külön hatályú,
a konszolidált managed belépés elutasítja. Az adapterről szóló korábbi
ACL/auth-hiány állítás kizárólag az adapterre vonatkozik; a külön Windows
támogatókód megléte és tényleges OS-kikényszerítése külön vizsgálandó.

Új szabályazonosító nem szükséges. A megőrzés DATA-01, a folytatás CONT-01,
a példányok indokolt számának kezelése EFF-01 és GOV-REC-01, a hozzáférési
határ SEC-01 alá illeszthető. Új kötelező mező vagy policy e szinkronnal nem lép életbe.
