# HOSTSGUARDIAN – P2 DEVICE CLASSIFICATION & EVIDENCE REPORT

Dátum: 2026-11-28, Europe/Budapest. Hatókör: az aktív RC.2 forrás, canonical repository, `dev/v3`. Fejlesztői eredmény; nem production release.

## 1. Executive Summary

A meglévő kategóriakezelés célzott kiegészítése elkészült. Az Admin a regisztrált eszköz kézi kategóriáját a meglévő WPF-szerkesztőben **Automatikus kategorizálás** választással törölheti. A kézi kategória mellett az automatikus javaslat külön is látható. Az explicit kézi Unknown megőrzi felhasználói eredetét. Ugyanazon megfigyelés regisztrációs sorba kerülése után a korábbi provisional megjelenítési sor megszűnik; a külön megfigyelések tízperces megőrzése változatlan.

A friss izolált tesztek sikeresek. A történeti élő SmartBox és kettős Lenovo-sor konkrét oka nem igazolt; nincs új élő hibajavítási PASS. A P2 fejlesztői/izolált eredménye külön értékelendő.

## 2. Korábbi implementáció és tényleges hibaok

Az induló tiszta `dev/v3` HEAD: `0d31180620c72a5836df133946cc829ad810c1b8`; tree: `b78c6ded42d06996f57fb9a28d224a890cb3c5b8`. Idegen munkafamódosítás nem volt.

Az automatikus kategorizálás már a Core `DeviceClassifier.Classify` és `DeviceTypes.Assess` szabályain alapult. A `LanObservationStore.Observe` hálózati hostname-, mDNS-szolgáltatás-, SSDP-szerep/friendlyName- és kiegészítő MAC/OUI-bizonyítékokat állít össze. A puszta gyártó vagy generikus médiaszolgáltatás nem ad fizikai eszközosztályt. A kategóriaforrás nem hitelesített identitás.

Bizonyított hiányosságok:

- A Core `DeviceIdentityProjection.ConfirmType` már elfogadta az üres típust, de a WPF `DeviceCategoryChange.Prepare` katalógusellenőrzése elutasította. Nem volt automatikus választás. A módosítás előtti új teszt ténylegesen `Fresh registered record required` hibával leállt.
- A `Json.S` az üres stringet nullra alakítja. Az automatikus mód mentési bizonyítéka ezért nyers JSON stringértéket ellenőriz; hiányzó mezőt nem fogad el sikeres törlésként.
- A `RecognitionDisplay` kézi Unknown esetén elrejthette a megerősített eredetet, a részletező pedig a jelenlegi Unknown kategóriát. A felhasználói eredet most ilyenkor is látható.
- Az `EngineProjection.Merge` az eltűnt `observation:<id>` sort tíz percig megtartotta akkor is, ha ugyanaz az ObservationDeviceId már `registry:<DeviceId>` soron szerepelt. Ez megjelenítési duplikáció, nem bizonyíték hibás bindingra. A javítás kizárólag egyedi, friss Engine-asszociáció és azonos ObservationDeviceId esetén távolítja el a leváltott sort.

Eltérő ObservationDeviceId, egyező cím vagy egyező név esetén nem történik új összevonás. A történeti Lenovo-eset megfigyelési azonosítói és időbélyegei nélkül nem dönthető el, hogy ott ez a hiba vagy a külön megfigyelések elvárt életciklusa jelentkezett.

## 3. Megfigyelés, kategória és DeviceId elkülönítése

| Réteg | Tulajdonos / adatút | Jelentés és korlát |
| --- | --- | --- |
| A: hálózati megfigyelés | PassiveIdentityEvidence, FingerprintDiscovery, LanObservationStore, NetworkInfrastructureDiscovery → LanDeviceObservation | IP, MAC, hostname, forrás, időpont, elérhető TTL. Router DNS-nevek külön megfigyelések. DHCP-lease/csomagszintű collector nincs újonnan bevezetve. |
| B: automatikus kategória | Core classifier → observation Classification/LastReliableClassification → Engine discovery API | Következtetés és korlátozott munkameneti emlékezet. Nem regisztráció; restart után az automatikus evidence újra megfigyelendő. |
| C: felhasználói név/kategória | DeviceRegistration.Name, Metadata.Alias/Type → Engine PolicyApplicationService → PolicyPersistence | Tartós felhasználói metaadat. Az üres Type automatikus mód, az `Unknown` explicit kézi kategória. |
| D: regisztráció és binding | DeviceId/RegisteredMacCorrelation és a külön validált binding-mechanizmus | A regisztrációs társítás sem bizonyít fizikai folytonosságot vagy DNS-bindingot. |
| E: jogosultság/policy | Engine UserDirectory/RBAC, policy modellek és DNS-döntés | Nem a megjelenített kategória alapján ad jogosultságot vagy rendel át policy-t. |

Adatút: megfigyelés → Core observation/classification → Engine `GET /v2/discovery`; a tartós regisztráció külön `GET /v2/policy` → WPF EngineProjection/DevicePresentation → Eszközök/Részletek. A mentési út: friss policy read → egyetlen Metadata.Type módosítása → Admin `POST /v2/policy/replace` CAS → tartós commit → hitelesített szerveroldali readback → WPF poll. A routerből olvasott név önmagában nem classifier- vagy binding-felülírás.

## 4. Választott megoldás és indoklása

A meglévő katalógus, üres Type-szemantika, policy-perzisztencia, CAS és Admin API újrahasznosítása elegendő. Nincs új endpoint, adatbázis, confidence-rendszer, súlyozás, AI vagy biztonsági kapu. Nem változott classifier-szabály és nincs SmartBox-hostname kivétel.

A 13 támogatott kategória: Unknown, Phone, Tablet, Laptop, Computer, TV, Streaming, Console, Speaker, Printer, Network, IoT, Server. TV-boxhoz a Streaming / Set-top box kategória használható, gyártótól függetlenül. A generikus médiajelekből indokolt Unknown továbbra is elfogadható.

## 5. Módosított komponensek

- `rc2/source/HostsGuardian.Wpf/DeviceCategoryEditor.cs`: automatikus opció, pontos üresstring-readback, kategória és külön automatikus javaslat megjelenítése.
- `rc2/source/HostsGuardian.Wpf/DevicePresentation.cs`: automatikus javaslat külön projekciója, kézi Unknown eredete.
- `rc2/source/HostsGuardian.Wpf/EngineProjection.cs`: kizárólag azonos megfigyeléshez tartozó leváltott sor eltávolítása.
- `rc2/source/HostsGuardian.Wpf/FingerprintChecks.cs`: reset, eredet, külön automatikus javaslat, sorpromóció, eltérő megfigyelés és tízperces megőrzés/lejárat.
- `rc2/source/HostsGuardian.Wpf/DeviceAcceptanceChecks.cs`: valódi UI-reset és ismételt poll, Unknown megjelenítési szerződés.
- `rc2/source/HostsGuardian.Wpf/BlockListUiChecks.cs`: meglévő folyamat-újraindítási próba kategória-visszaolvasással bővítve.
- `rc2/source/HostsGuardian.RegressionTests/FingerprintTests.cs`: két új szintetikus kategória/evidence regressziós csoport.
- `rc2/tests/CategoryChecks.cs`, `rc2/tests/Program.cs`: 17 új HTTPS/RBAC, perzisztencia és metaadat-elválasztási ellenőrzés.
- A jelen jelentés, CURRENT_STATE, VALIDATION, KNOWN_LIMITATIONS és ROADMAP célzott kiegészítése.

A Core/Engine/API futó termékkódja és a policy-séma változatlan.

## 6. WPF viselkedés

Eszközök → Részletek → Kategória megerősítése / módosítása. A szerkesztő a mentett kézi kategóriát, ennek hiányában az Automatikus kategorizálást választja ki. A mentés szerveroldali visszaolvasás után válik igazolttá. A kézi Unknown különbözik az automatikus Unknown eredménytől.

A részletező a kategória eredetét és kézi felülbírálás mellett az automatikus javaslatot is megmutatja, az elavult/ellentmondó javaslat jelzésével. A nyers evidence és a technikai adatok a meglévő haladó részben maradnak. Nincs teljes WPF-dizájnváltás. A részletező továbbra is megnyitáskori adatot mutat; új megfigyeléshez újranyitandó.

A külön megfigyelések tízperces sor-megőrzése megmarad, és nem változik identitás-összevonássá. A teszt a hiányzó sor 9 perces megtartását, 11 perces eltávolítását és a regisztráció megőrzését külön ellenőrzi.

## 7. Perzisztencia és jogosultságok

A Metadata.Type a meglévő schema 3/4 policy-fájl része. A CAS védi a revision/instance határt. Admin menthet/törölhet kézi kategóriát; Operator az aktuális szerződés szerint még a hozzárendelt eszközön sem használhatja az Admin full-policy kategóriaírást; Observer csak olvashat. A WPF-korlátozás mellett a közvetlen HTTPS-kéréseket is az Engine utasítja el. Bearer nélküli, session nélküli és régi revisionnel ismételt kérések elutasítása tesztelt.

Friss observation nem írja felül a kézi típust. Új PolicyApplicationService példány a teljes tartós policy-t visszaállítja, beleértve a kézi kategóriát és az automatikus resetet. Ezen felül külön folyamatban újraindított izolált Engine és új WPF hitelesített readbackje igazolta a kézi kategóriát; a policy-fájl hash-e a folyamatpróba alatt változatlan maradt.

## 8. SmartBox reprodukciós eredmény és korlátok

Friss szintetikus bizonyíték: `SmartBox` név + Android-TV remote szolgáltatás + általános MediaRenderer → Unknown, mindhárom evidence megmarad. Egy gyártófüggetlen `fixture-settop` hirdetett név + renderer → Streaming/Medium, a már meglévő szabály szerint. A `fixture-tv` automatikus TV eredménye kézzel Streamingre korrigálható úgy, hogy a TV-következtetés, fingerprint evidence és eredeti megfigyelés megmarad; reset után az automatikus TV jelenhet meg.

Ezek szintetikus esetek. A történeti élő SmartBox bemeneti evidence-je, mentett metaadata és akkori API/WPF állapota nem áll rendelkezésre reprodukálható fixture-ként. A konkrét élő hiba oka és javítása **NEM IGAZOLT**. Valós személyes hálózati adatot nem másoltunk új tesztfixture-be.

## 9. Friss build- és teszteredmények

Windows; SDK 9.0.301; Release. A számlálók átfednek, nem összegezhetők egyedi tesztszámként.

| Ellenőrzés | Friss P2 eredmény |
| --- | --- |
| Teljes `HostsGuardian.sln` Release rebuild | PASS, 0 error, 7 örökölt warning: 6 CA1416 + 1 CS4014 |
| Célzott `--fingerprint-tests` | 61 csoport PASS |
| Teljes Core/Engine regresszió | 377 csoport PASS |
| Külön `--binding-automation-tests` | 63 csoport PASS |
| Pinned loopback HTTPS/RBAC | 117 ellenőrzés PASS |
| WPF `--verify-binding-identity` | 21 ellenőrzés PASS |
| WPF `--verify-fingerprinting` | 35 ellenőrzés PASS |
| Tényleges WPF + izolált HTTPS | 99 ellenőrzés PASS; HU/EN, sötét/világos |
| Izolált Engine folyamat-újraindítás + új WPF | PASS: kézi kategória és kikapcsolt mentett doménsor visszaolvasható; policy-fájl változatlan |
| Szintetikus schema 3→4 / rollback másolat | 7 ellenőrzés PASS, 30 egyenértékű döntés |
| Célzott diff / whitespace | PASS |

Az új teszt először a régi reset-tiltást reprodukálta. Az első teljes WPF-futás a fixture indulása és a UI indítása közti késleltetés miatt kifutott a meglévő 30 másodperces névregisztrációs evidence-ablakból. A második futás az új tesztben túl korán kereste a megnyíló modal gombját. Friss fixture azonnali WPF-indítással, illetve a meglévő tesztmintával egyező layout/várakozás oldotta meg ezeket; a termék biztonsági időablaka és az ellenőrzések követelményei változatlanok. Az Unknown megjelenítési tesztelvárás az új, kifejezett UX-szerződés miatt változott. A végső build egyik futása a meglévő billentyűzetfókusz-ellenőrzésen állt meg. Más WPF-tesztfolyamattól elkülönített ismétlésben ugyanaz a változatlan ellenőrzés és mind a 99 UI-eset sikerült; a köztes fókuszhiba pontos oka nem igazolt. A végső folyamat-újraindítási próba is ebből a buildből sikerült.

A képek privát bizonyítékok. A részletező felvétel a meglévő animáció alatt készült; nem kontrasztmérés és nem új többmonitoros elfogadás. A loopback discovery API a szintetikus adatok mellett helyi passzív neighbour-adatot is olvashat; a tesztállítások a kijelölt fixture-sorokra vonatkoznak, nem LAN-lefedettségre.

## 10. DeviceId, RBAC és policy regressziós eredmények

A kategóriateszt a célrekord Metadata mezőjét visszahelyettesítve teljes policy-egyezést követel: DeviceId, MAC, elfogadott hálózati identitások, egyéb eszközök, szabályok, csoportok, profilok és ütemezések változatlanok. A discovery observation ID, cím/MAC/hostname/időbélyeg-evidence és classification evidence külön egyezést kap. A binding readback változatlan. A teljes regresszió és a külön 63 binding-csoport a meglévő biztonsági szemantikát is lefedi.

Ez izolált regressziós bizonyíték; nem bizonyít minden valós kliensre DNS-enforcementet.

## 11. Commit és remote push

A felhasználó előzetesen engedélyezte a PUBLIC `origin/dev/v3` publikálását a sikeres validáció és célzott adatvédelmi ellenőrzés után. A publikáció tételes staginggel, normál committal és force nélküli push-sal történik. A végső commitazonosítót és a tényleges távoli egyezés eredményét a lezáró átadás rögzíti; ennek hiányában ez a jelentés önmagában nem push-bizonyíték.

Csak a felsorolt források és dokumentumok kerülhetnek Gitbe. Nyers napló, screenshot, userstore, token, kulcs, tanúsítvány és futtatási fixture nem publikálható. A master/release/történeti ágak változatlanok.

## 12. Tool Scope és felhasznált eszközök

S0 célzott forrás/dokumentáció-feltárás után S2 a Core–Engine–perzisztencia–API–WPF összefüggés miatt. Ez munkahatókör-leírás, nem globális eszközkonfiguráció-változás. PowerShell, rg, Python célzott szövegszerkesztés, Git, dotnet, a meglévő izolált tesztmódok és helyi képellenőrzés. Nem használtunk subagentet, külső fingerprinting szolgáltatást vagy LLM-et. A canonical repository a chat írható gyökerén kívül volt; a kifejezetten engedélyezett műveletek célzott sandbox-eszkalációval futottak.

## 13. Production érintetlensége

Nem történt deployment, production Engine/WPF módosítás, production szolgáltatás-újraindítás, élő policyírás vagy routerbeállítás. Csak a teszthez indított, privát fixture-folyamatok álltak le/indultak újra. A történeti munkafák és a passzív archívum nem változtak.

## 14. Orchestrator inaktivitása

DETACHED / INACTIVE. GOV, Auditor és Orchestrator nem módosult és nem indult. Globális Codex/MCP-konfiguráció nem változott.

## 15. Nyitott problémák

A történeti SmartBox és Lenovo-eset élő bizonyítéka hiányzik. A generikus médiajelek osztályozási korlátja, a munkameneti automatikus inference és a megnyitáskori részletező változatlan. A 7 buildfigyelmeztetés, SDK/dependency-lock hiány és útvonalfüggő bitazonos kiadás-reprodukció technikai adósság marad. P3 és későbbi feladatokat nem kezdtünk meg.

## 16. P2 PASS / REVISE / BLOCK

**Izolált implementáció és validáció: PASS.** A publikációs lezáráshoz a végső átadásban igazolt commit/remote-egyezés is szükséges. **Teljes körű élő SmartBox-hibajavítás: NEM IGAZOLT.** Ez nem blokkolja a célzott fejlesztői eredményt és az előzetesen engedélyezett publikációt. Nincs új adminisztratív kapu vagy általános BLOCK.

A P1/C történeti referencia 375/63/100/21/29/96 és 7/30 eredményei külön, a VALIDATION korábbi részében maradnak. A fenti P2 táblázat friss izolált eredmény. Friss élő bizonyítékot nem gyűjtöttünk.

## 17. P3 javasolt folytatása

Külön production-felhatalmazással: időzített eszközpolicy és restart utáni névtartósság; éles Operator/Observer munkamenetek; monitoring/telemetria/grafikon és tényleges DNS-adatút elkülönítése; IPv4/IPv6/alternatív DNS vizsgálata; natív Linux-validáció. A SmartBox nyitott ellenőrzéséhez időben összetartozó discovery/classification, kézi Metadata.Type és WPF állapot szükséges, privát bizonyítékként. A P2 lezárásával a munka megáll.
