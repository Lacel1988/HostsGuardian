# WPF Device Details — célzott UX-finomítás

2026-11-04. **DEVELOPMENT CANDIDATE – NOT APPROVED RELEASE.**

## Kiindulás és változtatások

Worktree: `C:\Users\Lacel\.codex\worktrees\hostsguardian-rc2-release-sync\HostsGuardian`.
Branch: `codex/hybrid-fingerprinting-v2`.
HEAD: `769556d2e9a183da272e4f3a114eafe37165498b`.
A forrás dirty: a korábbi fingerprinting és WPF-fejlesztés megmaradt, nincs commit.
A korábbi [fejlesztői átadás](hybrid-device-fingerprinting-v2.md) és
[végső fingerprinting-jelentés](hybrid-device-fingerprinting-final-acceptance.md)
történeti baseline; release-provenance nem változott.

Kizárólag a meglévő `ShowDeviceDetails` megjelenítése változott:

- Alapnézet: a meglévő névprioritás szerinti név, közös kategóriaikon, kategória,
  felismerési állapot, egy elsődleges cím, olvasható helyi idő, megfigyelési státusz
  és rövid magyar/angol magyarázat. A magyarázat a meglévő Engine/WPF állapotot
  fogalmazza át; nem állít hitelesített fizikai identitást vagy online jelenlétet.
- IPv4 előnyt élvez; IPv4 hiányában egy IPv6-cím jelenik meg. A teljes címlista
  megmarad a haladó részben. A hosszú név tördelhető, teljes értéke tooltipben is
  elérhető. A hiányzó adatok semleges jelölést kapnak.
- A **Haladó diagnosztika / Advanced diagnostics** alapértelmezetten összecsukott
  Expander. Csoportjai: azonosítók és hálózat; evidence és felismerés; identitás és
  binding; nyers megfigyelési JSON. Megmaradnak a MAC-bizonyítékok, teljes IPv4/IPv6
  lista, session/row/DeviceId, források, confidence/support, szabályverzió, rule ID-k,
  frissesség és a rendelkezésre álló TTL/időpontok.
- A `legacy-v1` a `DeviceClassification.RuleVersion` kompatibilitási alapértéke,
  nem eltávolítandó runtime-komponens. Haladó adatként megmarad. Hiányzó teljes
  classification esetén nem találunk ki szabályverziót.
- A JSON kizárólag a haladó részben szerepel, olvashatóan formázva, read-only
  Consolas betűtípussal, 240 DIP maximális magassággal és kétirányú görgetéssel.
- A meglévő kategóriamegerősítő gomb megmaradt. A `OpenDeviceCategory` és
  `SaveDeviceCategory` teljes kódja, a CAS/API-hívások és jogosultságellenőrzések
  az induláshoz képest byte-normalizált hash-ellenőrzéssel változatlanok.

Újrahasznosított elemek: `Modal`, `Ui.Stack/Text/Button`, `Loc.Pick`, meglévő témák,
közös `DeviceTypes` vector path és `DeviceIconPresentation.Seen`.
Nem készült új részletező oldal vagy párhuzamos lokalizációs/ikonkészlet.

## Érintett fájlok

1. `rc2/source/HostsGuardian.Wpf/DeviceCategoryEditor.cs`: kizárólag a részletező
   megjelenítési metódusa.
2. `rc2/source/HostsGuardian.Wpf/DeviceAcceptanceChecks.cs`: a meglévő integrációs
   tesztstruktúra 24 új részletező UI-esete.
3. `docs/wpf-device-details-ux.md`: ez a jelentés.

A többi induló source-fájl hash-e változatlan. Nem változott a classifier,
discovery, DTO, backend API, RBAC, policy, binding vagy DNS-enforcement.
Más worktree, Orchestrator, Linux-szolgáltatás és production konfiguráció érintetlen.

## Aktuális ellenőrzések

| Ellenőrzés | Eredmény |
|---|---|
| WPF Release build | PASS; 0 hiba, 1 örökölt CS4014 figyelmeztetés |
| Meglévő headless WPF suite | 25/25 PASS, a végső buildből |
| Izolált pinned HTTPS–WPF suite | 87/87 PASS, benne a korábbi 63 ellenőrzés |
| Új részletező UI-esetek | 24/24 PASS: hat eset × HU/EN × sötét/világos téma |
| Kategóriamegerősítés és visszaolvasás | PASS; regisztrált Admin-mentés, változatlan más eszközök/szabályok/bindingok, provisional és más szerepkörök tiltása |
| git diff --check | PASS |
| Backend/classifier és mentési kód változatlansága | Induló/végső hash-összevetéssel ellenőrizve |

A hat UI-eset: Unknown hiányzó név/IP/MAC-adattal, megerősített kategória,
javasolt kategória, elavult állapot, hosszú hostname nyolc IPv6-címmel, hiányos
megfigyelés/evidence. Minden eset vizsgálja a technikai adatok alapnézetből való
kizárását, az ikont, a felismerési jelzést, a JSON helyét, az Expander nyitását és
zárását, valamint a meglévő kategóriagomb elérhetőségét. A meglévő modal görgetése
és billentyűzetes fókuszciklusa megmaradt. A keskeny nézet 1000×800 DIP-en,
a futó Windows környezetben 150%-os DPI-n szerepelt a tesztben.

A privát `details-ux` artifact-könyvtárban: `build.log`, `headless/checks.json`,
`wpf/wpf-rbac.json`, HU/EN sötét/világos képek, induló forráshash-ek és a lezáró
`candidate-manifest.json`. A képek egy része a meglévő modal megnyitási animációja
alatt készült; nem önálló kontrasztmérés. A korábbi candidate runtime egyetlen
`prior-candidate.zip` archívumban maradt meg.

## Buildazonosítás

- Projekt: `rc2/source/HostsGuardian.Wpf/HostsGuardian.DesignPrototype.csproj`.
- Konfiguráció: Release, `net8.0-windows`.
- Build befejezése: **2026-11-04 19:21:42 Europe/Budapest**.
- EXE: `C:\Users\Lacel\.codex\worktrees\hostsguardian-rc2-release-sync\HostsGuardian\rc2\source\HostsGuardian.Wpf\bin\Release\net8.0-windows\HostsGuardian.V231.exe`.
- EXE SHA-256: `995DB886E2CEA0A403AFCAEE0DE9A536349691A4974BB342BE2B5AB7327BC8F2`.
- WPF DLL SHA-256: `4BDE0B2AFF2D8DD7B0B255A5D453BBF0643BEFE7D8653E89777CA8E4ADB8C285`.

Az EXE .NET apphost: hash-e változatlan maradhat a WPF-kód módosulása mellett.
A friss kódot a fenti DLL-hash és a teljes runtime-/forrásjegyzék azonosítja.
A teljes meglévő buildkönyvtárból indítandó; az EXE külön másolása nem elegendő.
A dirty forrás és runtime hash-eit a `candidate-manifest.json` külön rögzíti;
ez nem bitazonos dupla build vagy jóváhagyott release állítása.

## Korlát és emberi ellenőrzés

A részletező a megnyitáskor rendelkezésre álló adatokat mutatja; új megfigyeléshez
újra kell nyitni. Ami a meglévő DTO-ból hiányzik, az Nem ismert/Nem elérhető marad.
A haladó rész nagy tartalom esetén a modal meglévő görgetését igényli.

Javasolt rövid emberi vizsgálat: nyiss meg egy Unknown és egy regisztrált eszközt,
próbáld ki a Haladó diagnosztika nyitását/zárását és a JSON görgetését; ellenőrizd
a szövegek olvashatóságát saját ablakméreteden. A kategóriamentést csak a korábban
engedélyezett regisztrált rekordon használd. Valós LAN-elfogadást ez a UX-feladat
nem minősít PASS-nak. Nincs commit, push, merge vagy deployment. A feladat lezárt.
