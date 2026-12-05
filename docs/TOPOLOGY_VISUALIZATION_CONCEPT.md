# Topology Visualization – Product and Evidence Concept

Tervezési referencia, 2026-12-05. Kapcsolódó források: [termékvízió](PRODUCT_VISION.md), [AiSeNa-interakció](AISENA_VISUAL_INTERACTION_CONCEPT.md), [P4/A mérések](P4A-NETWORK-GRAPH-SCALABILITY-REPORT.md), [architektúra](ARCHITECTURE.md), [roadmap](ROADMAP.md). Ez nem kész topológiai UI vagy P4/B implementációs felhatalmazás.

## Támogatott érzékelés, bizonyítékalapú teljesség

A támogatott környezetben az eszközök és hozzáférhető kapcsolati bizonyítékok automatikusan jelenjenek meg, minimális szükséges emberi közreműködéssel. Képességalapú router/gateway/switch/AP, IPv4/IPv6, DNS, DHCP, mDNS és passzív evidence az irány. Nem ígérünk univerzális felismerést vagy teljes topológiát hozzáférhetetlen bizonyíték mellett. A hiányos adat nem hozhat létre kitalált kapcsolatot; az automatikus megjelenés nem automatikus policy-regisztráció vagy validált binding.

A P4/A mérés megkülönbözteti az input/store korlátokat, a gráf megjelenítési keretét és a policy byte-limit fölötti kutatási fixture-öket. A grafikon gyors vagy lapos költséggörbéje csonkolt adaton nem bizonyít teljes hálózati lefedettséget. Az indexed full snapshot a helyességi alap; delta később, méréssel indokolva vizsgálható. A DNS admission külön technikai kérdés; a történeti 86 elutasítás oka továbbra is OPEN.

## Vizuális rendszer

Saját, UniFi ihletésű, nem másolt hierarchikus nézet: automatikusan megjelenő felderített node-ok, stabil pozíciók, nagy gráfok kezelhetősége, pan/zoom, semantic zoom, minimap, összecsukható csoportok, Focus Mode, keresés/szűrés, Device Inspector, Topology Diff, fullscreen és részletes/aggregált nézetek. A node/él/network omission és a coverage mindig látható; az unavailable gráf nem teljes, üres hálózat.

Ethernet folytonos, Wi-Fi szaggatott, ismeretlen access pontozott. A bizonyíték minősége és frissessége külön vizuális dimenzió, ne használja ugyanazt a vonaljelentést. Fizikai access, konfigurált/logikai és DNS-kapcsolatok külön rétegek. Jelenlét, DNS-aktivitás, kategória és DeviceId-binding külön állapot. Történeti hostname különbözzön az aktuális megfigyeléstől és a felhasználó mentett nevétől; a mentett név elsőbbsége maradjon meg.

Stabil ID, konzisztens generation/expiry, referenciazárt node/él/network snapshot és explicit omission-szerződés alapozza meg a későbbi vizualizációt. Ciklus/conflict nem válhat erőltetett fizikai lánccá. Aggregate/collapse nem törölheti a bizonyítékot; Inspector és Diff mutassa az indokot, forrást, időt és hiányt. A P4/A grid-vizsgálat nem döntötte el a végleges layoutot vagy külső könyvtárat.

## Közös jelenlét és későbbi egységes GUI

Az [AiSeNa intelligenciaarchitektúra-koncepció](AISENA_INTELLIGENCE_ARCHITECTURE_CONCEPT.md) az Engine-owned, bizonyítékkal jelölt topológiát elemzési bemenetként kezeli; tanult score nem válik fizikai link vagy DeviceId-binding bizonyítékává.

A későbbi Engine-owned presence projection ugyanazt az eredményt adja WPF Devices/Details, Monitor Topology/Device DNS és az egységes AiSeNa GUI számára. Presence: Online/Offline/Unknown. Ettől független activity: Active/Idle/Unknown. Last Seen és Last Online külön, valódi observation és pozitív online evidence szerint; egy read időpontja ne fiatalítsa őket. Regisztrált, jelenleg offline/unknown eszköz ne tűnjön el automatikusan. Hiányzó DNS-forgalom önmagában nem Offline vagy bypass bizonyíték. Indokolatlan numerikus confidence scoring nem cél.

Az AiSeNa-központú felület ezt a közös adatmodellt használja majd. A külön Linux Monitor teljes vizuális újraírása nem automatikusan szükséges köztes lépés. P4/B konkrét implementáció csak elfogadott vizuális referencia és architekturális döntés után; új keretrendszer, teljes presence-rendszer és infrastruktúra-implementáció ebben a fázisban nem történik.

## Élő P4/A-I visszacsatolás és későbbi vizuális mérce

Az [éles P4/A-I elfogadás](P4AI-LIVE-ACCEPTANCE-REPORT.md) referenciaérvényes, nem csonkolt kis topológiát és külön regisztrált/provisional elemeket igazolt; minden access Unknown volt. Ez nem igazol fizikai kapcsolatot vagy teljes hálózati lefedettséget. A `WholeGraphUnavailable` éles UI-útja nyitott, ezért a későbbi nézet explicit hiány-, eredet- és frissességjelzése kötelező. A semantic zoom, minimap, keresés, csoportosítás, Focus Mode és stabil pozíciók nagy gráfon, látható omission mellett értékelendők. Az Engine-owned, időbélyegzett adatok megoszthatók Ambient Monitoring és Deep Diagnostics nézetben; a renderer nem kaphat policy- vagy identitás-autorítást.
