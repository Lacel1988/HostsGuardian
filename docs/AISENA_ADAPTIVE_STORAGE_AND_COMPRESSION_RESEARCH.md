# AiSeNa – adaptív tárolás és tömörítés

2026-12-05 · **Pilot integritás: PASS. Technológiaválasztás: UNVERIFIED.** Az [architektúra](WINDOWS_FIRST_ARCHITECTURE_ASSESSMENT.md) az Engine-határt, a [tárhely-koncepció](STORAGE_AND_ARTIFACT_LIFECYCLE_CONCEPT.md) az adatútvonalat és kvótát tárgyalja. Az E/J/K/N jelölések jelentése az [intelligenciakoncepcióban](AISENA_INTELLIGENCE_ARCHITECTURE_CONCEPT.md#jelölések-forrás-és-tényleges-állapot).

## Jelenlegi perzisztencia és jövőbeli adatok

A DNS request számláló forgalmat jelöl. Az Engine DnsObservationStore 2048 kapacitású in-memory store-t és 512-es bounded eseménysort használ, külön drop számlálóval. A DeviceDnsDiagnosticsStore 600 s gördülő ablakot és 64 forrást kezel; a binding rövid életű Engine állapot. A LocalMonitorStatusPublisher a legfrissebb, legfeljebb 131072 bájtos JSON-t cseréli temp+flush használatával (2 s producer timer, tényleges live mintában 4–6 s frissülés és 54–55 KiB fájl). Az újraírás lemez-I/O lehet, a nettó megőrzött történet közben korlátos. A PolicyAuditStore legfeljebb 1000 JSONL tételt tart, 1 MiB olvasási korláttal, és átírja a bounded history-t. A policy, regisztráció és RBAC felhasználói állapot külön, védetten perzisztál. A Linux journal külső rotációja és a WPF helyi audit/log külön. A jelen Engine-ben per-request tartós DNS-történet útvonala nincs azonosítva; a korábbi live 104-es számlálóból napi rekordmennyiség nem számítható. A journald tényleges írási trendje és a production policy-audit bájt/rekord UNVERIFIED. [P4/A-I live minta](P4AI-LIVE-ACCEPTANCE-REPORT.md)

| Adatkategória | Javasolt első tárolási mód és határ |
| --- | --- |
| Kritikus runtime, evidence, auth/credential, policy/séma | Meglévő szűk formátum és elkülönített persistence. A security audit saját tartalékot és hibaszerződést kap. A hosszabb audit retention nem hosszabbít bindingot |
| Tartós intelligencia | Verziózott szimbolikus tény, provenance, epizód és checkpoint. Indexelt lekérdezés és feladatfüggő betöltés vizsgálható. Automata tudás-/modelltörlés kizárt |
| Opcionális növekvő történet | Friss indexelt tároló vagy időszegmenses JSONL. Mérten ritkuló olvasásnál lezárt, indexelt, checksumos szegmens. Aggregálás az evidence, a ritka incidensek és a megőrzési cél ellenőrzésével |
| Regenerálható | Cache, vizuális cache, rebuild index, scratch, származtatott eredmény; kvóta, lease és tulajdonosjelzés alapján kezelhető |
| Nagy opcionális csomagok | STT/TTS/ML/LLM és tudásmodul külön mérendő; manifest, licenc, hash, verzió és pinnelt aktív példány. Rövid hangpuffer memóriában, nyers hangnapló külön opt-in |

## Jelöltek és függőségek

| Eljárás | Hozzáférés, fenntarthatóság és további mérés |
| --- | --- |
| Raw / JSONL, gzip/Deflate, Brotli | Olvasható baseline, meglévő System.Text.Json és .NET BCL stream codec. Offline .NET publish részeként külön termékfüggőség nélkül vizsgálható. Az index önálló formátumszerződés. [System.IO.Compression](https://learn.microsoft.com/en-us/dotnet/api/system.io.compression?view=net-8.0) |
| Zstandard, ZstdSharp.Port vagy natív Zstd | Fast/1/3 és közepes szint összevetése, magasabb szint archívumra. Natív zstd BSD/GPL kettős upstream terjesztési választás, native RID és patch ownership szükséges. ZstdSharp MIT, C# port; eltérés, frissítési ütem és platformfedés ellenőrzendő. Dictionary: külön train/holdout, fix seed, méret, cold betöltés, hash/ID és kötelező hosszú távú tárolás. Privát dictionary adatszivárgási felület. [Zstd](https://meta.github.io/zstd/) · [Forrás/licenc](https://github.com/meta/zstd) · [ZstdSharp](https://github.com/oleg-st/ZstdSharp) |
| LZ4 / LZ4 HC, K4os | Első jelölt gyors szegmens-dekódoláshoz. Upstream komponensenkénti licenc; .NET K4os MIT, managed jelölt. Streams csomag gráfja, frissítési ritmus és platformellenőrzés külön. Frame/raw block kompatibilitás és HC CPU teszt. [LZ4](https://lz4.org/) · [K4os](https://github.com/MiloszKrajewski/K4os.Compression.LZ4) |
| LZMA/XZ | Ritka teljes archív restore; nagyobb ablak/RAM és CPU, natív csomag, frissítési lánc és komponensenkénti licenc felülvizsgálata. [XZ Utils](https://tukaani.org/xz/) |
| CBOR, MessagePack, Protobuf | CBOR szabvány és managed .NET API; MessagePack-CSharp MIT, untrusted mode és sémaszerződés; Google.Protobuf BSD-3-Clause, managed runtime és offline előállított kód. Ismeretlen mezők, numerikus pontosság, deterministic export, mélység/size limit és üzemeltetési diagnosztika mérendő. [CBOR](https://www.rfc-editor.org/rfc/rfc8949) · [.NET CBOR](https://learn.microsoft.com/en-us/dotnet/api/system.formats.cbor) · [MessagePack](https://github.com/Cysharp/MessagePack-CSharp) · [Protobuf](https://protobuf.dev/programming-guides/encoding/) |
| Domain/eszköz dictionary, delta timestamp, RLE, bit packing | Blokk kezdőérték, dictionary scope/ID, out-of-order esemény, overflow és sémafrissítés. Azonos rekordok referenciázása csak helyes identitás, élő referenceszám és privacy domain mellett |
| Parquet/time partition | Numerikus, tartomány- és oszlopolvasáshoz; dictionary/RLE/delta, oldalszintű codec. A managed Parquet.Net és az Arrow-alapú natív jelölt RID/codec-kompatibilitása, aktuális csomag- és forráselérhetősége, licence és offline interoperabilitása külön ellenőrzendő. Gyakori rekordíráshoz egyszerűbb row baseline. [Parquet encodings](https://parquet.apache.org/docs/file-format/data-pages/encodings/) · [Parquet compression](https://parquet.apache.org/docs/file-format/data-pages/compression/) · [Parquet.Net](https://www.aloneguid.uk/projects/parquet-dotnet/) |
| SQLite | Strukturált, helyi, indexelt row store; a SQLite core public domain. Microsoft.Data.Sqlite a választott SQLitePCLRaw csomaggal natív/OS SQLite-ot használhat. Windows/Linux RID, csomag-manifest, tranzitív license és patch ownership kapu. [Microsoft.Data.Sqlite](https://learn.microsoft.com/en-us/dotnet/standard/data/sqlite/custom-versions) · [SQLite WAL](https://www.sqlite.org/wal.html) · [SQLite licenc](https://www.sqlite.org/copyright.html) |

**N** A kiadásnál pinned verzió, SBOM/licenc, karbantartási ütem, Windows/Linux offline install és hideg readback elfogadási kapu. A termék .NET környezetében egyik új codec/csomag sem lett benchmarkgal elfogadva. A modellkvantálás külön vizsgálat saját pontosság-, inference-, VRAM- és restore-méréssel. A lossless codec, struktúrakódolás, dedup, DB compaction, aggregáció és tudáskonszolidáció eltérő művelet.

## Izolált pilot és reprodukció

Windows 11 Pro / Ryzen 7 8845HS / 31,3 GiB; helyi C NTFS/NVMe. Node 22.19.0, zlib 1.3.1, Brotli 1.1.0, Zstd 1.5.7, beépített kísérleti SQLite 3.50.4. A helyi reprodukció a megőrzött compression-pilot.cjs fájlon a node --expose-gc --max-old-space-size=256 paranccsal fut. A próba 22,7 s; 105 s ellenőrzött futási keret, 256 MiB V8 old heap limit és 384 MiB mintavételi RSS guard. Az OS working-set high-water mark **423,6 MiB**, így a mintavételi guard fölötti csúcsot a periodikus ellenőrzés nem fogta meg. Memóriakeret-ellenőrzés **REVISE**. A block/DB fájlok a Git által kizárt gyökérben voltak, szekvenciális rövid staginggel. A legnagyobb megfigyelt főfájl+WAL+SHM snapshot 30,51 MB volt a VACUUM körében; a VACUUM belső scratch és az NVMe fizikai írása külön nem volt instrumentálva. A próba saját tempfájljait lezárta és eltávolította, a helyi riportok megmaradtak. Kizárólag fixture adatok szerepeltek.

1. Generálj compact UTF-8 JSONL-t, newline-nal. Seed 20261205, 32 bites unsigned xorshift (balra 13, jobbra 17, balra 5); minden minta külön indul a seedről. Időalap 1735689600000 ms, +1000 ms, seq 0-tól. Az első három DNS mező sorrendben device, t, seq; device neve fixture-device- és x modulo 64. Ismétlődő q neve zone- és x modulo 47, plusz .example.test. Diverz q neve x és következő RNG base36 kötőjellel, plusz .example.test. További mezők q, type, transport, status. Az x osztható 5/7/13 eset rendre AAAA/TCP/NXDOMAIN, különben A/UDP/NOERROR. Entrópia kontroll ugyanebből a PRNG-ből 32 bites little-endian szavak, 128 bájt per rekord.
2. Előszűrés 1000 rekord × 10 fixture, majd két DNS-eloszlás × 10 000 és 100 000 rekord. Blokkok egész rekordokból 64 KiB, Zstd 1 plusz 256 KiB/1 MiB/4 MiB a 100k adattal. Fájlheader 24 bájt (magic, count, codec, block limit, record count); index blokkonként 56 bájt (ordinal/count/plain bytes/encoded bytes mint LE uint32, offset LE uint64, SHA-256). Index és payload együtt számít. SHA-256 a nyers blokkon, mért teljes olvasásnál a fájlból visszaolvasott index és payload ellenőrzésével. A privát harness tartalmazza a többi fixture explicit mezőit. Az 1M próba a pilot utáni, indokolt mérések közé tartozik.
3. Egy codec/bemenet warmup, 3 vagy 5 ismétlés, monotonic wall-time median és process user+kernel CPU-idő. A tiszta codec throughput hash és fájl-I/O nélkül. A raw egy identity művelet referenciája. Query: teljes fájl első és három meleg olvasása, majd 320×1 és 320×100 rekord, seed 43017, fájlból kódolt blokk olvasása, dekódolása és SHA ellenőrzés, index memóriarezidens. A 100 rekord folytonos 100 másodperces fixture-ablak; valós időtartományhoz a szegmens min/max időindexe külön teendő. Az első olvasás közvetlenül a file flush után történt, OS-cache flush nélkül. **Valódi cold I/O UNVERIFIED**. A p99 320 mintán néhány farokeseményből áll, leíró érték, SLA-hoz független ismétlések és nagy mintaszám kellenek.
4. SQLite táblában az eredeti JSONL szöveg, seq primary key, ts időindex és külön device mező. WAL + FULL, kikapcsolt auto-checkpoint, 1000 rekord/tranzakció, checkpoint és egy append, point/range 320/320, teljes cursor readback, 50% DELETE és VACUUM. A JSONL és meződuplikáció konzervatív egyszerű baseline; normalizált séma külön benchmark.
5. Mind a 76 codec eset pontos round-trip; minden esetben az első blokk módosított és csonka változatát is elutasította az ellenőrzés. A 14 lekérdezési esetben a teljes és részleges tartalom egyezett; mind a négy SQLite eset teljes/részleges readback és integrity_check PASS. A mért sampled V8 heap delta GC-függő; natív/externális és összes allokáció külön UNVERIFIED. Per-codec peak RAM helyett a process high-water adott. Drive szintű read/write amplification, tényleges cold, produkciós konkurencia, teljes compaction scratch peak és allokációs profil következő mérés.

## Eredmények

1000 rekord, 64 KiB payload cap, teljes formátumméret bájtban.

| Fixture | Raw + index | gzip 1 | Brotli 4 | Zstd 1 | Zstd 3 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Ismétlődő DNS | 134305 | 13160 | 9771 | 9345 | 10565 |
| Diverz DNS | 141435 | 22799 | 18843 | 19650 | 20204 |
| Hálózati esemény | 116042 | 10953 | 8052 | 7387 | 8277 |
| Numerikus idősor | 107371 | 21665 | 16526 | 15437 | 16484 |
| Topológia snapshot | 350365 | 21467 | 16116 | 17163 | 17741 |
| Topológia változás | 120015 | 14416 | 10313 | 9587 | 10707 |
| Strukturált szöveg | 134966 | 10608 | 7834 | 7396 | 8262 |
| Epizód, szintetikus | 184445 | 24115 | 19338 | 17288 | 18858 |
| Szimbolikus tény | 186377 | 18069 | 12683 | 12058 | 13384 |
| Entrópia kontroll | 128136 | 128214 | 128144 | 128156 | 128156 |

A 10k ismétlődő DNS 1 351 835 bájt, Zstd 1 fájlja 93 217 bájt; diverz 1 423 410 bájt, Brotli 186 499 és Zstd 195 239 bájt. A 100k eredményeknél a 64 KiB overhead 11 728 bájt (ismétlődő) és 12 344 bájt (diverz). Az MB/s decimális, wall median; CPU ms compress/decompress. Arány = eredeti / teljes; megtakarítás = 1 − teljes / eredeti.

| 100k, 64 KiB | Eredeti B | Teljes B | Arány / megtakarítás | MB/s be / ki | CPU ms be / ki |
| --- | ---: | ---: | ---: | ---: | ---: |
| Ismétlődő raw | 13619582 | 13631310 | 1,00× / −0,09% | — | — |
| Ismétlődő gzip 1 | 13619582 | 1297512 | 10,50× / 90,47% | 253 / 362 | 63 / 48 |
| Ismétlődő Brotli 4 | 13619582 | 960745 | 14,18× / 92,95% | 121 / 268 | 125 / 47 |
| Ismétlődő Zstd 1 | 13619582 | 926845 | 14,69× / 93,19% | 236 / 230 | 48 / 94 |
| Ismétlődő Zstd 3 | 13619582 | 1029594 | 13,23× / 92,44% | 188 / 308 | 63 / 63 |
| Diverz raw | 14336129 | 14348473 | 1,00× / −0,09% | — | — |
| Diverz gzip 1 | 14336129 | 2288747 | 6,26× / 84,04% | 180 / 453 | 78 / 31 |
| Diverz Brotli 4 | 14336129 | 1860823 | 7,70× / 87,02% | 94 / 458 | 156 / 46 |
| Diverz Zstd 1 | 14336129 | 1944325 | 7,37× / 86,44% | 254 / 285 | 78 / 78 |
| Diverz Zstd 3 | 14336129 | 1990446 | 7,20× / 86,12% | 176 / 308 | 95 / 47 |

| 100k, kivonat | Teljes olvasás első / warm ms | Egy rekord p50/p95/p99 ms | 100 rekord p50/p95/p99 ms | Kódolt payload bájt / visszaadott nyers bájt, p50, pont / ablak |
| --- | ---: | ---: | ---: | ---: |
| Ismétlődő raw 64 KiB | 21,10 / 22,90 | 0,145 / 0,262 / 0,424 | 0,175 / 0,338 / 0,641 | 481,22 / 4,80 |
| Ismétlődő Zstd 1 64 KiB | 77,96 / 59,87 | 0,202 / 0,367 / 0,797 | 0,304 / 0,652 / 5,093 | 32,34 / 0,32 |
| Ismétlődő Zstd 1 256 KiB | 41,87 / 35,71 | 0,594 / 1,042 / 3,328 | 0,586 / 0,813 / 3,222 | 124,78 / 1,24 |
| Ismétlődő Zstd 1 1 MiB | 45,06 / 33,03 | 2,468 / 6,147 / 9,964 | 2,429 / 5,466 / 9,319 | 490,91 / 4,90 |
| Diverz Zstd 1 64 KiB | 61,01 / 52,18 | 0,187 / 0,275 / 0,498 | 0,220 / 0,469 / 2,285 | 61,52 / 0,62 |
| Diverz Brotli 4 64 KiB | 51,24 / 46,90 | 0,199 / 0,316 / 0,668 | 0,262 / 0,590 / 0,732 | 58,92 / 0,59 |
| Ismétlődő SQLite | 0,18 első pont / 331,82 teljes cursor | 0,017 / 0,036 / 0,074 | 0,122 / 0,215 / 0,328 | Lap-I/O UNVERIFIED |
| Diverz SQLite | 0,24 első pont / 328,38 teljes cursor | 0,020 / 0,032 / 0,046 | 0,123 / 0,242 / 0,401 | Lap-I/O UNVERIFIED |

64 KiB-nál egy ismétlődő record szokásos dekódolt blokkja kb. 480×-nyi, miközben a ténylegesen beolvasott kódolt payload jóval kisebb; a kisebb mint 1× ablakérték ezért értelmezhető. Zstd 1 ismétlődő 64/256 KiB/1/4 MiB méretek 926845 / 885608 / 869836 / 866928 bájt; diverzben 1944325 / 1928182 / 1929721 / 1930875. A 4 MiB-ra nem futott random lookup. Ismétlődő 64 KiB teljes chunk write + flush raw 32,5 ms, Zstd 1 5,1 ms. Ez egymenetes tempfájl-írás, a konténer logikai írásarány 1,001× és 0,068×; tartós append és controller-level erősítés külön próba.

100k ismétlődő/diverz SQLite 19,49/20,28 MB főfájl, ebből 1,69 MB ts index mindkettőnél. SHM 65 536 bájt, checkpoint előtt 22,92/23,69 MB WAL. Batch-írás 526/544 ms wall és 562/563 ms CPU, egy append 18,1/18,2 ms, checkpoint 98/97 ms. A teljes cursor a JSONL bytes összevetését is tartalmazta. Az egyszeri írás+checkpoint megfigyelt méretekből számított logikai alsó korlát 3,11×/3,07×. DELETE után a főfájl maradt, a freelist 2365/2459 lap. VACUUM + truncating checkpoint után 9,70/10,10 MB főfájl, 9,80/10,18 MB névleges fájlméret-csökkenés. VACUUM 130–132 ms, kizárólag kis fixture-en. WAL olvasói snapshot és single-writer konkurencia, checkpoint starvation, auto_vacuum mód és incremental vacuum, memóriakorlát/crash recovery külön mérendő. Teljes VACUUM esetén akár az eredeti méret kétszerese lehet a szükséges szabad hely. Alacsony kapacitásnál előbb ellenőrzött lezárt partíciók cleanupja vagy opcionális ingest pause. [SQLite VACUUM](https://www.sqlite.org/lang_vacuum.html) · [SQLite PRAGMA](https://www.sqlite.org/pragma.html)

## Hozzáférési döntés és Pareto-összevetés

- **Gyakori pont- és időlekérdezés:** az indexelt SQLite áll jobban latency alapján; tárolási overhead és WAL miatt rövid aktív ablak vizsgálandó. Egyszerűbb alternatíva bounded, napi JSONL szegmens és kis index. Kritikus Engine store jelenlegi formátumával külön marad.
- **Ritkábban olvasott, ismétlődő történet:** 64 KiB Zstd 1 kis tárolt hely, 256 KiB jobb teljes read és enyhe helynyereség, pontlatenciája nagyobb. Gzip 1 vagy .NET Brotli beépített jelölt, .NET-perfparitás UNVERIFIED. Zstd 3 bizonyos helyzetben gyorsabban visszaolvasható, de ebben a fixture-ben nagyobb és lassabban tömöríthető. Magasabb szint/dictionary nyitott.
- **Diverz, export, ritka teljes olvasás:** Brotli 4 kisebb azonos 64 KiB mellett (1,86 vs 1,94 MB), a pilotban nagyobb CPU áron. Nagyobb Zstd blokk közel azonos méretű. Kis különbségnél egy codec kisebb kompatibilitási és tesztelési terhet jelenthet.
- **Numerikus, topológiai, szimbolikus és epizodikus:** a kismintás Zstd 1/Brotli 4 térnyereséget mutat. Idő-/oszlopszűréshez Parquet vagy delta/dictionary külön kapu; a tudás tárolása query és provenance alapján mérhető. **Magas entrópia és csomagolt modellek:** raw/pass-through az első jelölt. Modellkvantálás külön.
- **K baseline:** egy helyi strukturált store vagy időpartíciós JSONL; második lépcsőben legfeljebb egy codec zárt szegmensekre egy közös olvasóval. HOT–WARM–COLD csak mérhető méret/query/megőrzési előny esetén. COLD bizonyíték továbbra is védett lehet. LZ4/HC, XZ, magas Zstd, dictionary, CBOR/MessagePack/Protobuf, bit packing/RLE/Parquet, incremental vacuum és valódi cold/Windows–Linux offline teszt **OPEN/UNVERIFIED**. Az integritás, Engine-izoláció, licenc és resource budget kizáró feltétel; az eredményekhez nincs önkényes összpontszám.

## Növekedés és 5 GB példa

A mért szintetikus DNS-recordok 130–148 B, 100k átlaga 136,20 és 143,36 B. A számítás kerekített **140 B/eventtel** a tartósan eltárolt eseményekre épül. A többi 1000-es minta átlagos és min–max sorai: hálózati esemény 115,91 B (111–120), numerikus 107,24 (103–110), topology snapshot 350,01 (343–352), delta 119,88 (115–121), strukturált szöveg 134,77 (130–136), epizód 184,25 (179–187), szimbolikus tény 186,19 (181–188). A valódi AI-format és hosszú távú adatkeletkezés **UNVERIFIED**.

| Feltételezett tárolt esemény / nap | Példa | MB/nap | GB 7 / 30 / 90 / 180 / 365 nap | 5 GB-ig nap 1× / 4× / 8× / 12× |
| ---: | --- | ---: | --- | --- |
| 10 000 | Kis otthoni | 1,4 | 0,010 / 0,042 / 0,126 / 0,252 / 0,511 | 3571 / 14286 / 28571 / 42857 |
| 50 000 | Aktívabb otthoni | 7 | 0,049 / 0,21 / 0,63 / 1,26 / 2,56 | 714 / 2857 / 5714 / 8571 |
| 100 000 | Több eszköz | 14 | 0,098 / 0,42 / 1,26 / 2,52 / 5,11 | 357 / 1429 / 2857 / 4286 |
| 500 000 | Részletes diagnosztika | 70 | 0,49 / 2,10 / 6,30 / 12,60 / 25,55 | 71,4 / 285,7 / 571,4 / 857,1 |
| 1 000 000 | Intenzív, opcionális hosszú távú | 140 | 0,98 / 4,20 / 12,60 / 25,20 / 51,10 | 35,7 / 142,9 / 285,7 / 428,6 |

A tömörített GB a nyers érték az effektív (indexszel együtt értett) aránnyal osztva. DB esetén a pilot 1,41–1,43× állandó főfájlt és kb. 1,65–1,69× csúcsnyi DB/WAL/SHM-et mért a batch ablakban. Durva érzékenységként 1,43× DB és 0,5 GB elkülönített tartalék mellett 100k/napnál kb. 225 nap, 1M-nél 22,5 nap fér 5 GB névleges keretbe. A scratch és Engine reserve külön ellenőrzendő. Képlet: steady-state bytes = min(keret, napi tárolt rekord × effektív B/rekord × retention nap) + kereten kívüli védett adat/modell + átmeneti tartalék. Például 90 nap, 1M/nap és 4× mellett 3,15 GB opcionális steady-state.

1M/nap, 4× esetén egy teljes lezárt nap kb. 35 MB tartalom. Hét nap lejáratával kb. 245 MB, metaadat és nyitott handle szerint, felszabadítható. A szegmens-release ideje helyi metadata- és handle-próbával mérendő. SQLite DELETE a pilotban 0 azonnali főfájl-nyereség, az 50%-os DELETE és VACUUM kb. 9,8–10,2 MB 130 ms körüli fixture-művelet. Időablak a régi ritka incidenst elvesztheti; méretkvóta burstnél rövidíti az előzményt. Pin és aggregátum csökkentheti a veszteséget, a pontos eseménysorrend és jövőbeli feature-ek egy része elveszhet.

Tudás/epizód példák, külön feltételezéssel: 1000 szintetikus epizód/nap × 184 B kb. 67 MB/év nyers; 10 000/nap kb. 672 MB/év, index és embedding nélkül. Százezer szimbolikus fixture 186 B átlaggal kb. 18,6 MB logikai egyszeri állapot, a provenance és verziók külön növekednek. Modellméret nem nő szükségszerűen egy tanítási eseménytől. Ha egy adott checkpoint 500 MB és három változatot tartunk, 1,5 GB a checkpoint-készlet, külön az aktív file, tanítási minták és STT/TTS csomagok költségétől. A méret és verziószám szemléltető paraméter.

## Adaptív retention és tartós tudás

**E** Kötelező security/evidence és audit szerződés, aktív modell, kritikus adatok, explicit pin/hold, privacy és tulajdonoskorlát felülírhatatlan. Eredeti bizonyíték időszerűsége és integritása külön ellenőrizendő. **K** Baseline legyen érthető szabálylista: kategória → védettség/kijelölés → érvényesség → idő/kvóta → ismétlődés és újra előállíthatóság → dokumentált ritkaság, biztonsági jelentőség, információs érték, megbízhatóság és hozzáférés. A várható downstream hatás és tanulási haszon jövőbeli mérést igényel. Modell által adott score csak opcionális jelölt rangsora, megvitatott indokkal és auditálható döntéssel. A FIFO az időablak egyik összehasonlítási alapja.

Nyers megfigyelés → validált/forrásjelölt adat → órás/napi domain- és eszközaggregátum/jellemző → ellenőrzött minta → tartós szimbolikus tény, epizód vagy modellverzió. A ritka esemény, ellentmondás és regressziós minta külön megőrzési útvonalat igényel. Aggregátumnál őrizd a sémát, időtartományt, forrást, szűrést, coverage-et és bizonytalanságot. Egyszerű count vagy tanult paraméter nem nyers auditbizonyíték. Fontos különbség a törölt nyers adat és a modellből eltávolított információ. Modell/checkpoint, tudásnapló, forrásprovenance és ellenpélda együtt teszi lehetővé a drift, téves tanulás, poisoning és catastrophic forgetting utólagos vizsgálatát és a hibás tudás visszavonását.

**K Reprodukálható mérés:** azonos forrásverzió és címkék, seed, időablak, snapshot és eltolódás, eszközcsoport szerint diszjunkt train/test. Ugyanazon lekérdezés és replay összevetése teljes nyers kontroll, idő-, méret-, aggregációs, mintavételi, szabályos és tanult relevancia, valamint hibrid retention mellett. Külön ritka esemény holdout, drift/poisoned-label fixture és hibás tudás rollback. Bájt/CPU/I/O/latency (cold/warm) mellett retrieval recall@k és időintervallum pontosság, FP/FN, ritka esemény recall, anomaly precision/recall, téves riasztás/eszköznap, kalibráció, szükséges nyers hozzáférés, model/checkpoint visszaállítás. A minőségi küszöb később elfogadandó. Lossless codec mellett azonos rekonstruált bájtokkal vizsgálható a hozzáférési költség; a veszteséges eljárás hatása külön mérendő. AiSeNa AI-pontosság vagy termék-SLA innen nem származik.

## Háttérkarbantartás és biztonság

Alacsony prioritású, megszakítható worker az opcionális store tulajdonjogával. **K** Időablak és high/low disk threshold együtt, magas Engine/AI/I/O terhelés esetén szünettel; user-trigger előnézettel. Korlátos pool/queue és batch, limit CPU/RAM/I/O/bytes, explicit disk reserve, durable monotonic progress marker, egyidejű writer/cleanup kizárása. Csak lezárt szegmensre írás új temp néven, majd round-trip/checksum, flush, manifest atomikus commit, régi szegmens elengedése a reader lease után. Megszakadt munka idempotensen folytatható; compaction helyigénye a régi+új szegmens és scratch összege. Külön szabad bájt kimutatás fizikai felszabaduláskor. Automatikus adatkarbantartás OFF mellett opcionális collect pause, számlált drop, Health jelzés és kapacitás után bounded folytatás. Kötelező audit-eseményhez degradáció vagy védett művelet megállítása az elfogadott audit-szerződés szerint. A DNS hot path nem vár történeti keresésre, kódolásra és háttérkarbantartásra.

A formátum legyen verziózott és előre korlátozza az input, kimenet, memória, CPU és index rekordok méretét. Visszaolvasás előtt header, codec/dictionary ID és scope ellenőrzés, várt dekódolt méret és blokkonkénti hash; hibás/hiányos/overflow blokk elkülönítés és pontos diagnosztikai hiba. Nem hiteles forrásnál a checksum mellett hitelesség (MAC/aláírt manifest vagy AEAD) és ellenőrzött provenance kell; a Windows/Linux restore út is ezt követi. Opcionális history, bizonyíték és titok elkülönített hozzáférésű domain. Titkos és külső input közös tömörítése méretszivárgást okozhat; az ilyen tartalom külön kontextusban vagy tömörítés nélkül marad. Dedup equality/oracle kockázat miatt csak azonos hozzáférési és privacy scope-ban, feloldható referencia- és törlési szabállyal. Aktiválás előtt az ismeretlen dictionary, csonkolt blokk, integritásjelzés, decompression budget, crash replay, disk-full, zárolt reader és restore külön kapu.

## Nyitott döntések

**OPEN** Host/termékbeli encoder és adatbázis, cold és allocation mérés, tényleges retention alapérték és elfogadott kvóta, jövőbeli adatkeletkezés, AI-haszon, compaction és serializer költség, offline restore. **UNVERIFIED** production skálázhatóság, hosszú távú tudásnövekedés és vegyes Engine + AI + renderer erőforrás. A végleges technológia külön felhasználói döntés.
