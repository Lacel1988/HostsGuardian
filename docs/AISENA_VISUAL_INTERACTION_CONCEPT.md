# AiSeNa – Visual and Interaction Concept

Megőrzött tervezési szándék, 2026-12-05; nem megvalósított GUI, végleges állapotgép vagy technológiaválasztás. A [termékvízió](PRODUCT_VISION.md) vizuális/interakciós párja; a konkrét ütemezést a [roadmap](ROADMAP.md) határozza meg.

## Önálló vizuális termékérték

A grafikai minőség és interakció nem másodlagos dekoráció. A modern, igényes, egységes felület vonzza a tekintetet és ösztönözze a használatot, olvasható és érthető maradjon, ne terhelje túl a felhasználót. A látvány nem áldozhatja fel a feladat elvégzését vagy az akadálymentes használatot.

Belépés után AiSeNa folyamatosan jelen legyen: absztrakt, nem humanoid geoid/buborék, anyagszerűtlen, organikus/procedurális megjelenéssel, finom vibrációval, állapotfüggő pulzálással, smooth animációval, glass effecttel, visszafogott fény- és színjelzésekkel. Hangra, szövegre és rendszereseményekre reagáljon. Az animáció információt hordozzon, ne puszta látványelem legyen. A központi szerep ne takarja el az aktuálisan használt funkciót.

Későbbi állapotjelöltek: nyugalmi működés, figyelés, hangbevitel, elemzés, válaszadás, rendszeresemény, bizonytalanság, felhasználói döntésre várás, korlátozott/elutasított művelet. Ezek nem végleges állapotgépek. A hangbevitel és bizonytalanság érthető visszajelzést kapjon; ne sugalljon elemzési/védelmi bizonyosságot indokolatlan animációval.

## Egységes vertikális funkciórendszer

Dashboard, Devices, Topology, Security, DNS/Policy, Monitoring & Diagnostics, Activity/elemzések és Settings egységes vertikális gomb-/fülnavigációban érhető el. A felhasználó kérésére AiSeNa az engedélyezett nézeteket nyithatja és válthatja. Például „Mutasd meg az otthoni hálózat topológiáját”: értelmezés, Topology megnyitása, hozzáférhető adatok bemutatása, releváns elemek kiemelése/magyarázata, AiSeNa folyamatos elérhetőségével. A nézetváltás egységes vizuális nyelvet és stabil kontextust tartson meg.

Navigáció, adatolvasás és policy-művelet kezdeményezése külön képesség/jogosultság. A nézet megnyitása nem ad végrehajtási hozzáférést. Az Engine [biztonsági határa](PRODUCT_VISION.md) minden interakciós módban kötelező.

## Három egyenrangúan használható interakciós mód

Hagyományos kattintás/navigáció, szöveges kérdés/utasítás és hangalapú kérdés/utasítás egészítse ki egymást. A hang ne csak diktálás legyen: a funkciók természetes nyelvű elérése, eredmények értelmezése és a megfelelő nézet megnyitása a cél. Kezdeti nyelvek magyar és angol, további nyelvek később vizsgálhatók. Felismerési pontosság, késleltetés, hardver- és költségigény mérendő. Érthetően jelezze a félreértést, a hiányzó adatot és a képességhatárt; ne találjon ki teljesített műveletet.

## Későbbi, valóban különböző vizuális alternatívák

| Irány | Összehasonlítandó működés |
| --- | --- |
| A – Központi AiSeNa | AiSeNa köré szervezett funkciópanelek, központi jelenlét és munkaterület aránya. |
| B – Állandó AiSeNa-régió | Vertikális navigáció, dinamikus fő munkaterület, folyamatosan látható AiSeNa. |
| C – Adaptív fókusz | Az aktuális funkció és AiSeNa vizuális dominanciája a feladathoz igazodik. |

Későbbi elfogadáshoz legalább három ténylegesen különböző, összevethető grafikai mockup vagy működő interakciós prototípus kell; szöveges felsorolás nem helyettesíti. A felhasználó választja ki a végleges koncepciót. Desktop-first; a minden méretre kiterjedő reszponzivitás nem előzheti meg automatikusan az egységes élményt. A klasszikus WPF opcionális megőrzése vizsgálandó. WPF, Avalonia/Skia és webes/GPU vizualizáció későbbi technológiai összevetés, egyik sem elfogadott választás.

P4/A-I-ben nem készül új GUI-keretrendszer, mockup vagy vizuális újraírás. A [topológiai követelmények](TOPOLOGY_VISUALIZATION_CONCEPT.md), a [mért háttérképességek](P4A-NETWORK-GRAPH-SCALABILITY-REPORT.md) és a [korlátok](KNOWN_LIMITATIONS.md) legyenek a későbbi vizuális elfogadás bemenetei. Az egyhardveres cél sem kíván automatikusan köztes Linux Monitor-újraírást.
