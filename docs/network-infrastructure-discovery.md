# Hálózati infrastruktúra és routerből származó nevek

A fejlesztési forrás a `HostsGuardian-fingerprint-v3-e2e` munkafa a `codex/fingerprint-v3-e2e` branchen. Az RC.2 Engine és WPF közös modellje a `NetworkInfrastructure.cs`. Az infrastruktúra-jel forrást, időpontot, szerepet és adott esetben lejáratot tartalmaz. A névmegfigyelés külön őrzi a router címét, a DNS TTL-t és a képernyőn használható időablakot.

## Adatút és hatókör

| Adatforrás | Feltétel | Használat |
| --- | --- | --- |
| Operációs rendszer | Aktív Ethernet- vagy Wi-Fi interfész | Átjáró, beállított IPv4/IPv6 DNS és Windows alatt a rendelkezésre álló DHCP-szervercím. Egy cím több szerepet is kaphat. |
| SSDP és DNS-SD | Helyi multicast válasz | Hirdetett router, AP, DNS vagy DHCP szerep. A leírásban szereplő típus, gyártó, modell és szolgáltatás külön forrásjellel jelenik meg. |
| UPnP eszközleírás | A válaszadó szó szerinti IP-címe és engedélyezett leírásútvonal | Korlátos HTTP-leíráslekérés, átirányítás, proxy, hitelesítőadat és vezérlőművelet nélkül. A 401/403 válasz hitelesítési igényként jelenik meg. |
| Helyi router DNS | Automatikus háttérfrissítés vagy Admin frissítés, aktív helyi IPv4 prefix és azon szereplő ismert szomszéd | Kizárólag IN PTR, rekurzió nélkül, az OS által jelzett privát átjáró 53-as portjára. A válaszadót, a tranzakciót és az autoritatív választ az adapter ellenőrzi. |

Az OS-adatok beolvasása passzív. Az Engine kétpercenként használja a meglévő, öt másodperces mDNS/SSDP ablakot, az Admin kézi frissítése ugyanazt az útvonalat használja. A PTR-frissítés percenként legfeljebb egyszer futhat, legfeljebb 16 kérdéssel, négy párhuzamos lekérdezéssel és lekérdezésenként 500 ms határidővel. Az Engine legfeljebb 64 infrastruktúra-sort ad az API-n.

A router neve friss, egyértelmű szomszédsorhoz kapcsolható. A háttérfrissítés legfeljebb percenként fut, és körbejárja a választható szomszédokat. A név társítása megszűnik cím- vagy MAC-ütközésnél, a hálózati út megváltozásakor és a megjelenítési időablak végén. A pozitív TTL legfeljebb 60 másodpercig számít aktuális névbizonyítéknak. A nulla TTL-es vagy lejárt név külön jelölt, korábbi megfigyelésként jelenhet meg a minta idejétől legfeljebb öt percig. A megfigyelés ideje és a DNS TTL külön mező. DHCP-lease adat híján a rekordhoz nem rendelünk lease-időt.

## API, elnevezés és policy

`GET /v3/infrastructure` az Admin és Observer munkamenet infrastruktúra-nézete. A meglévő `POST /v2/discovery/refresh` Admin művelet. `GET /v2/discovery` opcionális `infrastructureHostnames` megfigyeléseket ad. Régebbi kliensek a meglévő `identity.observedHostname` mezőt használhatják.

`POST /v3/device-name` az Admin verzióellenőrzött névmentése. Regisztrált eszköznél a mentett név változik. Új regisztrációhoz a felhasználó a megjelenített MAC-címhez ment nevet, és az Engine aktuális megfigyelésből újraellenőrzi a MAC-et és a konfliktusokat. A WPF a tartós policy újraolvasása után jelzi a mentést. A névhez nem kell validált binding.

A DNS policy az érkező socket tényleges forráscíméből indul. Az OS által ismert átjárók és helyi DNS-szerverek forráscíme megosztott forrásként kezelendő, mert elfedheti a mögöttes klienst. Ebben az esetben a globális policy fut. A lista frissítése a DNS-kiszolgálási útvonalon kívül történik. A routerből olvasott kliensnév és az SSDP/mDNS szerep nem ad kötést és nem befolyásolja a megosztott forrás listáját.

## Ismert korlátok

- A lekérdezésre nem válaszoló router szerepe OS- vagy hirdetési forrásból továbbra is látható. A válasz és a szerep eltérő állapot.
- TR-064, SNMPv3, OpenWrt ubus/rpcd és gyártóspecifikus hitelesített adatlekérés csak igazolt, megfelelően korlátozott olvasási jogosultsággal támogatható. A jelenlegi felület a korlátot jelzi. Nincs bevezetett router-hitelesítő tároló.
- Mesh node, managed switch, IPv6 multicast vétel, IPv6 reverse DNS és DHCP-lease lekérés külön támogatási terület. Az IPv6 OS-szerepek az elérhető interfészadatokból megjelenhetnek.
- Az Engine ütemezett profilokat értékel. Az integrált WPF Domain Block List olvasható formában mutatja az Engine ütemezéseit, az általános időzítésszerkesztés külön funkció.
- Az AiSeNa meglévő, munkamenethez kötött szolgáltatása külön képesség. A WPF determinisztikus infrastruktúra-összefoglalója az új read-only adatszerződést használja. Az új adatok nem kerülnek LLM-kérésbe.
- A változás az RC.2 policy-sémát használja. A két új API-útvonal a korábbi szervereken nem érhető el. A visszaállítás a korábbi Engine/WPF builddel lehetséges, a mentett nevek a meglévő policy-formátumban vannak.

[DNS rekordok](https://www.rfc-editor.org/rfc/rfc1035.html) · [DNS-SD](https://www.rfc-editor.org/rfc/rfc6763.html) · [UPnP Architecture](https://openconnectivity.org/developer/specifications/upnp-resources/upnp/) · [TR-064](https://www.broadband-forum.org/technical-library/) · [SNMPv3](https://www.rfc-editor.org/rfc/rfc3414) · [OpenWrt ubus](https://openwrt.org/docs/techref/ubus)

## Ellenőrzés

```powershell
dotnet build HostsGuardian.sln -c Release
dotnet run --project rc2/source/HostsGuardian.RegressionTests/HostsGuardian.RegressionTests.csproj -c Release --no-build -- --infrastructure-tests
dotnet run --project rc2/source/HostsGuardian.RegressionTests/HostsGuardian.RegressionTests.csproj -c Release --no-build
```

Az izolált HTTPS teszthez a `rc2/tests/IntegrationChecks.csproj` futtatható saját ideiglenes kimeneti könyvtárral. A WPF teszthez ugyanez a program `--wpf-fixture <privát könyvtár>` módban indítja a loopback Engine-t. A WPF `--verify-rbac <fixture.json> <kimenet>` módban valós UDP PTR-válaszból származó tesztadatot olvas vissza HTTPS-en, a felületen ment nevet, és ellenőrzi az Engine ütemezésének visszaolvasását. A fixture leállítása a saját privát könyvtárában létrehozott `stop` fájllal történik.

Élő ellenőrzés során a lefordított PTR-adapter a helyi router válaszából visszaadta a `LELALAC.home` nevet, nulla DNS TTL-lel. A futó Vivo példány monitorában a laptop címéről érkező DNS-forgalom látszott, ismeretlen DeviceId-állapottal. Az izolált policyteszt a közvetlen kliens és a megosztott forrás tényleges socketforgalmát külön vizsgálja.
