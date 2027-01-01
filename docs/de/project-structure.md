# LLARP-Projektstruktur

> *Hinweis: Diese Dokumentation wurde automatisch mit Google Gemini Neon Extra übersetzt.*

Dies ist eine Übersicht der aktuellen Codestruktur.

## Oberste Ebene

* `/daemon`: `llarpd`-Ausführungsdatei
* `/include`: öffentliche und halbinterne Header (`llarp.hpp`)
* `/llarp`: Kernbibliothek für Protokoll und Plattform
* `/crypto`: NTRU- / libntrup-Quellen für die Kryptografie-Bibliothek
* `/jni`: Android-JNI-Anbindungen
* `/test`: Unit-Tests und Catch2-Submodul
* `/cmake`: CMake-Module
* `/docs`: Benutzer- und Entwicklerdokumentation
* `/external`: eingebundene Submodule
* `/contrib`: Paketierung, Bootstrap, DNS und Hilfsskripte

## LLARP-Programm `(/daemon)`

* `main.cpp`: Einstiegspunkt von `llarpd`, CLI-Flags, Konfigurationserzeugung

## Öffentliche LLARP-Header `(/include)`

* `llarp.hpp`: halbinterner C++-Header für LLARP-Programme

## LLARP-Kernbibliothek `(/llarp)`

* `/llarp`: übrige Übersetzungseinheiten wie context, nodedb und bootstrap
* `/llarp/android`: Kompatibilitätsschichten für Android
* `/llarp/config`: Konfigurationsstrukturen, Erzeugung, Parsing und Validierung
* `/llarp/consensus`: Netzwerkkonsens und Inter-Relay-Tests
* `/llarp/constants`: Compile-Zeit-Konstanten und Standardpfade
* `/llarp/crypto`: Kryptografie-Schnittstelle und -Implementierung
* `/llarp/dht`: DHT-Nachrichtenstrukturen, Parsing, Validierung und Handler
* `/llarp/dns`: DNS-Wire-Parser, Resolver, Server, Rewriter, Interceptor
* `/llarp/encoding`: Bencode und zugehörige Kodierungshilfen
* `/llarp/ev`: Event-Loop-Schnittstellen und -Implementierungen
* `/llarp/exit`: Exit-Node-Sitzungs-Backend bei `[network] exit=true` auf einem Client
* `/llarp/handlers`: Paket-Endpoint-Frontends (`tun`, `exit` für `.snode` und `null`)
* `/llarp/iwp`: UDP-Drahtprotokoll zwischen LLARP-Knoten
* `/llarp/layers`: Layer-Stubs für das laufende Refactoring
* `/llarp/link`: Link-Layer-Kommunikation von Knoten zu Knoten
* `/llarp/linux`: Linux-spezifische Helfer inkl. sd-bus-DNS-Integration
* `/llarp/messages`: Parsing und Verarbeitung von Link-Layer-Nachrichten
* `/llarp/net`: Helfer für IP-Adressen, IP-Bereiche und sockaddr
* `/llarp/path`: Onion-Routing-Pfadlogik für Clients und Relays
* `/llarp/router`: Router-Laufzeitobjekte
* `/llarp/routing`: Onion-geroutete Nachrichten über Pfade
* `/llarp/runtime`: Coroutine-Actor- und Task-Helfer
* `/llarp/serialize`: Hilfsfunktionen zur Nachrichtenserialisierung
* `/llarp/service`: `.loki`-Endpoint-Backend
* `/llarp/util`: Hilfsfunktionen
* `/llarp/vpn`: Tunnel-Implementierung für jede angebundene Plattform

## Komponentenbeziehungen

### `/llarp/service` / `/llarp/handlers` / `/llarp/exit`

Verkehr über LLARP besitzt ein Frontend und ein Backend.

Das Backend sendet und empfängt Daten innerhalb von LLARP in internen Formaten über Pfade. Es kümmert sich um Flusssteuerung, Lookups, Timeouts, Handover und den LLARP-Sitzungszustand.

Das Frontend übersetzt IP-Pakete vom Betriebssystem für das Backend und schreibt Nutzdaten vom Backend wieder als IP-Pakete an das Betriebssystem.

Client-Verkehr nutzt das `.loki`-Backend in `/llarp/service` zusammen mit dem `tun`-Frontend. Relay-`.snode`-Verkehr nutzt das `handlers/exit`-Frontend. Der Betrieb als Internet-Exit nutzt `/llarp/exit`.

Zusätzlich gibt es ein `null`-Frontend, das nichts tut.

### `/llarp/ev` / `/llarp/net` / `/llarp/vpn`

Enthalten den Großteil der OS- und plattformspezifischen Bestandteile. `MakeNativePlatform` bindet derzeit Linux, Android und Apple an. FreeBSD besitzt keine VPN-Plattform. Windows-Tunnel-Header sind vorhanden, werden jedoch nicht ausgewählt.

### `/llarp/link` / `/llarp/iwp`

Logik für Knoten-zu-Knoten-Verkehr und das UDP-Drahtprotokoll.

## Eingebundene Bibliotheken `(/external)`

Aktuelle Submodule:

* `CLI11`
* `fmt`
* `spdlog`

`test/Catch2` ist ein separates Test-Submodul.

## Contrib `(/contrib)`

* `/contrib/format.sh`: clang-format-23-Hilfsskript; führt auch swiftformat aus, wenn installiert
* `/contrib/NetworkManager`: dnsmasq-Snippet für `.loki` / `.snode`
* `/contrib/apparmor`: AppArmor-Profil für `llarpd`
* `/contrib/systemd`: Beispiel `llarp.service`
* `/contrib/systemd-resolved`: Polkit- und resolved-Drop-in-Dateien
* `/contrib/lokinet-resolvconf`: resolvconf-Hilfsskript
* `/contrib/bootstrap`: signierte Bootstrap-Dateien und Listen-Generator
* `/contrib/configs`: Beispiel-INI-Snippets
* `/contrib/docker`: Container-Entrypoint und Beispielkonfiguration
* `/contrib/ci`: ältere CI-Hilfsskripte
* `/contrib/cross` und `/contrib/cross.sh`: Cross-Compile-Helfer
* `/contrib/android.sh` und `/contrib/android-configure.sh`
* `/contrib/py`: Python-Helfer, einschließlich keygen
