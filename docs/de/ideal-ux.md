# Was macht LLARP eigentlich?

> *Hinweis: Diese Dokumentation wurde automatisch mit Google Gemini Neon Extra übersetzt.*

LLARP ist ein authentifiziertes Unicast-IP-Netzwerk mit Onion-Routing. Es stellt dem Benutzer einen IP-Tunnel zur Verfügung und bietet einen DNS-Resolver, der `.loki`- und `.snode`-Namen auf einen benutzerdefinierten IP-Bereich abbildet.

LLARP ermöglicht es Benutzern, beliebige IP-Bereiche zu einer `.loki`-Adresse zu tunneln, die über einen anderen LLARP-Client als Tunnel-Broker fungiert. Dies wird üblicherweise als „Exit-Node“ bezeichnet, wobei das Exit-Mapping von LLARP allgemeiner ist als ein klassischer Ein-Hop-VPN-Exit.

Der Name `.snode` bezeichnet einen Router im Netzwerk anhand seines öffentlichen ed25519-Schlüssels.

Der Name `.loki` bezeichnet einen Client, der seine Einführung anonym anhand seines öffentlichen ed25519-Schlüssels im Netzwerk veröffentlicht. Kurze `.loki`-Namen können geschrieben und abgefragt werden, aber der aktuelle DHT-Namenshandler gibt eine leere Zuordnung zurück; verwende daher die vollständige zbase32-`.loki`-Adresse.

# Wie benutze ich LLARP?

Kompiliere und starte den Daemon wie in [install.md](install.md) beschrieben. Die Standard-Konfigurationsdatei ist `llarpd.ini`.

Stelle den System-DNS-Resolver auf den von LLARP bereitgestellten Resolver ein. Achte darauf, dass der von LLARP für Nicht-LLARP-Namen verwendete Upstream-DNS-Anbieter wie gewünscht konfiguriert ist. Siehe den Abschnitt `[dns]` in `llarpd.ini`: `bind=` und `upstream=`.

Unter Linux ist die Standard-DNS-Bind-Adresse `127.3.2.1:53`. Builds mit systemd-Unterstützung binden zusätzlich `127.0.0.1:0`. Auf anderen Plattformen ist der Standard `127.0.0.1:53`.

Konfiguriere einen Exit-Anbieter, wenn du IP-Verkehr über LLARP tunneln möchtest. Dies ist standardmäßig deaktiviert. Um einen Exit zu aktivieren, öffne den Abschnitt `[network]` in `llarpd.ini` und füge eine oder mehrere `exit-node=`-Zeilen mit der vollständigen zbase32-`.loki`-Adresse des Exits hinzu. Jeder `exit-node`-Eintrag ordnet einen IP-Bereich zu (standardmäßig alle Adressen). Verkehr an eine Ziel-IP wird über einen Exit geleitet, dessen Bereich diese Adresse enthält. Passen mehrere Exits, wird einer ausgewählt und dann für dieses Ziel wiederverwendet.

Eine Flow-Isolation (`ip + proto/port`) ist nicht implementiert.

# Kann ich LLARP auf einem SOHO-Router betreiben?

Ja, und das ist eine sehr praktische Einsatzmöglichkeit.

Auf der LLARP-Seite:

* Lege die IP-Bereiche für `.loki` und `.snode` statisch mit `[network] ifaddr=` fest
* Lege das von LLARP genutzte Netzwerk-Interface mit `[network] ifname=` fest
* Binde den DNS-Socket mit `[dns] bind=` an eine Adresse, die der Router erreichen kann

Auf der Router-Seite:

* Leite `.loki`- und `.snode`-Anfragen an den LLARP-DNS-Resolver weiter
* Nutze DHCP, um den Router als LAN-DNS-Resolver bekannt zu geben
* Stelle sicher, dass die LLARP-IP-Bereiche aus dem LAN erreichbar sind
* Wenn du einen Exit nutzt, stelle sicher, dass LAN-Verkehr, der getunnelt werden soll, an das LLARP-Interface weitergeleitet wird
