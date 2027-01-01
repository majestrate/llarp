# Wie LLARP funktioniert

> *Hinweis: Diese Dokumentation wurde automatisch mit Google Gemini Neon Extra übersetzt.*

LLARP ist ein Layer-3-Onion-Routing-Netzwerk. Clients und Relays sprechen ein UDP-Drahtprotokoll, bauen mehrstufige Pfade auf und transportieren IP-Pakete innerhalb dieser Pfade.

## Rollen

* Ein **Client** führt `llarpd` im Standardmodus aus. Er veröffentlicht eine `.loki`-Adresse, sucht andere Clients sowie Exits und sendet Verkehr über Pfade.
* Ein **Relay** führt `llarpd -r` aus. Relays bilden die öffentliche Menge an Hops, nehmen an der DHT teil und leiten Pfadverkehr weiter. Ein Relay wird über `<zbase32-identity>.snode` adressiert.

Das Netzwerk ist stake-frei: Relays benötigen weder eine Blockchain-Einlage noch eine Service-Node-Registrierung.

## Pfade und Datenverkehr

Ein Client unterhält mehrere Pfade. Jeder Pfad ist eine Abfolge von Relays. Pakete werden so verpackt, dass jeder Hop nur den vorherigen und den nächsten Hop sehen kann.

Über Pfade laufen:

* DHT-Abfragen für Relay-Kontakte und `.loki`-Einführungen
* Sitzungsverkehr zu einem anderen `.loki`-Client
* Verkehr zu einem `.snode`-Relay
* Exit-Verkehr, sofern der Client einen oder mehrere `exit-node`-Werte konfiguriert hat

Standardmäßig sendet ein Client keinen Clearnet-Verkehr über einen Exit. Exit-Anbieter werden vom Benutzer selbst gewählt. Siehe [ideal-ux.md](ideal-ux.md) und [exit-setup.md](exit-setup.md).

## Namen und DNS

Anwendungen nutzen LLARP über ein TUN-Interface und einen lokalen DNS-Resolver. `.loki`- und `.snode`-Namen werden lokal beantwortet und auf Adressen im Tunnel abgebildet. Andere Namen werden an den konfigurierten Upstream-Resolver weitergeleitet.

Siehe [dns-overview.md](dns-overview.md).

## Was dieses Dokument nicht abdeckt

Zensurumgehung ist derzeit keine Protokollfunktion. Kurze `.loki`-Namen können geparst werden, aber der DHT-Namenssuch-Handler liefert derzeit eine leere Zuordnung zurück, sodass sie nicht als funktionierendes öffentliches Namenssystem betrachtet werden sollten.
