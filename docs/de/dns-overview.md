# DNS in LLARP

> *Hinweis: Diese Dokumentation wurde automatisch mit Google Gemini Neon Extra übersetzt.*

LLARP verwendet DNS als primäre Schnittstelle zum Auflösen, Zuordnen und Abfragen von Ressourcen innerhalb des LLARP-Netzwerks.
Dies geschah nicht, weil DNS ein *gutes* Protokoll wäre, sondern weil fast jede relevante Benutzeranwendung auf jeder Plattform DNS spricht.
Die Verwendung von DNS in LLARP ermöglicht eine einfache Einrichtung mit dem bestehenden Satz an Standardprotokollen.

LLARP stellt 2 interne TLDs bereit: `.loki` und `.snode`.

Unter Linux bindet der Daemon DNS standardmäßig an `127.3.2.1:53`. Builds mit systemd-Unterstützung binden zusätzlich `127.0.0.1:0`. Auf anderen Plattformen ist `127.0.0.1:53` der Standard. Dies lässt sich über `[dns] bind=` überschreiben.

## .snode

Die TLD `.snode` adressiert einen LLARP-Router als `<zbase32-kodierter öffentlicher ed25519-Identitätsschlüssel>.snode`.
Verkehr an einen `.snode`-Namen besitzt nur dann eine authentifizierbare Quelle, wenn er von einem anderen gültigen LLARP-Router stammt.
Clients können ebenfalls Verkehr an und von Adressen senden, die auf `.snode`-Namen abgebildet sind, jedoch ist die Quelladresse auf Relay-Seite flüchtig.
In beiden Fällen schreibt der LLARP-Router bei IP-Verkehr an auf `.snode`-Namen abgebildete Adressen die Ziel-IP auf seine lokale Interface-IP um. Dadurch bleibt der Verkehr auf dem Router-Interface und verhindert die Nutzung von `.snode` als Exit.

`random.snode` wird mit einem CNAME auf ein aktuell bekanntes Relay beantwortet.

## .loki

Die TLD `.loki` adressiert anonym veröffentlichte Routen zu LLARP-Clients im Netzwerk.

`localhost.loki` verweist auf den lokalen Client.

Ist ein Exit-Mapping aktiv, beantwortet der Client-DNS auch `exit.localhost.loki`. Eine `A`-Anfrage liefert einen CNAME auf die gemappte Exit-`.loki`-Adresse sowie die lokale TUN-Adresse. Eine `CNAME`-Anfrage liefert die gemappte Exit-Adresse. Eine `TXT`-Anfrage liefert die aktuelle Exit-Zuordnung als `range=address;`-Einträge. Ist kein Exit gemappt, geben diese Anfragen NXDOMAIN zurück. Client-TUN-`AAAA`-Anfragen folgen dem unten beschriebenen IPv6-Verhalten.

Kurznamen wie `example.loki` werden geparst, aber der aktuelle DHT-`FindName`-Handler gibt eine leere Zuordnung zurück. Verwende bevorzugt die vollständige zbase32-`.loki`-Adresse.

## Welche Einträge werden bereitgestellt?

`.loki`- und `.snode`-Namen können folgende Einträge erzeugen:

* `A`-Einträge für die Adresszuordnung
* `AAAA`-Anfragen sind implementiert; der Client-TUN-Endpoint lässt IPv6-Mapping derzeit deaktiviert, während ein Exit-Endpoint IPv6 aktiviert, wenn sein konfigurierter Bereich IPv6 ist
* `MX`-Einträge, die auf den abgefragten Namen zeigen
* `CNAME`-Einträge für Hilfsnamen wie `random.snode`, `localhost.loki` und `exit.localhost.loki`
* `PTR`-Anfragen für Reverse-Lookups zugeordneter Adressen
* `TXT`-Einträge für Relay-Kontaktdaten, `exit.localhost.loki`-Exit-Zuordnungen und `netid.localhost.loki`

Subdomains einer vollständigen `.loki`-Adresse werden auf dieselbe Client-Adresse abgebildet, sodass `www.<zbase32>.loki` wie `<zbase32>.loki` aufgelöst wird.

Sowohl `.loki` als auch `.snode` können optional `SRV`-Einträge aus `[network] srv=`-Einträgen bereitstellen.
