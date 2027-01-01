# Exit-Einrichtung

> *Hinweis: Diese Dokumentation wurde automatisch mit Google Gemini Neon Extra übersetzt.*

Ein Exit ist ein Client. Erzeuge eine Client-Konfiguration mit `llarpd -g` und starte `llarpd` ohne `-r`. Optionen wie `exit`, `keyfile`, `reachable`, `paths` und `exit-node` gelten nur für Clients; eine Relay-Konfiguration ignoriert sie.

Um LLARP als Exit zu konfigurieren, füge einen Abschnitt wie diesen in `llarpd.ini` hinzu:

    [router]
    min-connections=8
    max-connections=16

    [network]
    exit=true
    keyfile=/var/lib/llarpd/exit.private
    reachable=1
    ifaddr=10.0.0.1/16
    hops=2
    paths=8

`hops` muss zwischen 1 und 8 liegen (Standard: 4). `paths` muss zwischen 3 und 8 liegen (Standard: 6). `reachable` ist standardmäßig `true`.

Nach dem Laden der Konfiguration wechselt `llarpd` in das Datenverzeichnis, sodass ein relativer `keyfile`-Pfad relativ zu diesem Verzeichnis aufgelöst wird. Ein absoluter Pfad wird unverändert verwendet. Das Datenverzeichnis selbst muss bereits existieren.

Sobald der Daemon läuft, aktiviere IP-Forwarding und NAT als root. Ersetze `eth0` durch das Interface für den Internetzugang und passe das Präfix an `ifaddr` an:

    # echo 1 > /proc/sys/net/ipv4/ip_forward
    # iptables -t nat -A POSTROUTING -s 10.0.0.0/16 -o eth0 -j MASQUERADE

Clients nutzen den Exit, indem sie `[network] exit-node=` auf die vollständige zbase32-`.loki`-Adresse des Exits setzen. Siehe [ideal-ux.md](ideal-ux.md).
