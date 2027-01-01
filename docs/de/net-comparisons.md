# Wie unterscheidet sich LLARP von ...

> *Hinweis: Diese Dokumentation wurde automatisch mit Google Gemini Neon Extra übersetzt.*

## Tor Browser

Der Tor Browser ist ein gehärteter Firefox-Webbrowser, der ausschließlich zum Surfen auf http(s)-Seiten über Tor gedacht ist. Er ist als vollständiger, eigenständiger Browser konzipiert, den man öffnet und nutzt, um anonym im Web (nicht im gesamten Internet) zu surfen.
LLARP stellt derzeit keinen Webbrowser bereit, da dies keineswegs eine kleine Aufgabe ist – und eine noch weitaus größere, wenn sie sicher, robust und datenschutzfreundlich umgesetzt werden soll. Beiträge aus der Community sind willkommen.

## Tor / Onion Services

Während der Tor Browser das bekannteste Endbenutzerprodukt des Tor-Projekts ist, bildet Tor selbst den eigentlichen Kern. Tor ermöglicht es, TCP-Verbindungen eines Initiators und bei Verwendung einer `.onion`-Adresse optional auch des Empfängers zu anonymisieren. LLARP bietet einen ähnlichen Funktionsumfang, kann jedoch alles transportieren, was sich in einem IP-Paket kapseln lässt (derzeit nur Unicast-Verkehr).

Die Benutzererfahrung von LLARP unterscheidet sich stark von Tor. Standardmäßig stellen wir keine Exit-Konnektivität bereit. Da sich das Bedrohungsmodell jedes Nutzers stark in Umfang und Tiefe unterscheidet, gibt es keine Universallösung für Exits. Derzeit erhalten Benutzer ihre Exit-Node-Informationen out-of-band. Zukünftig möchten wir eine dezentrale, netzwerkweite Service-Erkennung hinzufügen, die nicht nur auf Exit-Anbieter beschränkt ist, diese ist jedoch noch nicht implementiert. Wir glauben, dass durch Zurückhaltung bei den Anforderungen an Exit-Nodes eine weitaus vielfältigere Landschaft von Exits entstehen kann. Neben vollständig offenen, uneingeschränkten Exits hat es auch seinen Nutzen, „spezialisierte“ Exit-Anbieter zuzulassen, die starke Filterung oder Geoblocking zur Erfüllung formaler Compliance-Vorgaben einsetzen.

Darüber hinaus ermutigt LLARP zur manuellen Auswahl und Fixierung von Edge-Verbindungen entsprechend dem eigenen Bedrohungsmodell.

## I2P

Anwendungen in die Netzwerkschicht von I2P zu integrieren, ist mühsam und bremst die breite Akzeptanz stark aus.
LLARP verfolgt den umgekehrten Ansatz: Die Integration von Anwendungen in LLARP soll keinerlei eigene Shims oder Code-Änderungen erfordern.

## DVPNs / Kommerzielle VPN-Proxys

Ein-Hop-VPNs können deine echte IP-Adresse und den gesamten getunnelten Verkehr sehen. Sie können deine Daten an Behörden weitergeben, selbst wenn sie behaupten, keine Logs zu führen.

LLARP kann immer nur 1 dieser 2 Dinge sehen, aber NIEMALS beide:

* Verschlüsselte Daten von deiner echten IP zum ersten Hop eines LLARP-Routers, die an einen weiteren LLARP-Router weitergeleitet werden.
* Ein LLARP-Exit sieht Verkehr von einer `.loki`-Adresse, hat jedoch keine Ahnung, welche echte IP dahintersteckt.

Kommerzielle Ein-Hop-VPN-Tunnel sind per **Richtlinie** logfrei. Du musst ihnen einfach glauben.

LLARP ist per **Design** logfrei – es hat diesbezüglich keine Wahl, da die Technologie entsprechende Protokollierung massiv erschwert.

Jeder LLARP-Client kann auf Wunsch als Exit dienen und benötigt dafür keine Service-Node-Stakes. Zahlungs- und Orchestrierungswerkzeuge für Exits sind nicht implementiert; Clients wählen Exits out-of-band.
