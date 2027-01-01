# Que fait réellement LLARP ?

> *Remarque : Cette documentation a été traduite automatiquement à l'aide de Google Gemini Neon Extra.*

LLARP est un réseau IP unicast authentifié à routage en oignon. Il expose un tunnel IP à l'utilisateur et fournit un résolveur DNS qui associe les noms `.loki` et `.snode` à une plage IP définie par l'utilisateur.

LLARP permet aux utilisateurs de tunneler des plages IP arbitraires vers une adresse `.loki` qui agit comme courtier de tunnel via un autre client LLARP. On parle couramment de « nœud de sortie » (exit node), mais le routage de sortie de LLARP est plus générique qu'une sortie VPN classique à un seul saut.

Le nom `.snode` désigne un routeur du réseau par sa clé publique ed25519.

Le nom `.loki` désigne un client qui publie son introduction de manière anonyme sur le réseau par sa clé publique ed25519. Des noms `.loki` courts peuvent être écrits et interrogés, mais le gestionnaire de noms DHT actuel renvoie un résultat vide ; utilisez donc l'adresse `.loki` complète en zbase32.

# Comment utiliser LLARP ?

Compilez et démarrez le daemon comme décrit dans [install.md](install.md). Le fichier de configuration par défaut est `llarpd.ini`.

Configurez le résolveur DNS du système sur le résolveur fourni par LLARP. Assurez-vous que le résolveur DNS en amont utilisé par LLARP pour les noms externes est configuré comme souhaité. Consultez la section `[dns]` de `llarpd.ini` : `bind=` et `upstream=`.

Sous Linux, l'adresse d'écoute DNS par défaut est `127.3.2.1:53`. Les compilations avec prise en charge de systemd écoutent également sur `127.0.0.1:0`. Sur les autres plateformes, la valeur par défaut est `127.0.0.1:53`.

Configurez un fournisseur de sortie si vous souhaitez tunneler du trafic IP via LLARP. Cette option est désactivée par défaut. Pour activer un exit, consultez la section `[network]` de `llarpd.ini` et ajoutez une ou plusieurs lignes `exit-node=` avec l'adresse `.loki` complète en zbase32 de l'exit. Chaque entrée `exit-node` associe une plage IP, par défaut toutes les adresses. Le trafic vers une IP de destination est envoyé via un exit dont la plage contient cette adresse. Si plusieurs exits correspondent, l'un d'eux est choisi puis réutilisé pour cette destination.

L'isolation par flux (`ip + proto/port`) n'est pas implémentée.

# Puis-je exécuter LLARP sur un routeur SOHO ?

Oui, et c'est une façon très pratique de l'utiliser.

Côté LLARP :

* Définissez statiquement les plages IP pour `.loki` et `.snode` avec `[network] ifaddr=`
* Définissez l'interface réseau utilisée par LLARP avec `[network] ifname=`
* Liez le socket DNS à une adresse joignable par le routeur avec `[dns] bind=`

Côté routeur :

* Transférez les requêtes `.loki` et `.snode` vers le résolveur DNS LLARP
* Utilisez DHCP pour annoncer le routeur comme résolveur DNS du LAN
* Assurez-vous que les plages IP LLARP sont joignables depuis le LAN
* Si vous utilisez un exit, assurez-vous que le trafic LAN devant être tunnelé est transféré vers l'interface LLARP
