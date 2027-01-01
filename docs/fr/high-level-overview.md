# Comment fonctionne LLARP

> *Remarque : Cette documentation a été traduite automatiquement à l'aide de Google Gemini Neon Extra.*

LLARP est un réseau de routage en oignon de couche 3. Les clients et les relays utilisent un protocole filaire sur UDP, construisent des chemins multi-sauts et transportent des paquets IP à l'intérieur de ces chemins.

## Rôles

* Un **client** exécute `llarpd` dans le mode par défaut. Il publie une adresse `.loki`, recherche d'autres clients et exits, et envoie du trafic à travers des chemins.
* Un **relay** exécute `llarpd -r`. Les relays forment l'ensemble public des sauts, participent à la DHT et relayent le trafic des chemins. Un relay est adressé sous la forme `<zbase32-identity>.snode`.

Le réseau est sans stake : les relays n'ont pas besoin de verrouiller de fonds sur une blockchain ni de s'enregistrer comme service node.

## Chemins et trafic

Un client maintient plusieurs chemins. Chaque chemin est une séquence de relays. Les paquets sont encapsulés de sorte que chaque saut ne puisse voir que le saut précédent et le saut suivant.

Le trafic des chemins transporte :

* Les requêtes DHT pour les contacts de relays et les introductions `.loki`
* Le trafic de session vers un autre client `.loki`
* Le trafic vers un relay `.snode`
* Le trafic de sortie (exit), lorsque le client a configuré une ou plusieurs valeurs `exit-node`

Par défaut, un client n'envoie pas de trafic clearnet via un exit. Les fournisseurs d'exit sont choisis par l'utilisateur. Voir [ideal-ux.md](ideal-ux.md) et [exit-setup.md](exit-setup.md).

## Noms et DNS

Les applications utilisent LLARP via une interface TUN et un résolveur DNS local. Les noms `.loki` et `.snode` sont résolus localement et associés à des adresses du tunnel. Les autres noms sont transmis au résolveur en amont configuré.

Voir [dns-overview.md](dns-overview.md).

## Ce que ce document ne couvre pas

Le contournement de la censure n'est pas une fonctionnalité actuelle du protocole. Les noms `.loki` courts peuvent être analysés, mais le gestionnaire DHT de résolution de noms renvoie actuellement un mappage vide ; ils ne doivent donc pas être considérés comme un système public de nommage opérationnel.
