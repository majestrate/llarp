# DNS dans LLARP

> *Remarque : Cette documentation a été traduite automatiquement à l'aide de Google Gemini Neon Extra.*

LLARP utilise DNS comme interface principale pour résoudre, mapper et interroger les ressources au sein du réseau LLARP.
Ce choix n'a pas été fait parce que DNS serait un *bon* protocole, mais parce que presque toutes les applications utilisateur pertinentes savent parler DNS, sur toutes les plateformes.
L'utilisation du DNS dans LLARP permet une configuration minimale avec l'ensemble actuel des protocoles standards.

LLARP fournit 2 TLD internes : `.loki` et `.snode`.

Sous Linux, le daemon lie DNS à `127.3.2.1:53` par défaut. Les compilations avec support systemd lient également `127.0.0.1:0`. Sur les autres plateformes, la valeur par défaut est `127.0.0.1:53`. Remplacez cette valeur avec `[dns] bind=`.

## .snode

Le TLD `.snode` désigne un routeur LLARP sous la forme `<clé publique d'identité ed25519 encodée en zbase32>.snode`.
Le trafic destiné à un nom `.snode` ne possède une source authentifiable que s'il provient d'un autre routeur LLARP valide.
Les clients peuvent également envoyer et recevoir du trafic vers des adresses associées à des noms `.snode`, mais l'adresse source côté relay est éphémère.
Dans les deux cas, le trafic IP à destination d'adresses mappées à des noms `.snode` voit son IP de destination réécrite par le routeur LLARP vers l'IP de son interface locale. Cela conserve le trafic sur l'interface du routeur et empêche d'utiliser `.snode` comme exit.

`random.snode` renvoie un enregistrement CNAME vers un relay actuellement connu.

## .loki

Le TLD `.loki` désigne des routes publiées anonymement vers des clients LLARP sur le réseau.

`localhost.loki` fait référence au client local.

Lorsqu'un mappage de sortie est actif, le DNS du client répond aussi à `exit.localhost.loki`. Une requête `A` renvoie un CNAME vers l'adresse `.loki` de l'exit mappé et l'adresse TUN locale. Une requête `CNAME` renvoie l'adresse de l'exit mappé. Une requête `TXT` renvoie la table d'exits active sous forme d'entrées `range=address;`. Si aucun exit n'est mappé, ces requêtes renvoient NXDOMAIN. Les requêtes `AAAA` sur le TUN client suivent le comportement IPv6 ci-dessous.

Les noms courts comme `example.loki` sont analysés, mais le gestionnaire DHT `FindName` actuel renvoie un mappage vide. Privilégiez l'adresse `.loki` complète en zbase32.

## Quels enregistrements sont fournis ?

Les noms `.loki` et `.snode` peuvent synthétiser :

* Des enregistrements `A` pour le mappage d'adresses
* Les requêtes `AAAA` sont implémentées ; l'endpoint TUN client laisse actuellement le mappage IPv6 désactivé, tandis qu'un endpoint exit active IPv6 lorsque sa plage configurée est en IPv6
* Des enregistrements `MX` pointant vers le nom interrogé
* Des enregistrements `CNAME` pour les noms utilitaires tels que `random.snode`, `localhost.loki` et `exit.localhost.loki`
* Des requêtes `PTR` pour la résolution inverse des adresses mappées
* Des enregistrements `TXT` pour les données de contact de relay, les tables d'exits `exit.localhost.loki` et `netid.localhost.loki`

Les sous-domaines d'une adresse `.loki` complète pointent vers la même adresse client, donc `www.<zbase32>.loki` se résout comme `<zbase32>.loki`.

`.loki` comme `.snode` peuvent également fournir des enregistrements `SRV` à partir des entrées `[network] srv=`.
