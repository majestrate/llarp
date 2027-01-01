# Structure du projet LLARP

> *Remarque : Cette documentation a été traduite automatiquement à l'aide de Google Gemini Neon Extra.*

Voici une carte de haut niveau de la structure actuelle du code.

## Organisation de premier niveau

* `/daemon` : exécutable `llarpd`
* `/include` : en-têtes publics et semi-internes (`llarp.hpp`)
* `/llarp` : bibliothèque cœur du protocole et de la plateforme
* `/crypto` : sources NTRU / libntrup utilisées par la bibliothèque de cryptographie
* `/jni` : liaisons JNI Android
* `/test` : tests unitaires et sous-module Catch2
* `/cmake` : modules CMake
* `/docs` : documentation utilisateur et développeur
* `/external` : sous-modules inclus
* `/contrib` : empaquetage, bootstrap, DNS et scripts utilitaires

## Exécutable LLARP `(/daemon)`

* `main.cpp` : point d'entrée de `llarpd`, options CLI, génération de configuration

## En-têtes publics LLARP `(/include)`

* `llarp.hpp` : en-tête C++ semi-interne pour les exécutables LLARP

## Bibliothèque cœur LLARP `(/llarp)`

* `/llarp` : unités de compilation restantes telles que context, nodedb et bootstrap
* `/llarp/android` : couches de compatibilité pour la plateforme Android
* `/llarp/config` : structures de configuration, génération, analyse et validation
* `/llarp/consensus` : consensus réseau et tests inter-relays
* `/llarp/constants` : constantes de compilation et chemins par défaut
* `/llarp/crypto` : interface et implémentation cryptographiques
* `/llarp/dht` : structures de messages DHT, analyse, validation et gestionnaires
* `/llarp/dns` : analyseurs de paquets DNS, résolveur, serveur, réécrivain, intercepteur
* `/llarp/encoding` : bencode et utilitaires d'encodage associés
* `/llarp/ev` : interfaces et implémentations de boucle d'événements
* `/llarp/exit` : backend de session exit utilisé lorsqu'un client active `[network] exit=true`
* `/llarp/handlers` : frontends de points de terminaison de paquets (`tun`, `exit` pour `.snode` et `null`)
* `/llarp/iwp` : protocole filaire UDP utilisé entre les nœuds LLARP
* `/llarp/layers` : stubs de couches utilisés lors de la refactorisation en cours
* `/llarp/link` : communication de couche liaison nœud à nœud
* `/llarp/linux` : utilitaires spécifiques à Linux, dont l'intégration DNS sd-bus
* `/llarp/messages` : analyse et traitement des messages de couche liaison
* `/llarp/net` : utilitaires d'adresses IP, plages IP et sockaddr
* `/llarp/path` : logique des chemins en oignon pour clients et relays
* `/llarp/router` : objets d'exécution du routeur
* `/llarp/routing` : messages routés en oignon envoyés sur les chemins
* `/llarp/runtime` : acteurs à coroutines et utilitaires de tâches
* `/llarp/serialize` : utilitaires de sérialisation de messages
* `/llarp/service` : backend des endpoints `.loki`
* `/llarp/util` : fonctions utilitaires
* `/llarp/vpn` : implémentation de tunnel pour chaque plateforme branchée

## Relations entre composants

### `/llarp/service` / `/llarp/handlers` / `/llarp/exit`

Le trafic sur LLARP possède un frontend et un backend.

Le backend envoie et reçoit les données dans LLARP selon des formats internes sur les chemins. Il gère le contrôle de flux, les recherches, les délais d'expiration, la bascule et l'état des sessions LLARP.

Le frontend traduit les paquets IP du système d'exploitation vers le backend, et réécrit les charges utiles du backend vers le système d'exploitation sous forme de paquets IP.

Le trafic client utilise le backend `.loki` dans `/llarp/service` avec le frontend `tun`. Le trafic `.snode` des relays utilise le frontend `handlers/exit`. Le fonctionnement en tant que sortie Internet utilise `/llarp/exit`.

Il existe aussi un frontend `null` qui ne fait rien.

### `/llarp/ev` / `/llarp/net` / `/llarp/vpn`

Ils contiennent la majorité des éléments spécifiques au système d'exploitation et à la plateforme. `MakeNativePlatform` relie actuellement Linux, Android et Apple. FreeBSD n'a pas de plateforme VPN. Les en-têtes de tunnel Windows sont présents mais non sélectionnés.

### `/llarp/link` / `/llarp/iwp`

Logique de trafic nœud à nœud et protocole filaire UDP.

## Bibliothèques incluses `(/external)`

Sous-modules actuels :

* `CLI11`
* `fmt`
* `spdlog`

`test/Catch2` est un sous-module de tests séparé.

## Contrib `(/contrib)`

* `/contrib/format.sh` : script clang-format 23 ; exécute aussi swiftformat lorsqu'il est installé
* `/contrib/NetworkManager` : extrait dnsmasq pour `.loki` / `.snode`
* `/contrib/apparmor` : profil AppArmor pour `llarpd`
* `/contrib/systemd` : exemple `llarp.service`
* `/contrib/systemd-resolved` : fichiers polkit et drop-in pour resolved
* `/contrib/lokinet-resolvconf` : script utilitaire resolvconf
* `/contrib/bootstrap` : fichiers bootstrap signés et générateur de listes
* `/contrib/configs` : exemples de fragments `.ini`
* `/contrib/docker` : entrypoint de conteneur et configuration d'exemple
* `/contrib/ci` : anciens scripts utilitaires de CI
* `/contrib/cross` et `/contrib/cross.sh` : utilitaires de compilation croisée
* `/contrib/android.sh` et `/contrib/android-configure.sh`
* `/contrib/py` : utilitaires Python, dont keygen
