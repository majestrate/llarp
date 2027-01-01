# Configurer un exit

> *Remarque : Cette documentation a été traduite automatiquement à l'aide de Google Gemini Neon Extra.*

Un exit est un client. Générez une configuration client avec `llarpd -g` et lancez `llarpd` sans `-r`. Les options telles que `exit`, `keyfile`, `reachable`, `paths` et `exit-node` sont réservées aux clients ; une configuration de relay les ignore.

Pour configurer LLARP en tant qu'exit, ajoutez un bloc similaire dans `llarpd.ini` :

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

`hops` doit être compris entre 1 et 8 (4 par défaut). `paths` doit être compris entre 3 et 8 (6 par défaut). `reachable` vaut `true` par défaut.

Après chargement de la configuration, `llarpd` se déplace dans le répertoire de données ; un `keyfile` relatif est donc résolu à partir de ce répertoire. Un chemin absolu est utilisé tel quel. Le répertoire de données lui-même doit déjà exister.

Une fois le daemon démarré, activez le routage IP et le NAT en tant que root. Remplacez `eth0` par l'interface utilisée pour accéder à Internet et adaptez le préfixe `ifaddr` :

    # echo 1 > /proc/sys/net/ipv4/ip_forward
    # iptables -t nat -A POSTROUTING -s 10.0.0.0/16 -o eth0 -j MASQUERADE

Les clients utilisent l'exit en définissant `[network] exit-node=` sur l'adresse `.loki` complète en zbase32 de l'exit. Voir [ideal-ux.md](ideal-ux.md).
