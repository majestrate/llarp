# En quoi LLARP est-il différent de ...

> *Remarque : Cette documentation a été traduite automatiquement à l'aide de Google Gemini Neon Extra.*

## Tor Browser

Tor Browser est un navigateur web Firefox durci destiné exclusivement à naviguer sur des sites http(s) via Tor. Il est conçu comme un navigateur complet et autonome que vous ouvrez et utilisez pour parcourir le Web (et non tout Internet) anonymement.
LLARP ne fournit pas de navigateur web pour le moment, car ce n'est pas du tout une petite tâche, et c'est une tâche encore plus vaste de le faire de manière sécurisée, robuste et respectueuse de la vie privée. Les contributions de la communauté sont les bienvenues.

## Tor / Services Onion

Bien que Tor Browser soit le principal produit grand public du projet Tor, le véritable moteur est Tor lui-même. Tor permet d'anonymiser des connexions TCP initiées par un client et, en option, également le destinataire lors de l'utilisation d'une adresse `.onion`. LLARP fournit un ensemble de fonctionnalités similaire, mais peut transporter tout ce qui peut être encapsulé dans un paquet IP (actuellement uniquement le trafic unicast).

L'expérience utilisateur de LLARP diffère fortement de celle de Tor. Par défaut, nous ne fournissons pas de connectivité de sortie. Comme le modèle de menace de chaque utilisateur varie grandement en portée et en profondeur, il n'existe pas de solution universelle pour la connectivité de sortie. Les utilisateurs obtiennent actuellement les informations de leur nœud de sortie hors bande. À l'avenir, nous souhaitons ajouter une découverte décentralisée de services à l'échelle du réseau, non limitée aux seuls fournisseurs d'exit, mais cela n'est pas encore implémenté. Nous pensons qu'en laissant toute liberté quant aux exigences des nœuds de sortie, un ensemble bien plus diversifié d'exits peut exister. Outre des exits totalement ouverts et sans restriction, il y a un intérêt à autoriser des fournisseurs d'exit « spécialisés » qui appliquent un filtrage strict ou un blocage géographique pour répondre à des obligations de conformité.

LLARP encourage en outre la sélection manuelle et l'épinglage des connexions de bordure afin de correspondre au modèle de menace de chaque utilisateur.

## I2P

Intégrer des applications pour utiliser la couche réseau d'I2P est pénible et freine fortement son adoption grand public.
LLARP adopte l'approche inverse d'I2P : intégrer des applications à LLARP ne devrait nécessiter aucun adaptateur spécifique ni aucune modification de code pour fonctionner.

## DVPN / Proxies VPN commerciaux

Les VPN à un seul saut peuvent voir votre véritable adresse IP ainsi que tout le trafic que vous y faites passer. Ils peuvent remettre vos données aux autorités même s'ils prétendent ne rien journaliser.

LLARP ne peut voir qu'une seule de ces deux choses, mais JAMAIS les deux :

* Des données chiffrées provenant de votre véritable IP vers le premier saut d'un routeur LLARP, relayées vers un autre routeur LLARP.
* Un exit LLARP voit le trafic provenant d'une adresse `.loki`, mais n'a aucune idée de la véritable IP derrière celle-ci.

Les tunnels VPN commerciaux à un seul saut sont sans journaux par **politique**. Vous devez simplement leur faire confiance.

LLARP est sans journaux par **conception** : il n'a pas le choix, car la technologie elle-même rend la journalisation extrêmement difficile.

Tout client LLARP peut devenir un exit s'il le souhaite, sans aucun stake de service node. Les outils de paiement et d'orchestration d'exits ne sont pas implémentés ; les clients choisissent leurs exits hors bande.
