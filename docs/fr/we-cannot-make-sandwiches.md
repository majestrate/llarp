# Ce que LLARP ne peut pas faire

> *Remarque : Cette documentation a été traduite automatiquement à l'aide de Google Gemini Neon Extra.*

LLARP fait très bien certaines choses, mais ne peut évidemment pas tout faire.

## Anonymiser les empreintes du système / des applications

L'atténuation du fingerprinting du système d'exploitation et des applications relève de la responsabilité du système et des applications. LLARP est un routeur en oignon de paquets IP infalsifiable ; uniformiser les empreintes système serait une excellente chose même en dehors du contexte de LLARP. Créer un tel bundle OS est une excellente idée, mais dépasse le cadre de LLARP. Nous encourageons d'autres projets à développer une solution à ce sujet.

## Logiciels malveillants

LLARP ne peut pas empêcher l'exécution de programmes malveillants. La sécurité informatique ne peut malheureusement pas être résolue unilatéralement par un logiciel réseau sans simplement bloquer tout trafic entrant et sortant.

## Télémétrie (« Phoning Home »)

LLARP ne peut pas empêcher un logiciel d'envoyer arbitrairement des données d'utilisation ou des informations privées à Microsoft/Apple/Google/Amazon/Facebook/etc. Si vous utilisez un service qui exige de communiquer avec ses serveurs pour fonctionner, c'est le prix à payer pour l'utiliser.

## Faire des sandwichs

Fondamentalement, LLARP est une technologie qui anonymise et authentifie le trafic IP. À l'heure actuelle, LLARP ne peut pas vous préparer un sandwich. Non, même pas en root.
