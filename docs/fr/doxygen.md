# Documentation de l'API

> *Remarque : Cette documentation a été traduite automatiquement à l'aide de Google Gemini Neon Extra.*

La compilation de la documentation développeur nécessite :

* cmake
* doxygen
* mkdocs

`docs/CMakeLists.txt` utilise également doxybook2. Si `doxybook2` n'est pas déjà installé, CMake télécharge un binaire Linux amd64 de la v1.4.0 lors de la configuration ; cette étape nécessite donc un accès réseau.

Installez les paquets sur Debian :

    $ sudo apt install make cmake doxygen mkdocs

Compilez la documentation dans un répertoire hors sources. Les bibliothèques devant toujours être configurées, les dépendances normales de [install.md](install.md) s'appliquent :

    $ cmake -B build-docs -S .
    $ cmake --build build-docs --target doc

Servez le site généré à l'adresse http://127.0.0.1:8000/ depuis le répertoire de compilation :

    $ python3 -m http.server -d build-docs/docs/html
