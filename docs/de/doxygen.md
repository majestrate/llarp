# API-Dokumentation

> *Hinweis: Diese Dokumentation wurde automatisch mit Google Gemini Neon Extra übersetzt.*

Zum Erstellen der Entwicklerdokumentation werden benötigt:

* cmake
* doxygen
* mkdocs

`docs/CMakeLists.txt` verwendet außerdem doxybook2. Falls `doxybook2` noch nicht installiert ist, lädt CMake während der Konfiguration einen Linux-amd64-Build von v1.4.0 herunter, weshalb dieser Schritt Netzwerkzugang benötigt.

Pakete unter Debian installieren:

    $ sudo apt install make cmake doxygen mkdocs

Erstelle die Dokumentation in einem separaten Build-Verzeichnis. Da die Bibliotheken weiterhin konfiguriert werden müssen, gelten die normalen Build-Abhängigkeiten aus [install.md](install.md):

    $ cmake -B build-docs -S .
    $ cmake --build build-docs --target doc

Stelle die generierte Seite unter http://127.0.0.1:8000/ aus dem Build-Verzeichnis bereit:

    $ python3 -m http.server -d build-docs/docs/html
