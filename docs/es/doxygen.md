# Documentación de la API

> *Nota: Esta documentación fue traducida automáticamente con Google Gemini Neon Extra.*

Compilar la documentación para desarrolladores requiere:

* cmake
* doxygen
* mkdocs

`docs/CMakeLists.txt` también utiliza doxybook2. Si `doxybook2` no está ya instalado, CMake descarga una compilación Linux amd64 de la v1.4.0 durante la configuración, por lo que ese paso requiere acceso a la red.

Instala los paquetes en Debian:

    $ sudo apt install make cmake doxygen mkdocs

Compila la documentación desde un árbol fuera del directorio fuente. Las bibliotecas siguen necesitando configurarse, por lo que aplican las dependencias normales de compilación de [install.md](install.md):

    $ cmake -B build-docs -S .
    $ cmake --build build-docs --target doc

Sirve el sitio generado en http://127.0.0.1:8000/ desde el directorio de compilación:

    $ python3 -m http.server -d build-docs/docs/html
