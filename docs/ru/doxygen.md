# Документация API

> *Примечание: эта документация была автоматически переведена с помощью Google Gemini Neon Extra.*

Для сборки документации разработчика требуются:

* cmake
* doxygen
* mkdocs

`docs/CMakeLists.txt` также использует doxybook2. Если `doxybook2` ещё не установлен, CMake скачивает сборку v1.4.0 для Linux amd64 на этапе конфигурации, поэтому для этого шага нужен доступ в сеть.

Установите пакеты в Debian:

    $ sudo apt install make cmake doxygen mkdocs

Собирайте документацию в отдельном каталоге сборки. Библиотекам всё ещё требуется конфигурация, поэтому действуют обычные зависимости сборки из [install.md](install.md):

    $ cmake -B build-docs -S .
    $ cmake --build build-docs --target doc

Откройте сгенерированный сайт по адресу http://127.0.0.1:8000/ из каталога сборки:

    $ python3 -m http.server -d build-docs/docs/html
