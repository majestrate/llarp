# API documentation

Building the developer docs requires:

* cmake
* doxygen
* mkdocs

`docs/CMakeLists.txt` also uses doxybook2. If `doxybook2` is not already installed, CMake downloads a Linux amd64 build of v1.4.0 during configure, so that step needs network access.

Install packages on Debian:

    $ sudo apt install make cmake doxygen mkdocs

Build docs from an out-of-source tree. The libraries still need to configure, so the normal build dependencies from [install.md](install.md) apply:

    $ cmake -B build-docs -S .
    $ cmake --build build-docs --target doc

Serve the generated site at http://127.0.0.1:8000/ from the build directory:

    $ python3 -m http.server -d build-docs/docs/html
