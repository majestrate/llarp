# liblokinet example

This directory is a leftover standalone example. It builds `udptest` and links a CMake target named `lokinet`.

The main LLARP build no longer produces a `lokinet` shared library. The current daemon target is `llarpd`, and the in-tree libraries are the `lokinet-*` static archives plus the `lokinet-amalgum` interface.

Do not treat this example as a supported SDK build unless the `lokinet` library target is restored.
