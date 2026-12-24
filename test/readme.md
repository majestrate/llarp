Unit tests

Enable unit tests with `-DWITH_TESTS=ON`. This also needs the `test/Catch2` submodule.

```bash
cmake -B build -S . -DCMAKE_BUILD_TYPE=Debug -DWITH_TESTS=ON
cmake --build build -j"$(nproc)"
cmake --build build --target check
```

`check` builds and runs `testAll`.
