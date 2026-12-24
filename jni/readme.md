Android JNI bindings for the LLARP daemon.

The CMake target `lokinet-android` is built only for Android. It currently compiles:

* `lokinet_config.cpp`
* `lokinet_daemon.cpp`

Java sources:

* `java/src/network/loki/lokinet/LokinetConfig.java`
* `java/src/network/loki/lokinet/LokinetDaemon.java`

`LokinetDaemon` extends `android.net.VpnService` and loads `liblokinet-android`. JNI headers for a `LokinetVPN` class remain in this directory, but the matching C++ and Java sources are not present.
