add_library(llarp-android
    SHARED
    lokinet_config.cpp
    lokinet_daemon.cpp)
target_link_libraries(llarp-android llarp-amalgum)
