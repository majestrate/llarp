cmake_minimum_required(VERSION 3.21...3.24)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Has to be set before `project()`, and ignored on non-macos:
set(CMAKE_OSX_DEPLOYMENT_TARGET 10.15 CACHE STRING "macOS deployment target (Apple clang only)")

option(BUILD_DAEMON "build daemon and associated utils" ON)
option(DOCS_ONLY "configure documentation targets only (no compiler or C++ deps)" OFF)


if(DOCS_ONLY)
  set(LANGS NONE)
else()
  set(LANGS C CXX)

  find_program(CCACHE_PROGRAM ccache)
  if(CCACHE_PROGRAM)
    foreach(lang ${LANGS})
      if(NOT DEFINED CMAKE_${lang}_COMPILER_LAUNCHER AND NOT CMAKE_${lang}_COMPILER MATCHES ".*/ccache")
        message(STATUS "Enabling ccache for ${lang}")
        set(CMAKE_${lang}_COMPILER_LAUNCHER ${CCACHE_PROGRAM} CACHE STRING "")
      endif()
    endforeach()
  endif()

  # Applied before project() so compiler and LTO checks do not link libgcc.
  # check_ipo_supported only forwards CMAKE_<LANG>_FLAGS, not linker flag variables,
  # so we temporarily include the linker flags in CMAKE_<LANG>_FLAGS until after
  # enable_lto.cmake runs to avoid -Wunused-command-line-argument during builds.
  if(STATIC_LINK AND NOT ANDROID AND NOT CMAKE_HOST_APPLE)
    if(CMAKE_C_COMPILER MATCHES "[Cc]lang" OR CMAKE_CXX_COMPILER MATCHES "[Cc]lang")
      set(_llarp_clang_rt_flags "-fuse-ld=lld -rtlib=compiler-rt -unwindlib=libunwind")
      set(_llarp_restore_clang_flags ON)
      set(_llarp_saved_c_flags "${CMAKE_C_FLAGS}")
      set(_llarp_saved_cxx_flags "${CMAKE_CXX_FLAGS} -stdlib=libc++")
      string(APPEND CMAKE_C_FLAGS " ${_llarp_clang_rt_flags}")
      string(APPEND CMAKE_CXX_FLAGS " -stdlib=libc++ ${_llarp_clang_rt_flags} -lc++abi")
      string(APPEND CMAKE_EXE_LINKER_FLAGS " ${_llarp_clang_rt_flags} -lc++abi")
      unset(_llarp_clang_rt_flags)
    endif()
  endif()
endif()


project(llarp
    VERSION 0.13.0
    DESCRIPTION "llarp - IP packet onion router"
    LANGUAGES ${LANGS})

set(RELEASE_MOTTO "Stored in the balls" CACHE STRING "Release motto")

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_LIST_DIR}/cmake")

if(DOCS_ONLY)
  set(LLARP_VERSION "${llarp_VERSION}")
  set(GIT_VERSION "nogit")
  find_package(Git QUIET)
  if(Git_FOUND)
    execute_process(
      COMMAND "${GIT_EXECUTABLE}" rev-parse --short HEAD
      WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
      OUTPUT_VARIABLE _git_rev
      OUTPUT_STRIP_TRAILING_WHITESPACE
      RESULT_VARIABLE _git_rc
      ERROR_QUIET)
    if(_git_rc EQUAL 0 AND _git_rev)
      set(GIT_VERSION "${_git_rev}")
    endif()
  endif()
  file(GLOB_RECURSE DOCS_SRC "${CMAKE_CURRENT_SOURCE_DIR}/llarp/*.hpp")
  add_subdirectory(docs)
  return()
endif()

set(DEFAULT_IOURING OFF)

# Core options
option(USE_AVX2 "enable avx2 code" OFF)
option(USE_NETNS "enable networking namespace support. Linux only" OFF)
option(NATIVE_BUILD "optimise for host system and FPU" ON)
option(XSAN "use sanitiser, if your system has it (requires -DCMAKE_BUILD_TYPE=Debug)" OFF)
option(USE_JEMALLOC "Link to jemalloc for memory allocations, if found" ON)
option(TESTNET "testnet build" OFF)
option(WITH_COVERAGE "generate coverage data" OFF)
option(WARNINGS_AS_ERRORS "treat all warnings as errors. turn off for development, on for release" OFF)
option(WITH_TESTS "build unit tests" OFF)
option(BUILD_PACKAGE "builds extra components for making an installer (with 'make package')" OFF)
option(WITH_IOURING "build with io_uring event loop (Experimental)" ${DEFAULT_IOURING})
option(STRIP_SYMBOLS "strip off all debug symbols into an external archive for all executables built" OFF)
option(WITH_X86_64_V3 "optimize for x86-64-v3" OFF)


set(WITH_LIBUV NOT ${WITH_IOURING})

set(BOOTSTRAP_FALLBACK_MAINNET "${PROJECT_SOURCE_DIR}/contrib/bootstrap/opennet.signed" CACHE PATH "Fallback bootstrap path (opennet)")
set(BOOTSTRAP_FALLBACK_TESTNET "${PROJECT_SOURCE_DIR}/contrib/bootstrap/testnet.signed" CACHE PATH "Fallback bootstrap path (testnet)")

include(cmake/enable_lto.cmake)

if(_llarp_restore_clang_flags)
  set(CMAKE_C_FLAGS "${_llarp_saved_c_flags}")
  set(CMAKE_CXX_FLAGS "${_llarp_saved_cxx_flags}")
  unset(_llarp_restore_clang_flags)
  unset(_llarp_saved_c_flags)
  unset(_llarp_saved_cxx_flags)
endif()

option(CROSS_PLATFORM "cross compiler platform" "Linux")
option(CROSS_PREFIX "toolchain cross compiler prefix" "")

option(BUILD_STATIC_DEPS "Download, build, and statically link against core dependencies" OFF)
option(STATIC_LINK "link statically against dependencies" ${BUILD_STATIC_DEPS})
if(BUILD_STATIC_DEPS AND NOT STATIC_LINK)
  message(FATAL_ERROR "Option BUILD_STATIC_DEPS requires STATIC_LINK to be enabled as well")
endif()
if(BUILD_STATIC_DEPS)
  set(CMAKE_FIND_PACKAGE_PREFER_CONFIG TRUE)
  include(StaticBuild)
endif()

if(STATIC_LINK)
  include(static_link)
endif()

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

set(debug OFF)
if(CMAKE_BUILD_TYPE MATCHES "[Dd][Ee][Bb][Uu][Gg]")
  set(debug ON)
  add_definitions(-DLOKINET_DEBUG)
endif()

option(WARN_DEPRECATED "show deprecation warnings" ${debug})

set(BUILD_SHARED_LIBS OFF CACHE BOOL "")

include(CheckCXXSourceCompiles)
include(CheckLibraryExists)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

include(cmake/target_link_libraries_system.cmake)
include(cmake/add_import_library.cmake)
include(cmake/libatomic.cmake)

if (STATIC_LINK)
  set(CMAKE_FIND_LIBRARY_SUFFIXES ${CMAKE_STATIC_LIBRARY_SUFFIX})
  message(STATUS "setting static library suffix search")
endif()

include(cmake/gui-option.cmake)

include(cmake/solaris.cmake)

# No in-source building
include(MacroEnsureOutOfSourceBuild)
macro_ensure_out_of_source_build("${PROJECT_NAME} requires an out-of-source build.  Create a build directory and run 'cmake ${CMAKE_SOURCE_DIR} [options]'.")

# PIC is needed for shared libraries, but conflicts with -static linking.
# For fully static builds, disable it.
if(STATIC_LINK)
  set(CMAKE_POSITION_INDEPENDENT_CODE OFF)
else()
  set(CMAKE_POSITION_INDEPENDENT_CODE ON)
endif()

include(cmake/unix.cmake)
include(cmake/check_for_std_optional.cmake)
include(cmake/check_for_std_filesystem.cmake)

if(ANDROID)
  set(NON_PC_TARGET ON)
else()
  include(TargetArch)
  target_architecture(COMPILE_ARCH)
  if(COMPILE_ARCH MATCHES i386 OR COMPILE_ARCH MATCHES x86_64)
    set(NON_PC_TARGET OFF)
  else()
    set(NON_PC_TARGET ON)
  endif()
endif()

find_package(PkgConfig REQUIRED)

if(NOT BUILD_STATIC_DEPS)
  pkg_check_modules(LIBUV libuv>=1.18.0 IMPORTED_TARGET)
endif()
if(LIBUV_FOUND AND NOT BUILD_STATIC_DEPS)
  add_library(libuv INTERFACE)
  target_link_libraries(libuv INTERFACE PkgConfig::LIBUV)
  message(STATUS "found libuv ${LIBUV_VERSION}")
else()
  if(NOT BUILD_STATIC_DEPS)
    message(FATAL_ERROR "Could not find libuv >= 1.28.0; install it on your system or use -DBUILD_STATIC_DEPS=ON")
  endif()
endif()

if(NOT TARGET sodium)
# Allow -D DOWNLOAD_SODIUM=FORCE to download without even checking for a local libsodium
  option(DOWNLOAD_SODIUM "Allow libsodium to be downloaded and built locally if not found on the system" OFF)
  if(NOT DOWNLOAD_SODIUM STREQUAL "FORCE" AND NOT BUILD_STATIC_DEPS)
    pkg_check_modules(SODIUM libsodium>=1.0.18 IMPORTED_TARGET)
  endif()

  add_library(sodium INTERFACE)
  if(SODIUM_FOUND AND NOT DOWNLOAD_SODIUM STREQUAL "FORCE" AND NOT BUILD_STATIC_DEPS)
    target_link_libraries(sodium INTERFACE PkgConfig::SODIUM)
  else()
    if(NOT DOWNLOAD_SODIUM AND NOT BUILD_STATIC_DEPS)
      message(FATAL_ERROR "Could not find libsodium >= 1.0.18; either install it on your system or use -DDOWNLOAD_SODIUM=ON to download and build an internal copy")
    endif()
    message(STATUS "Sodium >= 1.0.18 not found, but DOWNLOAD_SODIUM specified, so downloading it")
    include(DownloadLibSodium)
    target_link_libraries(sodium INTERFACE sodium_vendor)
  endif()

  # Need this target export so that loki-mq properly picks up sodium
  export(TARGETS sodium NAMESPACE sodium:: FILE sodium-exports.cmake)
endif()


set(warning_flags -Wall -Wextra -Wno-unknown-pragmas -Wno-unused-function -Werror=vla)
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  list(APPEND warning_flags -Wno-unknown-warning-option)
endif()
if(WARN_DEPRECATED)
  list(APPEND warning_flags -Wdeprecated-declarations)
else()
  list(APPEND warning_flags -Wno-deprecated-declarations)
endif()

# If we blindly add these directly as compile_options then they get passed to swiftc on Apple and
# break, so we use a generate expression to set them only for C++/C/ObjC
add_compile_options("$<$<OR:$<COMPILE_LANGUAGE:CXX>,$<COMPILE_LANGUAGE:C>,$<COMPILE_LANGUAGE:OBJC>>:${warning_flags}>")

if(XSAN)
  string(APPEND CMAKE_CXX_FLAGS_DEBUG " -fsanitize=${XSAN} -fno-omit-frame-pointer -fno-sanitize-recover")
  foreach(type EXE MODULE SHARED STATIC)
    string(APPEND CMAKE_${type}_LINKER_FLAGS_DEBUG " -fsanitize=${XSAN} -fno-omit-frame-pointer -fno-sanitize-recover")
  endforeach()
  message(STATUS "Doing a ${XSAN} sanitizer build")
endif()

include(cmake/coverage.cmake)

# these vars are set by the cmake toolchain spec
if (WOW64_CROSS_COMPILE OR WIN64_CROSS_COMPILE)
  include(cmake/cross_compile.cmake)
endif()


if(NATIVE_BUILD)
  if(CMAKE_SYSTEM_PROCESSOR MATCHES "ppc*|power*")
    add_compile_options(-mcpu=native -mtune=native)
  else()
    add_compile_options(-march=native -mtune=native)
  endif()
elseif(NOT NON_PC_TARGET)
  if (USE_AVX2)
    add_compile_options(-march=haswell -mtune=haswell -mfpmath=sse)
  elseif(WITH_X86_64_V3)
    add_compile_options(-march=x86-64-v3 -mfpmath=sse)
  else ()
    # Public binary releases
    add_compile_options(-march=nocona -mtune=haswell -mfpmath=sse)
  endif()
endif()

set(CMAKE_THREAD_PREFER_PTHREAD TRUE)
set(THREADS_PREFER_PTHREAD_FLAG TRUE)
find_package(Threads REQUIRED)

if(TESTNET)
  add_definitions(-DTESTNET)
  # 5 times slower than realtime
  # add_definitions(-DTESTNET_SPEED=5)
endif()

unset(GIT_VERSION)
unset(GIT_VERSION_REAL)

if(NOT GIT_VERSION)
  if(EXISTS ${CMAKE_SOURCE_DIR}/.git)
    exec_program("git" ${CMAKE_CURRENT_SOURCE_DIR} ARGS "rev-parse --short HEAD" OUTPUT_VARIABLE GIT_VERSION_UNSTRIP)
    string(STRIP "${GIT_VERSION_UNSTRIP}" GIT_VERSION)
  else()
    set(GIT_VERSION "nogit")
  endif()
endif()

string(REGEX REPLACE "^fatal.*$" nogit GIT_VERSION_REAL "${GIT_VERSION}")
set(GIT_VERSION "${GIT_VERSION_REAL}")

find_package(PkgConfig REQUIRED)

pkg_check_modules(SD libsystemd IMPORTED_TARGET)
# Default WITH_SYSTEMD to true if we found it
option(WITH_SYSTEMD "enable systemd integration for sd_notify" ${SD_FOUND})

# Base interface target where we set up global link libraries, definitions, includes, etc.
add_library(base_libs INTERFACE)

if(STATIC_LINK)
  message(STATUS "Disabling systemd: static build")
else()
  if(WITH_SYSTEMD AND (NOT ANDROID))
    if(NOT SD_FOUND)
      message(FATAL_ERROR "libsystemd not found")
    endif()
    target_link_libraries(base_libs INTERFACE PkgConfig::SD)
    target_compile_definitions(base_libs INTERFACE WITH_SYSTEMD)
  endif()
endif()

if (WITH_IOURING)
  target_compile_definitions(base_libs INTERFACE -DWITH_IO_URING)
else()
  target_compile_definitions(base_libs INTERFACE -DWITH_LIBUV)
endif()

add_subdirectory(external)

if(USE_JEMALLOC AND NOT STATIC_LINK)
  pkg_check_modules(JEMALLOC jemalloc IMPORTED_TARGET)
  if(JEMALLOC_FOUND)
    target_link_libraries(base_libs INTERFACE PkgConfig::JEMALLOC)
    target_compile_definitions(base_libs INTERFACE ENABLE_JEMALLOC)
  else()
    message(STATUS "jemalloc not found, not linking to jemalloc")
  endif()
else()
  message(STATUS "jemalloc support disabled")
endif()

option(WITH_GEOIP "enable GEOIP based peer selection" ON)
add_library(GeoIP INTERFACE)
if(STATIC_LINK)
  message(STATUS "Disabling GeoIP: static build")
else()
  if(WITH_GEOIP)
    message(STATUS "checking for GEOIP Library")
    pkg_check_modules(GEOIP geoip IMPORTED_TARGET)
    if(GEOIP_FOUND)
      message(STATUS "Found GeoIP Library: ${GEOIP_VERSION}")
      target_link_libraries(GeoIP INTERFACE PkgConfig::GEOIP)
      target_compile_definitions(base_libs INTERFACE WITH_GEOIP)
    else()
      message(WARNING "cannot find geoip library, disabling feature")
    endif()
  endif()
endif()


if(ANDROID)
  target_link_libraries(base_libs INTERFACE log)
  target_compile_definitions(base_libs INTERFACE ANDROID)
  set(ANDROID_PLATFORM_SRC android/ifaddrs.c)
endif()

add_subdirectory(crypto)
add_subdirectory(llarp)
if(BUILD_DAEMON)
  add_subdirectory(daemon)
endif()

if(WITH_TESTS)
  add_subdirectory(test)
endif()
if(ANDROID)
  add_subdirectory(jni)
endif()

add_subdirectory(docs)

include(cmake/gui.cmake)

# uninstall target
if(NOT TARGET uninstall)
  configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/cmake_uninstall.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/cmake_uninstall.cmake"
    IMMEDIATE @ONLY)

  add_custom_target(uninstall
    COMMAND ${CMAKE_COMMAND} -P ${CMAKE_CURRENT_BINARY_DIR}/cmake_uninstall.cmake)
endif()

if(TARGET package)
  add_dependencies(package assemble_gui)
endif()
