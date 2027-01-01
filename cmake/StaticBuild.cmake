# cmake bits to do a full static build, downloading and building all dependencies.
# Dependency versions, mirrors, filenames, and hashes live in cmake/static-deps.json.
# Most values are exposed as CACHE STRINGs so they can still be overridden with -DWHATEVER.

if(CMAKE_VERSION VERSION_LESS 3.19)
  message(FATAL_ERROR "BUILD_STATIC_DEPS requires CMake >= 3.19 (for string(JSON))")
endif()

set(LOCAL_MIRROR "" CACHE STRING "local mirror path/URL for lib downloads")

set(_static_deps_json_path "${CMAKE_CURRENT_LIST_DIR}/static-deps.json")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_static_deps_json_path}")
file(READ "${_static_deps_json_path}" _static_deps_json)

function(load_static_dep dep_key)
  string(TOUPPER "${dep_key}" prefix)

  string(JSON _ver GET "${_static_deps_json}" "${dep_key}" "version")
  set(${prefix}_VERSION "${_ver}" CACHE STRING "${dep_key} version")

  string(JSON _src GET "${_static_deps_json}" "${dep_key}" "source")
  string(REPLACE "\${version}" "${${prefix}_VERSION}" _src "${_src}")
  set(${prefix}_SOURCE "${_src}" CACHE STRING "${dep_key} source tarball")

  string(JSON _mirror_len LENGTH "${_static_deps_json}" "${dep_key}" "mirrors")
  math(EXPR _mirror_last "${_mirror_len} - 1")
  set(_mirrors ${LOCAL_MIRROR})
  foreach(_i RANGE 0 ${_mirror_last})
    string(JSON _m GET "${_static_deps_json}" "${dep_key}" "mirrors" ${_i})
    string(REPLACE "\${version}" "${${prefix}_VERSION}" _m "${_m}")
    list(APPEND _mirrors "${_m}")
  endforeach()
  set(${prefix}_MIRROR "${_mirrors}" CACHE STRING "${dep_key} mirror(s)")

  string(JSON _hash_type GET "${_static_deps_json}" "${dep_key}" "hash_type")
  string(JSON _hash_digest GET "${_static_deps_json}" "${dep_key}" "hash_digest")
  set(${prefix}_HASH "${_hash_type}=${_hash_digest}" CACHE STRING "${dep_key} source hash")
endfunction()

load_static_dep(sodium)
load_static_dep(libuv)

include(ExternalProject)
include(${CMAKE_CURRENT_LIST_DIR}/build_module.cmake)


build_external(libuv
  CONFIGURE_COMMAND ./autogen.sh && ./configure ${cross_host} ${cross_rc} --prefix=${DEPS_DESTDIR} --with-pic --disable-shared --enable-static "CC=${deps_cc}" "CFLAGS=${deps_CFLAGS}" "LDFLAGS=${deps_LDFLAGS}" "AR=${deps_ar}" "RANLIB=${deps_ranlib}"
  BUILD_BYPRODUCTS
    ${DEPS_DESTDIR}/lib/libuv.a
    ${DEPS_DESTDIR}/include/uv.h
  )
add_static_target(libuv libuv_external libuv.a)
target_link_libraries(libuv INTERFACE ${CMAKE_DL_LIBS})

build_external(sodium CONFIGURE_COMMAND ./configure ${cross_host} ${cross_rc} --prefix=${DEPS_DESTDIR} --disable-shared
          --enable-static --with-pic "CC=${deps_cc}" "CFLAGS=${deps_CFLAGS}" "LDFLAGS=${deps_LDFLAGS}" "AR=${deps_ar}" "RANLIB=${deps_ranlib}")
add_static_target(sodium sodium_external libsodium.a)
