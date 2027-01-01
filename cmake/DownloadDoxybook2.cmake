# Download (or copy from LOCAL_MIRROR) and extract doxybook2 using cmake/static-deps.json.

set(_doxybook2_deps_json_path "${CMAKE_CURRENT_LIST_DIR}/static-deps.json")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_doxybook2_deps_json_path}")
file(READ "${_doxybook2_deps_json_path}" _doxybook2_deps_json)

string(JSON _doxybook2_ver GET "${_doxybook2_deps_json}" "doxybook2" "version")
if(NOT DEFINED DOXYBOOK2_VERSION OR "${DOXYBOOK2_VERSION}" STREQUAL "")
  set(DOXYBOOK2_VERSION "${_doxybook2_ver}")
endif()

string(JSON _doxybook2_src GET "${_doxybook2_deps_json}" "doxybook2" "source")
string(REPLACE "\${version}" "${DOXYBOOK2_VERSION}" _doxybook2_src "${_doxybook2_src}")

string(JSON _doxybook2_mirror GET "${_doxybook2_deps_json}" "doxybook2" "mirrors" 0)
string(REPLACE "\${version}" "${DOXYBOOK2_VERSION}" _doxybook2_mirror "${_doxybook2_mirror}")

string(JSON _doxybook2_hash_type GET "${_doxybook2_deps_json}" "doxybook2" "hash_type")
string(JSON _doxybook2_hash_digest GET "${_doxybook2_deps_json}" "doxybook2" "hash_digest")

if(NOT DOXYBOOK2_ZIP_URL)
  set(DOXYBOOK2_ZIP_URL "${_doxybook2_mirror}/${_doxybook2_src}")
endif()
if(NOT DOXYBOOK2_ZIP_HASH_OPTS)
  set(DOXYBOOK2_ZIP_HASH_OPTS EXPECTED_HASH "${_doxybook2_hash_type}=${_doxybook2_hash_digest}")
endif()

set(_doxybook2_local_path "")
if(LOCAL_MIRROR)
  string(REGEX REPLACE "^file://" "" _doxybook2_mirror_dir "${LOCAL_MIRROR}")
  if(EXISTS "${_doxybook2_mirror_dir}/${_doxybook2_src}")
    set(_doxybook2_local_path "${_doxybook2_mirror_dir}/${_doxybook2_src}")
  endif()
endif()

if(_doxybook2_local_path)
  file(${_doxybook2_hash_type} "${_doxybook2_local_path}" _doxybook2_actual_hash)
  string(TOLOWER "${_doxybook2_actual_hash}" _doxybook2_actual_hash)
  string(TOLOWER "${_doxybook2_hash_digest}" _doxybook2_expected_hash)
  if(NOT _doxybook2_actual_hash STREQUAL _doxybook2_expected_hash)
    message(FATAL_ERROR "doxybook2 ${_doxybook2_hash_type} mismatch for ${_doxybook2_local_path}")
  endif()
  file(COPY_FILE "${_doxybook2_local_path}" "${CMAKE_CURRENT_BINARY_DIR}/doxybook2.zip")
else()
  file(DOWNLOAD
    ${DOXYBOOK2_ZIP_URL}
    ${CMAKE_CURRENT_BINARY_DIR}/doxybook2.zip
    ${DOXYBOOK2_ZIP_HASH_OPTS})
endif()

execute_process(COMMAND ${CMAKE_COMMAND} -E tar xf ${CMAKE_CURRENT_BINARY_DIR}/doxybook2.zip
  WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR})
set(DOXYBOOK2 ${CMAKE_CURRENT_BINARY_DIR}/bin/doxybook2)
set(doxybook_localbin ${DOXYBOOK2})
