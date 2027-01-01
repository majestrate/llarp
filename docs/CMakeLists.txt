find_program(DOXYGEN doxygen)
if (NOT DOXYGEN)
    message(STATUS "Documentation generation disabled (doxygen not found)")
    return()
endif()

find_program(MKDOCS mkdocs)
if (NOT MKDOCS)
    message(STATUS "Documentation generation disabled (mkdocs not found)")
    return()
endif()

set(LLARP_doc_sources "${DOCS_SRC}")
string(REPLACE ";" " " LLARP_doc_sources_spaced "${LLARP_doc_sources}")

add_custom_target(clean_xml COMMAND ${CMAKE_COMMAND} -E rm -rf doxyxml)
add_custom_target(clean_markdown COMMAND ${CMAKE_COMMAND} -E rm -rf markdown)

add_custom_command(
    OUTPUT doxyxml/index.xml
    COMMAND ${DOXYGEN} Doxyfile
    DEPENDS
    clean_xml
        ${CMAKE_CURRENT_BINARY_DIR}/Doxyfile
        ${LLARP_doc_sources}
)

# find doxybook2
find_program(DOXYBOOK2 doxybook2)
if(NOT DOXYBOOK2)
  set(_doxybook2_deps_json_path "${CMAKE_SOURCE_DIR}/cmake/static-deps.json")
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_doxybook2_deps_json_path}")
  file(READ "${_doxybook2_deps_json_path}" _doxybook2_deps_json)

  string(JSON _doxybook2_ver GET "${_doxybook2_deps_json}" "doxybook2" "version")
  set(DOXYBOOK2_VERSION "${_doxybook2_ver}" CACHE STRING "doxybook2 version")

  string(JSON _doxybook2_src GET "${_doxybook2_deps_json}" "doxybook2" "source")
  string(REPLACE "\${version}" "${DOXYBOOK2_VERSION}" _doxybook2_src "${_doxybook2_src}")

  string(JSON _doxybook2_mirror GET "${_doxybook2_deps_json}" "doxybook2" "mirrors" 0)
  string(REPLACE "\${version}" "${DOXYBOOK2_VERSION}" _doxybook2_mirror "${_doxybook2_mirror}")

  string(JSON _doxybook2_hash_type GET "${_doxybook2_deps_json}" "doxybook2" "hash_type")
  string(JSON _doxybook2_hash_digest GET "${_doxybook2_deps_json}" "doxybook2" "hash_digest")

  if(NOT DOXYBOOK2_ZIP_URL)
    set(DOXYBOOK2_ZIP_URL "${_doxybook2_mirror}/${_doxybook2_src}")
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
endif()


set(doc_src
        dns-overview.md
        docker.md
        exit-setup.md
        high-level-overview.md
        ideal-ux.md
        install.md
        net-comparisons.md
        project-structure.md
        we-cannot-make-sandwiches.md
        doxygen.md
)
configure_file(readme.md pages/index.md COPYONLY)
foreach (file ${doc_src})
    configure_file(${file} pages/${file} COPYONLY)
endforeach ()

add_custom_command(
    OUTPUT gen
    COMMAND ${DOXYBOOK2} --input ${CMAKE_CURRENT_BINARY_DIR}/doxyxml --output ${CMAKE_CURRENT_BINARY_DIR}/gen --config config.json
    DEPENDS
    ${doxybook_localbin}
    ${CMAKE_CURRENT_BINARY_DIR}/gen/index.md
    ${CMAKE_CURRENT_BINARY_DIR}/config.json
    ${CMAKE_CURRENT_BINARY_DIR}/doxyxml/index.xml)

add_custom_target(clean_html COMMAND ${CMAKE_COMMAND} -E rm -rf html)


add_custom_command(
  OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/markdown
  COMMAND find ${CMAKE_CURRENT_BINARY_DIR}/gen/ -type f -name '*.md' -exec ${CMAKE_CURRENT_SOURCE_DIR}/fix-markdown.sh {} "\;" && ${CMAKE_COMMAND} -E copy_directory ${CMAKE_CURRENT_BINARY_DIR}/gen ${CMAKE_CURRENT_BINARY_DIR}/markdown
  DEPENDS gen
)

add_custom_command(
        OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/markdown/pages
        COMMAND find ${CMAKE_CURRENT_BINARY_DIR}/pages/ -type f -name '*.md' -exec ${CMAKE_CURRENT_SOURCE_DIR}/fix-markdown.sh {} "\;" && ${CMAKE_COMMAND} -E copy_directory ${CMAKE_CURRENT_BINARY_DIR}/pages ${CMAKE_CURRENT_BINARY_DIR}/markdown/Pages
        DEPENDS ${CMAKE_CURRENT_BINARY_DIR}/pages/ ${CMAKE_CURRENT_BINARY_DIR}/markdown
)

add_custom_command(
  OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/html
  COMMAND ${MKDOCS} build && find ${CMAKE_CURRENT_BINARY_DIR}/html -type f -name '*.html' -exec ${CMAKE_CURRENT_SOURCE_DIR}/fix-html.sh {} "\;" 
  DEPENDS
  clean_html ${CMAKE_CURRENT_BINARY_DIR}/markdown ${CMAKE_CURRENT_BINARY_DIR}/markdown/pages)

add_custom_target(doc DEPENDS html)

configure_file(Doxyfile.in Doxyfile @ONLY)
configure_file(index.md.in index.md @ONLY)

configure_file(config.json config.json COPYONLY)
configure_file(mkdocs.yml mkdocs.yml COPYONLY)

# we seperate this step out so we force clean_markdown to run before markdown target
add_custom_command(
  OUTPUT gen/index.md
  COMMAND ${CMAKE_COMMAND} -E copy index.md gen/index.md
  DEPENDS clean_markdown)
