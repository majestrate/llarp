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
  include(DownloadDoxybook2)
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
set(doc_langs en de es fr ru cn jp)
configure_file(readme.md pages/index.md COPYONLY)
foreach (lang ${doc_langs})
    configure_file(${lang}/readme.md pages/${lang}/index.md COPYONLY)
    foreach (file ${doc_src})
        configure_file(${lang}/${file} pages/${lang}/${file} COPYONLY)
    endforeach ()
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
