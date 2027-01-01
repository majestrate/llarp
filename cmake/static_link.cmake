if(STATIC_LINK)
  if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    if(ANDROID OR WIN32)
      link_libraries(-static-libstdc++)
    else()
      # compiler-rt and libc++ instead of libgcc and libstdc++
      add_compile_options($<$<COMPILE_LANGUAGE:CXX>:-stdlib=libc++>)
      add_link_options(-stdlib=libc++ -rtlib=compiler-rt -unwindlib=libunwind -fuse-ld=lld)
      link_libraries(c++abi)
    endif()
  else()
    link_libraries(-static-libstdc++ -static-libgcc)
  endif()

  # For a fully static executable, add -static to the final link
  string(APPEND CMAKE_EXE_LINKER_FLAGS " -static")
endif()
