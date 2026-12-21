cmake_minimum_required(VERSION 3.16)

add_library(tinjectlib STATIC injectlib.cpp injectlib.h)
target_link_libraries(tinjectlib PRIVATE shared)
target_include_directories(tinjectlib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_precompile_headers(tinjectlib PRIVATE ${PROJECT_SOURCE_DIR}/src/shared/pch.h)
target_compile_options(tinjectlib PRIVATE $<$<COMPILE_LANGUAGE:CXX>:/FI"pch.h">)
set_target_properties(tinjectlib PROPERTIES FOLDER injection)
