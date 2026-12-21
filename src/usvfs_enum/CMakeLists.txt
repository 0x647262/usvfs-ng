cmake_minimum_required(VERSION 3.16)

add_library(usvfs_enum STATIC
    directory_enumerator.h
    directory_enumerator.cpp
    hooks/file_information_utils.h)
target_include_directories(usvfs_enum PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(usvfs_enum PUBLIC shared)
set_target_properties(usvfs_enum PROPERTIES FOLDER usvfs)
