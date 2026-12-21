cmake_minimum_required(VERSION 3.16)

# Pure C++20 header-only core policy and resolution library.
# Intentionally has NO PUBLIC /FI"pch.h", NO Boost::interprocess, and NO thooklib.
add_library(usvfs_core INTERFACE)
target_include_directories(usvfs_core INTERFACE ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_features(usvfs_core INTERFACE cxx_std_20)
