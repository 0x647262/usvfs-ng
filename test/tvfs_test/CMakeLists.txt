cmake_minimum_required(VERSION 3.16)

find_package(GTest CONFIG REQUIRED)

add_executable(tvfs_test main.cpp)
usvfs_set_test_properties(tvfs_test)
target_link_libraries(tvfs_test PRIVATE test_utils usvfs_helper usvfs_enum GTest::gtest GTest::gmock GTest::gtest_main)
usvfs_target_link_usvfs(tvfs_test)
target_precompile_headers(tvfs_test PRIVATE ${PROJECT_SOURCE_DIR}/src/shared/pch.h)
target_compile_options(tvfs_test PRIVATE $<$<COMPILE_LANGUAGE:CXX>:/FI"pch.h">)

# tvfs_test uses a private USVFS header so we need to include it manually
get_target_property(USVFS_SOURCE_DIR usvfs_dll SOURCE_DIR)
target_include_directories(tvfs_test PRIVATE ${USVFS_SOURCE_DIR})
