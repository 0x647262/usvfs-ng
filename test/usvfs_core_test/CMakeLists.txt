cmake_minimum_required(VERSION 3.16)

find_package(GTest CONFIG REQUIRED)

add_executable(usvfs_core_test main.cpp)
usvfs_set_test_properties(usvfs_core_test)
target_link_libraries(usvfs_core_test PRIVATE usvfs_core GTest::gtest GTest::gtest_main)
