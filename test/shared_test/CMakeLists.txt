cmake_minimum_required(VERSION 3.16)

find_package(GTest CONFIG REQUIRED)

add_executable(shared_test
    main.cpp
    directory_enumerator_test.cpp)
usvfs_set_test_properties(shared_test)
target_precompile_headers(shared_test PRIVATE ${PROJECT_SOURCE_DIR}/src/shared/pch.h)
target_compile_options(shared_test PRIVATE $<$<COMPILE_LANGUAGE:CXX>:/FI"pch.h">)
target_link_libraries(shared_test PRIVATE test_utils usvfs_enum GTest::gtest GTest::gtest_main)
