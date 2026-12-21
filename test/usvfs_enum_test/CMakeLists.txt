cmake_minimum_required(VERSION 3.16)

find_package(GTest CONFIG REQUIRED)

add_executable(usvfs_enum_test
    main.cpp
)
usvfs_set_test_properties(usvfs_enum_test FOLDER usvfs_enum_test)
target_link_libraries(usvfs_enum_test
    PRIVATE usvfs_enum GTest::gtest GTest::gtest_main
)
target_precompile_headers(usvfs_enum_test PRIVATE ${PROJECT_SOURCE_DIR}/src/shared/pch.h)
target_compile_options(usvfs_enum_test PRIVATE $<$<COMPILE_LANGUAGE:CXX>:/FI"pch.h">)
