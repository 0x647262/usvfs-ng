cmake_minimum_required(VERSION 3.16)

find_package(GTest CONFIG REQUIRED)
find_path(DETOURS_INCLUDE_DIRS "detours/detours.h" REQUIRED)
find_library(DETOURS_LIBRARY NAMES detours REQUIRED)

add_executable(detours_engine_test
    main.cpp
    ${PROJECT_SOURCE_DIR}/src/usvfs_dll/detours_engine.cpp
)
usvfs_set_test_properties(detours_engine_test FOLDER detours_engine_test)
target_include_directories(detours_engine_test
    PRIVATE ${PROJECT_SOURCE_DIR}/src/usvfs_dll ${DETOURS_INCLUDE_DIRS}
)
target_link_libraries(detours_engine_test
    PRIVATE shared ${DETOURS_LIBRARY} GTest::gtest GTest::gtest_main
)
target_precompile_headers(detours_engine_test PRIVATE ${PROJECT_SOURCE_DIR}/src/shared/pch.h)
target_compile_options(detours_engine_test PRIVATE $<$<COMPILE_LANGUAGE:CXX>:/FI"pch.h">)
