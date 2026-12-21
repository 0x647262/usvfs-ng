cmake_minimum_required(VERSION 3.16)

find_package(GTest CONFIG REQUIRED)
find_package(spdlog CONFIG REQUIRED)

add_executable(usvfs_stress_worker
    stress_worker.cpp
)
usvfs_set_test_properties(usvfs_stress_worker FOLDER usvfs_stress_test)
target_link_libraries(usvfs_stress_worker
    PRIVATE shared spdlog::spdlog_header_only
)
target_precompile_headers(usvfs_stress_worker PRIVATE ${PROJECT_SOURCE_DIR}/src/shared/pch.h)
target_compile_options(usvfs_stress_worker PRIVATE $<$<COMPILE_LANGUAGE:CXX>:/FI"pch.h">)

add_executable(usvfs_stress_test
    main.cpp
)
usvfs_set_test_properties(usvfs_stress_test FOLDER usvfs_stress_test)
usvfs_target_link_usvfs(usvfs_stress_test)
target_link_libraries(usvfs_stress_test
    PRIVATE shared test_utils spdlog::spdlog_header_only GTest::gtest
)
target_precompile_headers(usvfs_stress_test PRIVATE ${PROJECT_SOURCE_DIR}/src/shared/pch.h)
target_compile_options(usvfs_stress_test PRIVATE $<$<COMPILE_LANGUAGE:CXX>:/FI"pch.h">)
add_dependencies(usvfs_stress_test usvfs_stress_worker)
