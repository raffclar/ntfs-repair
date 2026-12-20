find_package(Catch2 3 CONFIG REQUIRED)
find_package(zstd CONFIG REQUIRED)

if(TARGET zstd::libzstd_static)
    set(NTFSCHK_ZSTD zstd::libzstd_static)
else()
    set(NTFSCHK_ZSTD zstd::libzstd)
endif()

add_library(ntfschk_test_support STATIC support/support.cpp)
target_include_directories(ntfschk_test_support PUBLIC support)
target_link_libraries(ntfschk_test_support PUBLIC ntfschk::core ${NTFSCHK_ZSTD})
ntfschk_set_options(ntfschk_test_support)

add_executable(ntfs-fixture tools/ntfs-fixture.cpp)
target_link_libraries(ntfs-fixture PRIVATE ntfschk_test_support CLI11::CLI11)
ntfschk_set_options(ntfs-fixture)

add_executable(ntfschk-tests
    unit/test_bytes.cpp
    unit/test_runlist.cpp
    unit/test_fixup.cpp
    unit/test_boot.cpp
    unit/test_record.cpp
    unit/test_index.cpp
    unit/test_device.cpp
    unit/test_journal.cpp
    unit/test_volume.cpp
    unit/test_corruption.cpp
    unit/test_fixtures.cpp
    unit/test_robustness.cpp
    unit/test_hardening.cpp
)
target_link_libraries(ntfschk-tests PRIVATE ntfschk_test_support Catch2::Catch2WithMain)
target_compile_definitions(ntfschk-tests PRIVATE
    NTFSCHK_FIXTURES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
ntfschk_set_options(ntfschk-tests)

include(Catch)
catch_discover_tests(ntfschk-tests DISCOVERY_MODE PRE_TEST ADD_TAGS_AS_LABELS PROPERTIES TIMEOUT 900)

# End-to-end tests of the command line tool on fixture images. To test another binary, for
# example the release binary of the dist preset, set the environment variable
# NTFSCHK_CLI_UNDER_TEST when you run ctest. The test reads it when it runs, so a configure
# (also one that the build starts) cannot change the binary that it tests.
add_test(NAME cli.end_to_end
    COMMAND ${CMAKE_COMMAND}
        -DCHKDSK=$<TARGET_FILE:ntfs-chkdsk>
        -DFIXTURE=$<TARGET_FILE:ntfs-fixture>
        -DFIXTURES_DIR=${CMAKE_CURRENT_SOURCE_DIR}/fixtures
        -DWORK_DIR=${CMAKE_CURRENT_BINARY_DIR}/cli-work
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/cli_test.cmake)
set_tests_properties(cli.end_to_end PROPERTIES TIMEOUT 600 LABELS cli)

# Tests of the shell scripts. They need bash and git.
find_program(NTFSCHK_BASH bash)
find_package(Git QUIET)
if(NTFSCHK_BASH AND GIT_FOUND AND NOT WIN32)
    add_test(NAME scripts.commit_types
        COMMAND ${NTFSCHK_BASH} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/commit_types_test.sh
            ${PROJECT_SOURCE_DIR}/scripts/commit-types.sh ${CMAKE_CURRENT_BINARY_DIR}/commit-types-work)
    set_tests_properties(scripts.commit_types PROPERTIES TIMEOUT 120 LABELS scripts)
endif()

# Replays the fuzzer inputs in fuzz/regressions with every compiler, sanitizer and valgrind.
foreach(name IN ITEMS fuzz_record fuzz_index fuzz_runlist fuzz_volume fuzz_parsers)
    add_executable(replay_${name} ${PROJECT_SOURCE_DIR}/fuzz/${name}.cpp ${PROJECT_SOURCE_DIR}/fuzz/replay_main.cpp)
    target_link_libraries(replay_${name} PRIVATE ntfschk_test_support)
    ntfschk_set_options(replay_${name})
    add_test(NAME fuzz_regressions.${name}
        COMMAND replay_${name} ${PROJECT_SOURCE_DIR}/fuzz/regressions/${name})
    set_tests_properties(fuzz_regressions.${name} PROPERTIES TIMEOUT 600 LABELS fuzz)
endforeach()

# GCC -O2 gives a false -Wnull-dereference in inlined nlohmann-json code. The tool keeps the warning.
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    target_compile_options(ntfs-fixture PRIVATE -Wno-null-dereference)
    target_compile_options(ntfschk-tests PRIVATE -Wno-null-dereference)
endif()
