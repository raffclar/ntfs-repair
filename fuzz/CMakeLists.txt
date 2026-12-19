# libFuzzer targets. Configure with the "fuzz" preset (clang only).
foreach(name IN ITEMS fuzz_record fuzz_index fuzz_runlist fuzz_volume fuzz_parsers)
    add_executable(${name} ${name}.cpp)
    target_link_libraries(${name} PRIVATE ntfschk::core)
    target_compile_options(${name} PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(${name} PRIVATE -fsanitize=fuzzer,address,undefined)
endforeach()

# The volume fuzzer mutates patches on a real formatted volume, so it needs the test support.
target_link_libraries(fuzz_volume PRIVATE ntfschk_test_support)
