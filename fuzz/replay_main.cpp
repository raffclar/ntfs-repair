// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
// Runs a fuzz target on saved inputs without libFuzzer. Thus each build, and Valgrind, runs the
// inputs that made a fuzzer fail before.
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <print>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size);

int main(int argc, char** argv) {
    std::size_t count = 0;
    auto run = [&](const std::filesystem::path& p) {
        std::ifstream in(p, std::ios::binary);
        const std::vector<char> bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        LLVMFuzzerTestOneInput(reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size());
        ++count;
    };
    for (int i = 1; i < argc; ++i) {
        const std::filesystem::path p(argv[i]);
        if (std::filesystem::is_directory(p)) {
            for (const auto& e : std::filesystem::directory_iterator(p)) {
                run(e.path());
            }
        } else if (std::filesystem::exists(p)) {
            run(p);
        } else {
            std::println(stderr, "{} does not exist", p.string());
            return 1;
        }
    }
    std::println("replayed {} inputs", count);
    // No inputs is an error: a wrong path must not give a pass.
    return count > 0 ? 0 : 1;
}
