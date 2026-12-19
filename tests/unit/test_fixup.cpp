// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/fixup.hpp"

#include <catch2/catch_test_macros.hpp>

using namespace ntfs;

namespace {
Bytes protected_block(std::size_t size) {
    Bytes b(size);
    put<u32>(b, 0, magic_file);
    put<u16>(b, 4, 0x30);
    put<u16>(b, 6, static_cast<u16>(size / 512 + 1));
    for (std::size_t i = 0x40; i < size; ++i) {
        b[i] = static_cast<std::byte>(i * 7);
    }
    return b;
}
} // namespace

TEST_CASE("fixups round-trip and restore the protected bytes", "[fixup]") {
    for (std::size_t size : {1024U, 4096U}) {
        auto b = protected_block(size);
        const Bytes original = b;
        REQUIRE(prepare_fixups(b).has_value());
        CHECK(get<u16>(b, 510) == get<u16>(b, 0x30));
        REQUIRE(apply_fixups(b).has_value());
        // The update sequence number changed. All other bytes are the same.
        for (std::size_t i = 0; i < size; ++i) {
            if (i != 0x30 && i != 0x31 && !(i >= 0x32 && i < 0x30 + 2 * (size / 512 + 1))) {
                CHECK(b[i] == original[i]);
            }
        }
    }
}

TEST_CASE("a torn sector is detected", "[fixup]") {
    auto b = protected_block(1024);
    REQUIRE(prepare_fixups(b).has_value());
    b[1022] ^= std::byte{1};
    CHECK_FALSE(apply_fixups(b).has_value());
}

TEST_CASE("invalid update sequence headers are rejected", "[fixup]") {
    auto b = protected_block(1024);
    put<u16>(b, 6, 7);
    CHECK_FALSE(apply_fixups(b).has_value());
    b = protected_block(1024);
    put<u16>(b, 4, 0x3FF);
    CHECK_FALSE(apply_fixups(b).has_value());
    Bytes small(100);
    CHECK_FALSE(apply_fixups(small).has_value());
}

TEST_CASE("the update sequence number skips 0 and 0xFFFF", "[fixup]") {
    auto b = protected_block(1024);
    put<u16>(b, 0x30, 0xFFFE);
    REQUIRE(prepare_fixups(b).has_value());
    CHECK(get<u16>(b, 0x30) == 1);
}
