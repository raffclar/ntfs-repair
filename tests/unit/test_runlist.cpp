// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/runlist.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <random>

using namespace ntfs;

namespace {
Bytes bytes(std::initializer_list<int> v) {
    Bytes b;
    for (int x : v) {
        b.push_back(static_cast<std::byte>(x));
    }
    return b;
}
} // namespace

TEST_CASE("mapping pairs decode", "[runlist]") {
    // 0x21: 1 length byte, 2 offset bytes. Then a sparse run, then a run with a negative offset.
    const auto mp = bytes({0x21, 0x10, 0x00, 0x01, 0x01, 0x05, 0x11, 0x04, 0xF0, 0x00});
    auto r = decode_runlist(mp, 0);
    REQUIRE(r.has_value());
    REQUIRE(r->size() == 3);
    CHECK((*r)[0] == Run{0, 0x100, 0x10});
    CHECK((*r)[1] == Run{0x10, -1, 5});
    CHECK((*r)[2] == Run{0x15, 0x100 - 0x10, 4});
    CHECK(runlist_clusters(*r) == 0x19);
    CHECK(runlist_lookup(*r, 0x11).value() == -1);
    CHECK(runlist_lookup(*r, 0x16).value() == 0xF1);
    CHECK_FALSE(runlist_lookup(*r, 0x19).has_value());
}

TEST_CASE("malformed mapping pairs are rejected", "[runlist]") {
    CHECK_FALSE(decode_runlist(bytes({0x21, 0x10}), 0).has_value());                               // truncated
    CHECK_FALSE(decode_runlist(bytes({0x21, 0x10, 0x00, 0x01}), 0).has_value());                   // no terminator
    CHECK_FALSE(decode_runlist(bytes({0x10, 0x00}), 0).has_value());                               // no length bytes
    CHECK_FALSE(decode_runlist(bytes({0x91, 0x01, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0}), 0).has_value()); // 9 bytes
    CHECK_FALSE(decode_runlist(bytes({0x11, 0x00, 0x05, 0x00}), 0).has_value());                   // zero length
    CHECK_FALSE(decode_runlist(bytes({0x11, 0xFF, 0x05, 0x00}), 0).has_value());                   // negative length
    CHECK_FALSE(decode_runlist(bytes({0x11, 0x01, 0xFB, 0x00}), 0).has_value());                   // LCN below zero
    CHECK(decode_runlist(bytes({0x00}), 0).value().empty());
}

TEST_CASE("random runlists survive an encode and decode", "[runlist]") {
    std::mt19937_64 rng(GENERATE(1U, 2U, 3U, 4U, 5U));
    RunList runs;
    u64 vcn = 0;
    const int n = static_cast<int>(rng() % 50) + 1;
    for (int i = 0; i < n; ++i) {
        Run r;
        r.vcn = vcn;
        r.length = rng() % 3 == 0 ? (rng() % (1ULL << 40)) + 1 : (rng() % 300) + 1;
        r.lcn = rng() % 5 == 0 ? -1 : static_cast<i64>(rng() % (1ULL << 46));
        vcn += r.length;
        runs.push_back(r);
    }
    auto back = decode_runlist(encode_runlist(runs), 0);
    REQUIRE(back.has_value());
    CHECK(*back == runs);
}

TEST_CASE("normalize joins contiguous runs", "[runlist]") {
    RunList r{{0, 10, 5}, {5, 15, 5}, {10, -1, 2}, {12, -1, 3}, {15, 100, 1}};
    runlist_normalize(r);
    REQUIRE(r.size() == 3);
    CHECK(r[0] == Run{0, 10, 10});
    CHECK(r[1] == Run{10, -1, 5});
}
