// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/boot.hpp"

#include <catch2/catch_test_macros.hpp>

using namespace ntfs;

namespace {
Bytes good_sector() {
    BootSector bs;
    bs.bytes_per_sector = 512;
    bs.raw_sectors_per_cluster = 8;
    bs.cluster_size = 4096;
    bs.total_sectors = 2'000'000;
    bs.mft_lcn = 4;
    bs.mftmirr_lcn = 100'000;
    bs.raw_clusters_per_mft_record = -10;
    bs.raw_clusters_per_index_block = 1;
    bs.serial = 0xABCD;
    Bytes s(512);
    serialize_boot_sector(bs, s);
    return s;
}
} // namespace

TEST_CASE("a boot sector round-trips", "[boot]") {
    auto s = good_sector();
    auto bs = parse_boot_sector(s);
    REQUIRE(bs.has_value());
    CHECK(bs->cluster_size == 4096);
    CHECK(bs->mft_record_size == 1024);
    CHECK(bs->index_block_size == 4096);
    CHECK(bs->total_clusters() == 250'000);
    CHECK(bs->serial == 0xABCD);
}

TEST_CASE("large clusters use the power-of-two encoding", "[boot]") {
    auto s = good_sector();
    put<u8>(s, 0x0D, 0xF4); // 2^12 sectors = 2 MiB clusters
    put<u64>(s, 0x38, 10);  // the $MFTMirr LCN must be below the new, smaller cluster count
    put<u8>(s, 0x44, 0xF4); // 4 KiB index blocks (a negative value -n is 2^n bytes)
    auto bs = parse_boot_sector(s);
    REQUIRE(bs.has_value());
    CHECK(bs->cluster_size == 2U * 1024 * 1024);
    put<u8>(s, 0x0D, 0xE0); // 2^32: too large
    CHECK_FALSE(parse_boot_sector(s).has_value());
}

TEST_CASE("invalid boot sectors are rejected", "[boot]") {
    auto mutate = [](auto fn) {
        auto s = good_sector();
        fn(s);
        return parse_boot_sector(s).has_value();
    };
    CHECK_FALSE(mutate([](Bytes& s) { s[3] = std::byte{'X'}; }));
    CHECK_FALSE(mutate([](Bytes& s) { put<u16>(s, 0x0B, 500); }));
    CHECK_FALSE(mutate([](Bytes& s) { put<u8>(s, 0x0D, 3); }));
    CHECK_FALSE(mutate([](Bytes& s) { put<u64>(s, 0x28, 0); }));
    CHECK_FALSE(mutate([](Bytes& s) { put<u64>(s, 0x30, 1'000'000'000); }));
    CHECK_FALSE(mutate([](Bytes& s) { put<u8>(s, 0x40, 0x80); }));
    CHECK_FALSE(mutate([](Bytes& s) { put<u8>(s, 0x44, 0); }));
    std::vector<BootProblem> problems;
    auto s = good_sector();
    put<u16>(s, 0x1FE, 0);
    CHECK(parse_boot_sector(s, &problems).has_value());
    CHECK(problems.size() == 1);
}
