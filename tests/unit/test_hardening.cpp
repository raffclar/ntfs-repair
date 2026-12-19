// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
// Regression tests for the findings of the 2026-12-19 review.
#include "support.hpp"

#include "ntfs/repair.hpp"

#include <catch2/catch_test_macros.hpp>

using namespace ntfs;

namespace {
std::unique_ptr<MemoryDevice> volume(u32 cluster = 4096, u64 size = 8ULL << 20, unsigned many = 40) {
    FormatOptions o;
    o.cluster_size = cluster;
    auto dev = test::make_volume(o, size, true, many);
    REQUIRE(dev.has_value());
    return std::move(*dev);
}

Bytes record_bytes(MemoryDevice& dev, u64 n) {
    auto vol = Volume::open(dev);
    REQUIRE(vol.has_value());
    auto raw = (*vol)->read_record_raw(n);
    REQUIRE(raw.has_value());
    return *raw;
}

} // namespace

TEST_CASE("the mirror repair writes only records 0 to 3", "[hardening]") {
    auto dev = volume(65536, 32ULL << 20);
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    const u64 mirror = (*vol)->boot().mftmirr_lcn * (*vol)->cluster_size();
    const u32 rs = (*vol)->record_size();
    // A stale copy of the root directory in the mirror, and one changed byte in the $LogFile copy.
    const Bytes junk(64, std::byte{0x5A});
    REQUIRE(dev->write(mirror + sysfile::root * rs + 0x200, junk).has_value());
    REQUIRE(dev->write(mirror + sysfile::logfile * rs + 0x100, Bytes{std::byte{0x5A}}).has_value());
    const Bytes root = record_bytes(*dev, sysfile::root);
    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    CHECK(record_bytes(*dev, sysfile::root) == root);
}
