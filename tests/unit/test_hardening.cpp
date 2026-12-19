// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
// Regression tests for the findings of the 2026-12-19 review.
#include "support.hpp"

#include "ntfs/fixup.hpp"
#include "ntfs/logfile.hpp"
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

TEST_CASE("runs outside the volume cause no I/O", "[hardening]") {
    auto dev = volume();
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    const u64 clusters = (*vol)->cluster_count();
    // A length of 2^52 clusters makes the byte count wrap to 0 with 4 KiB clusters.
    const Run huge{0, 10, u64{1} << 52};
    CHECK_FALSE((*vol)->read_runs(std::span(&huge, 1), 0, 4096).has_value());
    // LCN 2^52 + 3 times 4 KiB wraps to the offset of cluster 3.
    const Run wrap{0, static_cast<i64>((u64{1} << 52) + 3), 1};
    CHECK_FALSE((*vol)->read_runs(std::span(&wrap, 1), 0, 4096).has_value());
    const Run last{0, static_cast<i64>(clusters - 1), 2};
    CHECK_FALSE((*vol)->read_runs(std::span(&last, 1), 0, 8192).has_value());
    const Run top{0, std::numeric_limits<i64>::max() - 1, 4};
    CHECK_FALSE(runlist_lookup(std::span(&top, 1), 3).has_value());
}

namespace {
Bytes restart_page(u64 lsn, bool clean) {
    Bytes page(4096);
    put<u32>(page, 0, magic_rstr);
    put<u16>(page, 4, 0x1E);
    put<u16>(page, 6, 9);
    put<u32>(page, 0x10, 4096);
    put<u32>(page, 0x14, 4096);
    put<u16>(page, 0x18, 0x30);
    put<u64>(page, 0x30, lsn);
    put<u16>(page, 0x3C, clean ? 0xFFFF : 0);
    put<u16>(page, 0x3E, 0);
    REQUIRE(prepare_fixups(page).has_value());
    return page;
}

LogFileState log_state(const Bytes& a, const Bytes& b) {
    Bytes head = a;
    head.insert(head.end(), b.begin(), b.end());
    return inspect_logfile(head).state;
}
} // namespace

TEST_CASE("the newer $LogFile restart page decides", "[hardening]") {
    CHECK(log_state(restart_page(1, true), restart_page(2, false)) == LogFileState::unclean);
    CHECK(log_state(restart_page(2, false), restart_page(1, true)) == LogFileState::unclean);
    CHECK(log_state(restart_page(2, true), restart_page(1, false)) == LogFileState::clean);
    CHECK(log_state(restart_page(5, true), restart_page(5, false)) == LogFileState::unclean);
}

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
