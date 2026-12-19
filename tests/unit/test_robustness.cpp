// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
// Random damage must never crash the checker or the repair. The repair must never make a volume
// worse. The sanitizer build also runs this test. Valgrind does not run it, because it is [slow].
#include "support.hpp"

#include "ntfs/repair.hpp"

#include <catch2/catch_test_macros.hpp>

#include <random>

using namespace ntfs;

namespace {

const Bytes& base_image() {
    static const Bytes image = [] {
        auto dev = test::make_volume({}, 4ULL << 20, true, 60);
        REQUIRE(dev.has_value());
        return (*dev)->data();
    }();
    return image;
}

// Selects offsets in the metadata. The first part of the MFT and the index blocks hold almost all
// the structures that the checker parses.
void damage(Bytes& img, std::mt19937_64& rng, u64 mft_offset, u64 mft_bytes) {
    const int edits = static_cast<int>(rng() % 8) + 1;
    for (int i = 0; i < edits; ++i) {
        u64 off = 0;
        switch (rng() % 4) {
        case 0: off = rng() % img.size(); break;
        case 1: off = rng() % 512; break;
        default: off = mft_offset + rng() % mft_bytes; break;
        }
        const u64 len = std::min<u64>(1 + rng() % 16, img.size() - off);
        for (u64 j = 0; j < len; ++j) {
            img[off + j] = rng() % 3 == 0 ? std::byte{0} : static_cast<std::byte>(rng());
        }
    }
}

} // namespace

TEST_CASE("random damage never crashes and the repair never makes things worse", "[robustness][slow]") {
    const auto& base = base_image();
    MemoryDevice probe(base);
    auto vol = Volume::open(probe);
    REQUIRE(vol.has_value());
    const u64 mft_offset = (*vol)->boot().mft_lcn * (*vol)->cluster_size();
    const u64 mft_bytes = 48ULL * (*vol)->record_size();

    const unsigned iterations = 60;
    unsigned repaired = 0;
    unsigned refused = 0;
    for (unsigned seed = 1; seed <= iterations; ++seed) {
        CAPTURE(seed);
        std::mt19937_64 rng(seed);
        Bytes img = base;
        damage(img, rng, mft_offset, mft_bytes);
        MemoryDevice dev(img);
        auto before = check_volume(dev);
        if (!before) {
            continue; // the tool cannot open this volume, so the CLI reports it and stops
        }
        OverlayDevice ov(dev);
        auto rep = repair_volume(ov, {});
        // A repair can refuse a volume, but it must say why, and it must not write.
        if (!rep) {
            INFO(rep.error().message);
            CHECK_FALSE(rep.error().message.empty());
            CHECK(dev.data() == img);
            ++refused;
            continue;
        }
        ++repaired;
        CHECK(dev.data() == img);
        auto after = check_volume(ov);
        REQUIRE(after.has_value());
        CHECK(after->count_at_least(Severity::error) <= before->count_at_least(Severity::error));
        // When a repair says that the volume is clean, the volume must be clean.
        if (rep->clean) {
            CHECK(after->count_at_least(Severity::minor) == 0);
        }
    }
    // Most damage is in records that the repair can free or rebuild. If most repairs fail, the
    // test checks almost nothing.
    INFO(std::format("{} repaired, {} refused", repaired, refused));
    CHECK(repaired >= iterations / 2);
    WARN(std::format("{} repaired, {} refused", repaired, refused));
}

TEST_CASE("truncated images are rejected without a crash", "[robustness]") {
    const auto& base = base_image();
    for (std::size_t size :
         {std::size_t{0}, std::size_t{511}, std::size_t{512}, std::size_t{4096}, std::size_t{65536}, base.size() / 2}) {
        CAPTURE(size);
        MemoryDevice dev(Bytes(base.begin(), base.begin() + static_cast<std::ptrdiff_t>(size)));
        auto r = check_volume(dev);
        if (r) {
            CHECK(r->count_at_least(Severity::error) > 0);
        }
    }
}
