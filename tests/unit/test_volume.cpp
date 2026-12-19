// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "support.hpp"

#include "ntfs/report.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

using namespace ntfs;

namespace {
std::string describe(const CheckResult& r) {
    std::string s;
    for (const auto& f : r.findings) {
        s += std::format("{} rec={} {}\n", code_name(f.code), f.record ? std::to_string(*f.record) : "-", f.message);
    }
    return s;
}
} // namespace

TEST_CASE("formatted and filled volumes check clean in every geometry", "[volume][slow]") {
    struct Geometry {
        u32 sector;
        u32 cluster;
        u32 record;
        u32 index;
        u64 size;
    };
    const auto g = GENERATE(Geometry{512, 512, 1024, 4096, 6ULL << 20}, Geometry{512, 1024, 1024, 4096, 8ULL << 20},
                            Geometry{512, 4096, 1024, 4096, 16ULL << 20}, Geometry{512, 8192, 1024, 4096, 16ULL << 20},
                            Geometry{512, 65536, 1024, 4096, 32ULL << 20},
                            Geometry{4096, 4096, 4096, 4096, 16ULL << 20}, Geometry{512, 2048, 1024, 2048, 8ULL << 20});
    const bool fill = GENERATE(false, true);
    CAPTURE(g.sector, g.cluster, g.record, g.index, fill);
    FormatOptions o;
    o.sector_size = g.sector;
    o.cluster_size = g.cluster;
    o.record_size = g.record;
    o.index_block_size = g.index;
    auto dev = test::make_volume(o, g.size, fill, 150);
    REQUIRE(dev.has_value());
    auto r = check_volume(**dev);
    REQUIRE(r.has_value());
    INFO(describe(*r));
    CHECK(r->completed);
    CHECK(r->findings.empty());
    CHECK(exit_code_for_check(*r) == exit_code::clean);
    if (fill) {
        CHECK(test::find_path(**dev, "/deep/a/b/c/d/e/f/g/leaf.txt").has_value());
        CHECK(test::find_path(**dev, "/MANY/FILE-0149.TXT").has_value());
        CHECK_FALSE(test::find_path(**dev, "/many/file-0150.txt").has_value());
    }
}

TEST_CASE("a filled volume reads back its files", "[volume]") {
    auto dev = test::make_volume({}, 8ULL << 20, true, 20);
    REQUIRE(dev.has_value());
    auto vol = Volume::open(**dev);
    REQUIRE(vol.has_value());
    auto ref = test::find_path(**dev, "/docs/readme.txt");
    REQUIRE(ref.has_value());
    auto rec = (*vol)->read_record(ref->record());
    REQUIRE(rec.has_value());
    auto data = (*vol)->read_attribute(rec->record, AttrType::data, u"");
    REQUIRE(data.has_value());
    CHECK(std::string(reinterpret_cast<const char*>(data->data()), data->size()) == "ntfs-chkdsk test volume\n");
    auto ads = (*vol)->read_attribute(rec->record, AttrType::data, u"Zone.Identifier");
    REQUIRE(ads.has_value());
    CHECK(ads->size() == 26);
    CHECK(rec->record.link_count == 3);

    auto sparse = test::find_path(**dev, "/sparse.bin");
    REQUIRE(sparse.has_value());
    auto srec = (*vol)->read_record(sparse->record());
    auto sdata = (*vol)->read_attribute(srec->record, AttrType::data, u"");
    REQUIRE(sdata.has_value());
    CHECK(sdata->size() == 1024 * 1024);
    CHECK(std::ranges::all_of(*sdata, [](std::byte b) { return b == std::byte{0}; }));
}

TEST_CASE("the writer grows a full $MFT", "[volume]") {
    FormatOptions o;
    o.mft_records = 32;
    auto dev = test::make_volume(o, 8ULL << 20, false);
    REQUIRE(dev.has_value());
    REQUIRE(test::populate(**dev, 150).has_value());
    auto vol = Volume::open(**dev);
    REQUIRE(vol.has_value());
    CHECK((*vol)->mft_record_count() > 150);
    auto r = check_volume(**dev);
    REQUIRE(r.has_value());
    INFO(describe(*r));
    CHECK(r->findings.empty());
    CHECK(test::find_path(**dev, "/many/file-0149.txt").has_value());
}

TEST_CASE("the VHD wrapper round-trips", "[volume]") {
    auto dev = test::make_volume({}, 4ULL << 20, false);
    REQUIRE(dev.has_value());
    const auto vhd = test::to_vhd((*dev)->data());
    CHECK(vhd.size() == (4ULL << 20) + (1ULL << 20) + 512);
    auto back = test::from_vhd(vhd);
    REQUIRE(back.has_value());
    CHECK(*back == (*dev)->data());
}

TEST_CASE("SHA-256 matches the FIPS test vectors", "[support]") {
    CHECK(test::sha256_hex({}) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    const std::string abc = "abc";
    CHECK(test::sha256_hex(std::as_bytes(std::span(abc))) ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}
