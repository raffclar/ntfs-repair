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

TEST_CASE("only a valid 8.3 name is in the Win32 and DOS namespace", "[volume]") {
    for (const auto* n : {u"README.TXT", u"readme.txt", u"LONGFI~1.TXT", u"$MFT", u"found.000", u"a", u"deep"}) {
        CAPTURE(to_utf8(n));
        CHECK(is_valid_dos_name(n));
    }
    for (const auto* n : {u"file-0000.txt", u"empty-dir", u"readme-link.txt", u"Übergröße.txt", u"A.B.C", u"ABC.",
                          u".TXT", u"a b", u"ABC.TEXT", u"a+b", u""}) {
        CAPTURE(to_utf8(n));
        CHECK_FALSE(is_valid_dos_name(n));
    }
    // Windows chkdsk said "All filenames for File ... are invalid" for names such as file-0000.txt in
    // the Win32 and DOS namespace.
    auto dev = test::make_volume({}, 8ULL << 20, true, 3);
    REQUIRE(dev.has_value());
    auto vol = Volume::open(**dev);
    REQUIRE(vol.has_value());
    auto name_space = [&](const char* path, const char* dir) -> std::pair<int, int> {
        auto ref = test::find_path(**dev, path);
        REQUIRE(ref.has_value());
        auto rec = (*vol)->read_record(ref->record());
        REQUIRE(rec.has_value());
        auto fn = FileNameAttr::parse(rec->record.find(AttrType::file_name)->value);
        REQUIRE(fn.has_value());
        auto parent = (*vol)->read_record(test::find_path(**dev, dir)->record());
        REQUIRE(parent.has_value());
        int key_ns = -1;
        for (const auto& e : walk_index(**vol, parent->record, u"$I30").entries) {
            auto k = FileNameAttr::parse(e.key);
            if (k && e.file_ref().record() == ref->record()) {
                key_ns = static_cast<int>(k->name_space);
            }
        }
        return {static_cast<int>(fn->name_space), key_ns};
    };
    // A long name without a DOS name is a POSIX name. Windows wants a DOS name for each Win32 name.
    const auto posix = static_cast<int>(FileNameSpace::posix);
    const auto both = static_cast<int>(FileNameSpace::win32_and_dos);
    CHECK(name_space("/many/file-0000.txt", "/many") == std::pair{posix, posix});
    CHECK(name_space("/empty-dir", "/") == std::pair{posix, posix});
    CHECK(name_space("/docs/notes.txt", "/docs") == std::pair{both, both});
}

TEST_CASE("a formatted volume has the $Info stream of $UpCase", "[volume]") {
    // Windows chkdsk says "bad on-disk uppercase table" without it. These are the bytes that mkntfs
    // writes for the same table.
    auto dev = test::make_volume({}, 4ULL << 20, false);
    REQUIRE(dev.has_value());
    auto vol = Volume::open(**dev);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(sysfile::upcase);
    REQUIRE(rec.has_value());
    auto info = (*vol)->read_attribute(rec->record, AttrType::data, u"$Info");
    REQUIRE(info.has_value());
    REQUIRE(info->size() == 32);
    CHECK(get<u32>(*info, 0) == 32);
    CHECK(get<u64>(*info, 8) == 0xDADC'7E77'6B1B'690CULL);
    auto table = (*vol)->read_attribute(rec->record, AttrType::data, u"");
    REQUIRE(table.has_value());
    CHECK(crc32(*table) == crc32(Upcase::build_default().to_bytes()));
}

TEST_CASE("a formatted volume has records 12 to 15 in use, as its $MFT bitmap says", "[volume]") {
    // Windows chkdsk failed with "An unspecified error occurred" in frs.cxx when these records were
    // marked in use in the $MFT bitmap but were not in use.
    auto dev = test::make_volume({}, 4ULL << 20, false);
    REQUIRE(dev.has_value());
    auto vol = Volume::open(**dev);
    REQUIRE(vol.has_value());
    for (u64 n = 12; n < 16; ++n) {
        CAPTURE(n);
        auto rec = (*vol)->read_record(n);
        REQUIRE(rec.has_value());
        CHECK(rec->record.in_use());
        CHECK(rec->record.link_count == 0);
        CHECK(rec->record.find(AttrType::standard_information) != nullptr);
        CHECK(rec->record.find(AttrType::data) != nullptr);
        CHECK(rec->record.find(AttrType::file_name) == nullptr);
    }
    for (u64 n = 24; n < 27; ++n) {
        CAPTURE(n);
        auto rec = (*vol)->read_record(n);
        REQUIRE(rec.has_value());
        CHECK((rec->record.flags & record_flags::in_extend) != 0);
    }
    auto r = check_volume(**dev);
    REQUIRE(r.has_value());
    INFO(describe(*r));
    CHECK(r->findings.empty());
}

TEST_CASE("the $AttrDef of a formatted volume gives collation rule 0 for $FILE_NAME", "[volume]") {
    // Windows chkdsk says "Errors were found in the Attribute Definition Table" for rule 1.
    auto dev = test::make_volume({}, 4ULL << 20, false);
    REQUIRE(dev.has_value());
    auto vol = Volume::open(**dev);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(sysfile::attrdef);
    REQUIRE(rec.has_value());
    auto table = (*vol)->read_attribute(rec->record, AttrType::data, u"");
    REQUIRE(table.has_value());
    bool found = false;
    for (std::size_t off = 0; off + 0xA0 <= table->size(); off += 0xA0) {
        if (get<u32>(*table, off + 0x80) == 0x30) {
            found = true;
            CHECK(get<u32>(*table, off + 0x88) == 0);
        }
    }
    CHECK(found);
}

TEST_CASE("a formatted volume has a $LogFile of the size that mkntfs gives", "[volume]") {
    // Windows chkdsk says "CHKDSK is adjusting the size of the log file" for a smaller log.
    for (const auto& [size, log] : {std::pair{3ULL << 20, 512ULL << 10}, std::pair{8ULL << 20, 2ULL << 20}}) {
        CAPTURE(size);
        auto dev = test::make_volume({}, size, false);
        REQUIRE(dev.has_value());
        auto vol = Volume::open(**dev);
        REQUIRE(vol.has_value());
        auto rec = (*vol)->read_record(sysfile::logfile);
        REQUIRE(rec.has_value());
        const auto* data = rec->record.find(AttrType::data);
        REQUIRE(data != nullptr);
        CHECK(data->data_size == log);
    }
}

TEST_CASE("the view index files of a formatted volume have the attributes that mkntfs gives", "[volume]") {
    // Windows chkdsk said "Incorrect information was detected in file record segment 18" when
    // $STANDARD_INFORMATION and $FILE_NAME had different attributes.
    auto dev = test::make_volume({}, 4ULL << 20, false);
    REQUIRE(dev.has_value());
    auto vol = Volume::open(**dev);
    REQUIRE(vol.has_value());
    for (const auto& [n, want] : {std::pair{u64{9}, 0x2000'0006U}, std::pair{u64{24}, 0x2000'0026U},
                                  std::pair{u64{25}, 0x2000'0026U}, std::pair{u64{26}, 0x2000'0026U}}) {
        CAPTURE(n);
        auto rec = (*vol)->read_record(n);
        REQUIRE(rec.has_value());
        auto si = StandardInformation::parse(rec->record.find(AttrType::standard_information)->value);
        REQUIRE(si.has_value());
        CHECK(si->file_attributes == want);
        auto fn = FileNameAttr::parse(rec->record.find(AttrType::file_name)->value);
        REQUIRE(fn.has_value());
        CHECK(fn->file_attributes == want);
    }
}

TEST_CASE("a formatted volume has the default quota record", "[volume]") {
    // Windows chkdsk says "Default quota record is missing from index $Q" without it.
    auto dev = test::make_volume({}, 4ULL << 20, false);
    REQUIRE(dev.has_value());
    auto vol = Volume::open(**dev);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(24);
    REQUIRE(rec.has_value());
    auto walk = walk_index(**vol, rec->record, u"$Q");
    CHECK(walk.findings.empty());
    REQUIRE(walk.entries.size() == 1);
    const auto& e = walk.entries.front();
    REQUIRE(e.key.size() == 4);
    CHECK(get<u32>(e.key, 0) == 1);
    REQUIRE(e.data.size() == 0x30);
    CHECK(get<u32>(e.data, 0) == 2);
    CHECK(get<u32>(e.data, 4) == 1);
    CHECK(get<u64>(e.data, 0x20) == ~u64{0});
    auto r = check_volume(**dev);
    REQUIRE(r.has_value());
    INFO(describe(*r));
    CHECK(r->findings.empty());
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
