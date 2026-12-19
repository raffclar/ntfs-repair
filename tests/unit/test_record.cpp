// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "support.hpp"

#include "ntfs/attrs.hpp"
#include "ntfs/fixup.hpp"
#include "ntfs/record.hpp"

#include <catch2/catch_test_macros.hpp>

using namespace ntfs;

TEST_CASE("every record of a volume survives a parse and serialize", "[record]") {
    auto dev = test::make_volume({}, 8ULL << 20);
    REQUIRE(dev.has_value());
    auto vol = Volume::open(**dev);
    REQUIRE(vol.has_value());
    u64 checked = 0;
    for (u64 n = 0; n < (*vol)->mft_record_count(); ++n) {
        auto raw = (*vol)->read_record_raw(n);
        REQUIRE(raw.has_value());
        Bytes fixed = *raw;
        REQUIRE(apply_fixups(fixed).has_value());
        auto p = parse_record(fixed, n, (*vol)->cluster_count());
        REQUIRE(p.has_value());
        CHECK(p->findings.empty());
        auto again = serialize_record(p->record, (*vol)->record_size());
        REQUIRE(again.has_value());
        REQUIRE(apply_fixups(*again).has_value());
        // The serializer must make the same bytes that the parser read. The update sequence
        // number increases by one, so compare after the fixups.
        CHECK(std::equal(fixed.begin() + 0x38, fixed.begin() + get<u32>(fixed, 0x18), again->begin() + 0x38));
        ++checked;
    }
    CHECK(checked >= 128);
}

TEST_CASE("record parser rejects damaged headers", "[record]") {
    MftRecord r;
    r.number = 30;
    r.flags = record_flags::in_use;
    Attribute a;
    a.type = AttrType::data;
    a.value = Bytes(10);
    r.attrs.push_back(a);
    r.next_instance = 1;
    auto raw = serialize_record(r, 1024);
    REQUIRE(raw.has_value());
    REQUIRE(apply_fixups(*raw).has_value());
    REQUIRE(parse_record(*raw, 30, 0).has_value());

    auto bad = *raw;
    put<u32>(bad, 0x18, 2000); // bytes in use > allocated
    CHECK_FALSE(parse_record(bad, 30, 0).has_value());
    bad = *raw;
    put<u16>(bad, 0x14, 0x3); // the first attribute is not aligned
    CHECK_FALSE(parse_record(bad, 30, 0).has_value());
    bad = *raw;
    put<u32>(bad, 0, 0x44414142); // BAAD
    CHECK_FALSE(parse_record(bad, 30, 0).has_value());

    bad = *raw;
    put<u32>(bad, 0x38 + 4, 0x10000); // the attribute goes past the end of the record
    auto p = parse_record(bad, 30, 0);
    REQUIRE(p.has_value());
    CHECK_FALSE(p->record.attrs_complete);
    CHECK(p->findings.front().code == Code::attr_header_invalid);

    bad = *raw;
    put<u16>(bad, 0x38 + 0x0E, 9); // the instance tag is above next_instance
    p = parse_record(bad, 30, 0);
    REQUIRE(p.has_value());
    CHECK(p->findings.front().code == Code::attr_instance_too_large);

    p = parse_record(*raw, 31, 0);
    REQUIRE(p.has_value());
    CHECK(p->findings.front().code == Code::record_number_mismatch);
}

TEST_CASE("typed attribute values round-trip", "[record]") {
    FileNameAttr fn;
    fn.parent = FileRef(5, 5);
    fn.name = u"Übergröße.txt";
    fn.name_space = FileNameSpace::win32;
    fn.data_size = 123;
    auto back = FileNameAttr::parse(fn.serialize());
    REQUIRE(back.has_value());
    CHECK(back->name == fn.name);
    CHECK(back->parent == fn.parent);
    CHECK(back->data_size == 123);

    Bytes bad = fn.serialize();
    put<u8>(bad, 0x40, 200); // the name is longer than the value
    CHECK_FALSE(FileNameAttr::parse(bad).has_value());

    StandardInformation si;
    si.security_id = 0x105;
    CHECK(StandardInformation::parse(si.serialize())->security_id == 0x105);

    std::vector<AttrListEntry> list{{AttrType::data, 0, 7, FileRef(40, 2), 3, u"stream"},
                                    {AttrType::file_name, 0, 0, FileRef(41, 1), 1, {}}};
    auto parsed = parse_attribute_list(serialize_attribute_list(list));
    REQUIRE(parsed.has_value());
    REQUIRE(parsed->size() == 2);
    CHECK((*parsed)[0].name == u"stream");
    CHECK((*parsed)[0].lowest_vcn == 7);
    CHECK((*parsed)[1].ref == FileRef(41, 1));
}
