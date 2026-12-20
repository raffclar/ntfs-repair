// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/core.hpp"
#include "ntfs/upcase.hpp"

#include <catch2/catch_test_macros.hpp>

using namespace ntfs;

TEST_CASE("little-endian reads are bounds checked", "[bytes]") {
    const Bytes b{std::byte{1}, std::byte{2}, std::byte{3}};
    CHECK(read_le<u16>(b, 0).value() == 0x0201);
    CHECK_FALSE(read_le<u32>(b, 0).has_value());
    CHECK_FALSE(read_le<u8>(b, 3).has_value());
    CHECK_FALSE(read_le<u8>(b, ~std::size_t{0}).has_value());
}

TEST_CASE("file references split record and sequence", "[bytes]") {
    const FileRef r(0x0000'1234'5678'9ABCULL, 0xBEEF);
    CHECK(r.record() == 0x1234'5678'9ABCULL);
    CHECK(r.sequence() == 0xBEEF);
}

TEST_CASE("UTF-8 and UTF-16 conversions round-trip", "[bytes]") {
    const std::string s = "plain, Übergröße, 日本, 😀";
    CHECK(to_utf8(from_utf8(s)) == s);
    CHECK(from_utf8("😀").size() == 2);
    // NTFS names can hold a surrogate without a pair. It becomes U+FFFD in UTF-8.
    CHECK(to_utf8(std::u16string(1, char16_t{0xD800})) == "\xEF\xBF\xBD");
}

TEST_CASE("CRC-32 matches the IEEE check value", "[bytes]") {
    const std::string s = "123456789";
    CHECK(crc32(std::as_bytes(std::span(s))) == 0xCBF43926U);
}

TEST_CASE("file name collation sorts like NTFS", "[upcase]") {
    const auto up = Upcase::build_default();
    CHECK(up.compare_names(u"abc", u"ABD") < 0);
    CHECK(up.compare_names(u"ABC", u"abc") < 0); // equal in upper case, so the code units decide
    CHECK(up.compare_names(u"abc", u"abc") == 0);
    CHECK(up.compare_names(u"ab", u"abc") < 0);
    CHECK(up.compare_names(u"_", u"a") > 0); // '_' (0x5F) sorts after 'A' (0x41)
    CHECK(up.names_equal_ignore_case(u"Übergröße", u"ÜBERGRÖßE"));
    CHECK(up.validate().empty());
    auto again = Upcase::from_bytes(up.to_bytes());
    REQUIRE(again.has_value());
    CHECK(again->up(u'z') == u'Z');
    CHECK_FALSE(Upcase::from_bytes(Bytes(100)).has_value());
}

TEST_CASE("the default $UpCase table is the table that Windows accepts", "[upcase]") {
    // Windows chkdsk said "bad on-disk uppercase table" for the old table. mkntfs writes this table,
    // and Windows accepts it.
    const auto up = Upcase::build_default();
    CHECK(crc32(up.to_bytes()) == 0xCEE8CFFAU);
    CHECK(up.up(char16_t{0x0250}) == char16_t{0x2C6F});
    CHECK(up.up(char16_t{0x2C65}) == char16_t{0x023A});
    CHECK(up.up(char16_t{0xA78C}) == char16_t{0xA78B});
    // These code points have no upper case in the table.
    CHECK(up.up(char16_t{0x03C2}) == char16_t{0x03C2});
    CHECK(up.up(char16_t{0x0525}) == char16_t{0x0525});
    CHECK(up.up(char16_t{0x1E9B}) == char16_t{0x1E9B});
    CHECK(up.up(char16_t{0xA661}) == char16_t{0xA661});
}
