// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/upcase.hpp"

namespace ntfs {

Upcase::Upcase() : table_(entries) {
    for (std::size_t i = 0; i < entries; ++i) {
        table_[i] = static_cast<char16_t>(i);
    }
}

Result<Upcase> Upcase::from_bytes(ByteSpan data) {
    if (data.size() != byte_size) {
        return failf(Errc::corrupt, "$UpCase is {} bytes, expected {}", data.size(), byte_size);
    }
    Upcase u;
    for (std::size_t i = 0; i < entries; ++i) {
        u.table_[i] = static_cast<char16_t>(get<u16>(data, i * 2));
    }
    return u;
}

Upcase Upcase::build_default() {
    Upcase u;
    // In these ranges, upper = lower + delta for each code point in [first, last).
    struct Range {
        char16_t first;
        char16_t last;
        int delta;
    };
    static constexpr Range ranges[] = {
        {0x0061, 0x007B, -32},   {0x00E0, 0x00F7, -32}, {0x00F8, 0x00FF, -32}, {0x0256, 0x0258, -205},
        {0x028A, 0x028C, -217},  {0x037B, 0x037E, 130}, {0x03AC, 0x03AD, -38}, {0x03AD, 0x03B0, -37},
        {0x03B1, 0x03C2, -32},   {0x03C3, 0x03CC, -32}, {0x03CC, 0x03CD, -64}, {0x03CD, 0x03CF, -63},
        {0x0430, 0x0450, -32},   {0x0450, 0x0460, -80}, {0x0561, 0x0587, -48}, {0x1F00, 0x1F08, 8},
        {0x1F10, 0x1F16, 8},     {0x1F20, 0x1F28, 8},   {0x1F30, 0x1F38, 8},   {0x1F40, 0x1F46, 8},
        {0x1F60, 0x1F68, 8},     {0x1F70, 0x1F72, 74},  {0x1F72, 0x1F76, 86},  {0x1F76, 0x1F78, 100},
        {0x1F78, 0x1F7A, 128},   {0x1F7A, 0x1F7C, 112}, {0x1F7C, 0x1F7E, 126}, {0x1F80, 0x1F88, 8},
        {0x1F90, 0x1F98, 8},     {0x1FA0, 0x1FA8, 8},   {0x1FB0, 0x1FB2, 8},   {0x1FD0, 0x1FD2, 8},
        {0x1FE0, 0x1FE2, 8},     {0x2170, 0x2180, -16}, {0x24D0, 0x24EA, -26}, {0x2C30, 0x2C5F, -48},
        {0x2D00, 0x2D26, -7264}, {0xFF41, 0xFF5B, -32},
    };
    for (const auto& r : ranges) {
        for (u32 c = r.first; c < r.last; ++c) {
            u.table_[c] = static_cast<char16_t>(static_cast<int>(c) + r.delta);
        }
    }
    // In these ranges, each even code point is the upper case of the odd code point after it.
    struct Pairs {
        char16_t first;
        char16_t last;
    };
    static constexpr Pairs pairs[] = {
        {0x0100, 0x012F}, {0x0132, 0x0137}, {0x014A, 0x0177}, {0x0182, 0x0185}, {0x01A0, 0x01A5},
        {0x01DE, 0x01EF}, {0x01F8, 0x021F}, {0x0222, 0x0233}, {0x03D8, 0x03EF}, {0x0460, 0x0481},
        {0x048A, 0x04BF}, {0x04D0, 0x0524}, {0x1E00, 0x1E95}, {0x1EA0, 0x1EFF}, {0x2C80, 0x2CE3},
        {0xA640, 0xA660}, {0xA662, 0xA66D}, {0xA680, 0xA697}, {0xA722, 0xA72F}, {0xA732, 0xA76F},
    };
    for (const auto& p : pairs) {
        for (u32 c = p.first; c < p.last; c += 2) {
            u.table_[c + 1] = static_cast<char16_t>(c);
        }
    }
    // In these ranges, each odd code point is the upper case of the even code point after it.
    static constexpr Pairs odd_pairs[] = {{0x01CD, 0x01DC}, {0x0139, 0x0148}, {0x0179, 0x017E}, {0x04C1, 0x04CE}};
    for (const auto& p : odd_pairs) {
        for (u32 c = p.first; c < p.last; c += 2) {
            u.table_[c + 1] = static_cast<char16_t>(c);
        }
    }
    struct One {
        char16_t lower;
        char16_t upper;
    };
    static constexpr One ones[] = {
        {0x00FF, 0x0178},
        {0x0180, 0x0243},
        {0x0183, 0x0182},
        {0x0185, 0x0184},
        {0x0188, 0x0187},
        {0x018C, 0x018B},
        {0x0192, 0x0191},
        {0x0195, 0x01F6},
        {0x0199, 0x0198},
        {0x019A, 0x023D},
        {0x019E, 0x0220},
        {0x01A8, 0x01A7},
        {0x01AD, 0x01AC},
        {0x01B0, 0x01AF},
        {0x01B4, 0x01B3},
        {0x01B6, 0x01B5},
        {0x01B9, 0x01B8},
        {0x01BD, 0x01BC},
        {0x01BF, 0x01F7},
        {0x01C6, 0x01C4},
        {0x01C9, 0x01C7},
        {0x01CC, 0x01CA},
        {0x01DD, 0x018E},
        {0x01F3, 0x01F1},
        {0x01F5, 0x01F4},
        {0x0253, 0x0181},
        {0x0254, 0x0186},
        {0x0259, 0x018F},
        {0x025B, 0x0190},
        {0x0260, 0x0193},
        {0x0263, 0x0194},
        {0x0268, 0x0197},
        {0x0269, 0x0196},
        {0x026F, 0x019C},
        {0x0272, 0x019D},
        {0x0275, 0x019F},
        {0x0280, 0x01A6},
        {0x0283, 0x01A9},
        {0x0288, 0x01AE},
        {0x0289, 0x0244},
        {0x028C, 0x0245},
        {0x0292, 0x01B7},
        {0x1FB3, 0x1FBC},
        {0x1FC3, 0x1FCC},
        {0x1FE5, 0x1FEC},
        {0x1FF3, 0x1FFC},
        {0x214E, 0x2132},
        {0x2184, 0x2183},
        // The Unicode case pairs that Windows added after the ranges above.
        {0x023C, 0x023B},
        {0x0242, 0x0241},
        {0x0247, 0x0246},
        {0x0249, 0x0248},
        {0x024B, 0x024A},
        {0x024D, 0x024C},
        {0x024F, 0x024E},
        {0x0250, 0x2C6F},
        {0x0251, 0x2C6D},
        {0x026B, 0x2C62},
        {0x0271, 0x2C6E},
        {0x027D, 0x2C64},
        {0x0371, 0x0370},
        {0x0373, 0x0372},
        {0x0377, 0x0376},
        {0x03D7, 0x03CF},
        {0x03F2, 0x03F9},
        {0x03F8, 0x03F7},
        {0x03FB, 0x03FA},
        {0x04CF, 0x04C0},
        {0x1D79, 0xA77D},
        {0x1D7D, 0x2C63},
        {0x1F51, 0x1F59},
        {0x1F53, 0x1F5B},
        {0x1F55, 0x1F5D},
        {0x1F57, 0x1F5F},
        {0x2C61, 0x2C60},
        {0x2C65, 0x023A},
        {0x2C66, 0x023E},
        {0x2C68, 0x2C67},
        {0x2C6A, 0x2C69},
        {0x2C6C, 0x2C6B},
        {0x2C73, 0x2C72},
        {0x2C76, 0x2C75},
        {0xA77A, 0xA779},
        {0xA77C, 0xA77B},
        {0xA77F, 0xA77E},
        {0xA781, 0xA780},
        {0xA783, 0xA782},
        {0xA785, 0xA784},
        {0xA787, 0xA786},
        {0xA78C, 0xA78B},
    };
    for (const auto& o : ones) {
        u.table_[o.lower] = o.upper;
    }
    return u;
}

Bytes Upcase::default_info() {
    Bytes b(32);
    put<u32>(b, 0, 32);
    put<u64>(b, 8, 0xDADC'7E77'6B1B'690CULL);
    return b;
}

Bytes Upcase::to_bytes() const {
    Bytes b(byte_size);
    for (std::size_t i = 0; i < entries; ++i) {
        put<u16>(b, i * 2, static_cast<u16>(table_[i]));
    }
    return b;
}

std::vector<std::string> Upcase::validate() const {
    std::vector<std::string> out;
    for (char16_t c = u'a'; c <= u'z'; ++c) {
        if (table_[c] != c - 32) {
            out.push_back(std::format("$UpCase maps U+{:04X} to U+{:04X} instead of U+{:04X}", static_cast<unsigned>(c),
                                      static_cast<unsigned>(table_[c]), static_cast<unsigned>(c - 32)));
        }
    }
    for (char16_t c = 0; c < 0x61; ++c) {
        if (table_[c] != c) {
            out.push_back(std::format("$UpCase changes U+{:04X}, which has no case", static_cast<unsigned>(c)));
        }
    }
    return out;
}

int Upcase::compare_names(std::u16string_view a, std::u16string_view b) const noexcept {
    const std::size_t n = std::min(a.size(), b.size());
    int exact = 0;
    for (std::size_t i = 0; i < n; ++i) {
        const char16_t ua = table_[a[i]];
        const char16_t ub = table_[b[i]];
        if (ua != ub) {
            return ua < ub ? -1 : 1;
        }
        if (exact == 0 && a[i] != b[i]) {
            exact = a[i] < b[i] ? -1 : 1;
        }
    }
    if (a.size() != b.size()) {
        return a.size() < b.size() ? -1 : 1;
    }
    return exact;
}

bool Upcase::names_equal_ignore_case(std::u16string_view a, std::u16string_view b) const noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (table_[a[i]] != table_[b[i]]) {
            return false;
        }
    }
    return true;
}

} // namespace ntfs
