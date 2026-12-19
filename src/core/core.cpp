// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/core.hpp"

namespace ntfs {

std::u16string read_utf16(ByteSpan buf, std::size_t off, std::size_t chars) {
    std::u16string out;
    if (!in_bounds(buf.size(), off, chars * 2)) {
        return out;
    }
    out.resize(chars);
    for (std::size_t i = 0; i < chars; ++i) {
        out[i] = static_cast<char16_t>(get<u16>(buf, off + i * 2));
    }
    return out;
}

void write_utf16(MutableByteSpan buf, std::size_t off, std::u16string_view s) {
    for (std::size_t i = 0; i < s.size(); ++i) {
        put<u16>(buf, off + i * 2, static_cast<u16>(s[i]));
    }
}

std::string to_utf8(std::u16string_view s) {
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        char32_t cp = s[i];
        if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < s.size() && s[i + 1] >= 0xDC00 && s[i + 1] <= 0xDFFF) {
            cp = 0x10000 + ((cp - 0xD800) << 10) + (s[i + 1] - 0xDC00);
            ++i;
        } else if (cp >= 0xD800 && cp <= 0xDFFF) {
            cp = 0xFFFD; // NTFS permits a surrogate without a pair, but UTF-8 cannot encode it
        }
        if (cp < 0x80) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp < 0x10000) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }
    return out;
}

std::u16string from_utf8(std::string_view s) {
    std::u16string out;
    std::size_t i = 0;
    while (i < s.size()) {
        auto c = static_cast<unsigned char>(s[i]);
        char32_t cp = 0xFFFD;
        std::size_t n = 1;
        if (c < 0x80) {
            cp = c;
        } else if ((c >> 5) == 0x6 && i + 1 < s.size()) {
            cp = static_cast<char32_t>(((c & 0x1FU) << 6U) | (static_cast<unsigned char>(s[i + 1]) & 0x3FU));
            n = 2;
        } else if ((c >> 4) == 0xE && i + 2 < s.size()) {
            cp = static_cast<char32_t>(((c & 0x0FU) << 12U) | ((static_cast<unsigned char>(s[i + 1]) & 0x3FU) << 6U) |
                                       (static_cast<unsigned char>(s[i + 2]) & 0x3FU));
            n = 3;
        } else if ((c >> 3) == 0x1E && i + 3 < s.size()) {
            cp = static_cast<char32_t>(((c & 0x07U) << 18U) | ((static_cast<unsigned char>(s[i + 1]) & 0x3FU) << 12U) |
                                       ((static_cast<unsigned char>(s[i + 2]) & 0x3FU) << 6U) |
                                       (static_cast<unsigned char>(s[i + 3]) & 0x3FU));
            n = 4;
        }
        i += n;
        if (cp >= 0x10000) {
            cp -= 0x10000;
            out.push_back(static_cast<char16_t>(0xD800 + (cp >> 10)));
            out.push_back(static_cast<char16_t>(0xDC00 + (cp & 0x3FF)));
        } else {
            out.push_back(static_cast<char16_t>(cp));
        }
    }
    return out;
}

std::string hex(ByteSpan data, std::size_t max) {
    std::string out;
    const auto n = std::min(max, data.size());
    for (std::size_t i = 0; i < n; ++i) {
        out += std::format("{:02x}", static_cast<unsigned>(data[i]));
    }
    if (n < data.size()) {
        out += "...";
    }
    return out;
}

namespace {
constexpr std::array<u32, 256> make_crc_table() {
    std::array<u32, 256> t{};
    for (u32 i = 0; i < 256; ++i) {
        u32 c = i;
        for (int k = 0; k < 8; ++k) {
            c = (c & 1U) ? 0xEDB88320U ^ (c >> 1) : c >> 1;
        }
        t[i] = c;
    }
    return t;
}
constexpr auto crc_table = make_crc_table();
} // namespace

u32 crc32(ByteSpan data, u32 seed) noexcept {
    u32 c = ~seed;
    for (auto b : data) {
        c = crc_table[(c ^ static_cast<u32>(b)) & 0xFF] ^ (c >> 8);
    }
    return ~c;
}

} // namespace ntfs
