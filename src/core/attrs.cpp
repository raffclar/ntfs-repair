// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/attrs.hpp"

#include <algorithm>
#include <chrono>

namespace ntfs {

Result<StandardInformation> StandardInformation::parse(ByteSpan v) {
    if (v.size() < 0x30) {
        return failf(Errc::corrupt, "$STANDARD_INFORMATION is {} bytes, at least 48 are needed", v.size());
    }
    StandardInformation si;
    si.creation_time = get<u64>(v, 0);
    si.modification_time = get<u64>(v, 8);
    si.mft_modification_time = get<u64>(v, 0x10);
    si.access_time = get<u64>(v, 0x18);
    si.file_attributes = get<u32>(v, 0x20);
    si.max_versions = get<u32>(v, 0x24);
    si.version = get<u32>(v, 0x28);
    si.class_id = get<u32>(v, 0x2C);
    si.extended = v.size() >= 0x48;
    if (si.extended) {
        si.owner_id = get<u32>(v, 0x30);
        si.security_id = get<u32>(v, 0x34);
        si.quota_charged = get<u64>(v, 0x38);
        si.usn = get<u64>(v, 0x40);
    }
    return si;
}

Bytes StandardInformation::serialize() const {
    Bytes b(extended ? 0x48 : 0x30);
    MutableByteSpan s(b);
    put<u64>(s, 0, creation_time);
    put<u64>(s, 8, modification_time);
    put<u64>(s, 0x10, mft_modification_time);
    put<u64>(s, 0x18, access_time);
    put<u32>(s, 0x20, file_attributes);
    put<u32>(s, 0x24, max_versions);
    put<u32>(s, 0x28, version);
    put<u32>(s, 0x2C, class_id);
    if (extended) {
        put<u32>(s, 0x30, owner_id);
        put<u32>(s, 0x34, security_id);
        put<u64>(s, 0x38, quota_charged);
        put<u64>(s, 0x40, usn);
    }
    return b;
}

Result<FileNameAttr> FileNameAttr::parse(ByteSpan v) {
    if (v.size() < header_size) {
        return failf(Errc::corrupt, "$FILE_NAME is {} bytes, at least 66 are needed", v.size());
    }
    FileNameAttr f;
    f.parent = FileRef(get<u64>(v, 0));
    f.creation_time = get<u64>(v, 8);
    f.modification_time = get<u64>(v, 0x10);
    f.mft_modification_time = get<u64>(v, 0x18);
    f.access_time = get<u64>(v, 0x20);
    f.allocated_size = get<u64>(v, 0x28);
    f.data_size = get<u64>(v, 0x30);
    f.file_attributes = get<u32>(v, 0x38);
    f.reparse_or_ea = get<u32>(v, 0x3C);
    const u8 len = get<u8>(v, 0x40);
    const u8 ns = get<u8>(v, 0x41);
    if (len == 0) {
        return fail(Errc::corrupt, "$FILE_NAME has an empty name");
    }
    if (ns > 3) {
        return failf(Errc::corrupt, "$FILE_NAME has unknown namespace {}", ns);
    }
    if (header_size + len * 2U > v.size()) {
        return fail(Errc::corrupt, "$FILE_NAME name runs past the end of the attribute");
    }
    f.name_space = static_cast<FileNameSpace>(ns);
    f.name = read_utf16(v, header_size, len);
    for (char16_t c : f.name) {
        if (c == 0 || (c == u'/' && f.name_space != FileNameSpace::posix)) {
            return fail(Errc::corrupt, "$FILE_NAME contains an invalid character");
        }
    }
    return f;
}

bool is_valid_dos_name(std::u16string_view name) noexcept {
    const auto dot = name.find(u'.');
    const auto base = name.substr(0, dot);
    const auto ext = dot == std::u16string_view::npos ? std::u16string_view{} : name.substr(dot + 1);
    if (base.empty() || base.size() > 8 || ext.size() > 3 || (dot != std::u16string_view::npos && ext.empty())) {
        return false;
    }
    constexpr std::u16string_view bad = u" \"*+,./:;<=>?[\\]|";
    const auto ok = [&](char16_t c) { return c > 0x20 && c < 0x7F && bad.find(c) == std::u16string_view::npos; };
    return std::ranges::all_of(base, ok) && std::ranges::all_of(ext, ok);
}

FileNameSpace namespace_for(std::u16string_view name) noexcept {
    return is_valid_dos_name(name) ? FileNameSpace::win32_and_dos : FileNameSpace::posix;
}

Bytes FileNameAttr::serialize() const {
    Bytes b(header_size + name.size() * 2);
    MutableByteSpan s(b);
    put<u64>(s, 0, parent.raw);
    put<u64>(s, 8, creation_time);
    put<u64>(s, 0x10, modification_time);
    put<u64>(s, 0x18, mft_modification_time);
    put<u64>(s, 0x20, access_time);
    put<u64>(s, 0x28, allocated_size);
    put<u64>(s, 0x30, data_size);
    put<u32>(s, 0x38, file_attributes);
    put<u32>(s, 0x3C, reparse_or_ea);
    put<u8>(s, 0x40, static_cast<u8>(name.size()));
    put<u8>(s, 0x41, static_cast<u8>(name_space));
    write_utf16(s, header_size, name);
    return b;
}

Result<VolumeInformation> VolumeInformation::parse(ByteSpan v) {
    if (v.size() < 0x0C) {
        return fail(Errc::corrupt, "$VOLUME_INFORMATION is too short");
    }
    return VolumeInformation{get<u8>(v, 8), get<u8>(v, 9), get<u16>(v, 0x0A)};
}

Bytes VolumeInformation::serialize() const {
    Bytes b(0x0C);
    MutableByteSpan s(b);
    put<u8>(s, 8, major);
    put<u8>(s, 9, minor);
    put<u16>(s, 0x0A, flags);
    return b;
}

Result<std::vector<AttrListEntry>> parse_attribute_list(ByteSpan v) {
    std::vector<AttrListEntry> out;
    std::size_t pos = 0;
    while (pos < v.size()) {
        if (!in_bounds(v.size(), pos, 0x1A)) {
            return failf(Errc::corrupt, "attribute list entry at offset {} is truncated", pos);
        }
        AttrListEntry e;
        e.type = static_cast<AttrType>(get<u32>(v, pos));
        e.length = get<u16>(v, pos + 4);
        const u8 name_len = get<u8>(v, pos + 6);
        const u8 name_off = get<u8>(v, pos + 7);
        e.lowest_vcn = get<u64>(v, pos + 8);
        e.ref = FileRef(get<u64>(v, pos + 0x10));
        e.instance = get<u16>(v, pos + 0x18);
        if (e.length < 0x1A || e.length % 8 != 0 || !in_bounds(v.size(), pos, e.length)) {
            return failf(Errc::corrupt, "attribute list entry at offset {} has invalid length {}", pos, e.length);
        }
        if (name_len > 0) {
            if (!in_bounds(e.length, name_off, name_len * 2U)) {
                return failf(Errc::corrupt, "attribute list entry at offset {} has its name outside the entry", pos);
            }
            e.name = read_utf16(v.subspan(pos, e.length), name_off, name_len);
        }
        if (!is_known_attr_type(static_cast<u32>(e.type))) {
            return failf(Errc::corrupt, "attribute list entry at offset {} has unknown type 0x{:x}", pos,
                         static_cast<u32>(e.type));
        }
        out.push_back(std::move(e));
        pos += out.back().length;
    }
    return out;
}

Bytes serialize_attribute_list(std::span<const AttrListEntry> entries) {
    Bytes out;
    for (const auto& e : entries) {
        const std::size_t len = align_up(0x1A + e.name.size() * 2, 8);
        const std::size_t at = out.size();
        out.resize(at + len);
        MutableByteSpan s(out.data() + at, len);
        put<u32>(s, 0, static_cast<u32>(e.type));
        put<u16>(s, 4, static_cast<u16>(len));
        put<u8>(s, 6, static_cast<u8>(e.name.size()));
        put<u8>(s, 7, 0x1A);
        put<u64>(s, 8, e.lowest_vcn);
        put<u64>(s, 0x10, e.ref.raw);
        put<u16>(s, 0x18, e.instance);
        write_utf16(s, 0x1A, e.name);
    }
    return out;
}

u64 filetime_now() {
    using namespace std::chrono;
    const auto since_unix = duration_cast<nanoseconds>(system_clock::now().time_since_epoch()).count();
    return static_cast<u64>(since_unix / 100) + 116444736000000000ULL;
}

} // namespace ntfs
