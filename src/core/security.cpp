// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/security.hpp"

namespace ntfs {

u32 security_hash(ByteSpan sd) noexcept {
    // Rotate left by 3 bits, then add the next 32-bit word. This is the $SDH hash.
    u32 h = 0;
    for (std::size_t i = 0; i + 4 <= sd.size(); i += 4) {
        h = get<u32>(sd, i) + ((h >> 29) | (h << 3));
    }
    return h;
}

namespace {
// The self-relative header is 20 bytes. An offset into it is damage.
constexpr u32 sd_header_size = 20;

Status validate_sid(ByteSpan sd, u32 off, const char* what) {
    if (off < sd_header_size) {
        return failf(Errc::corrupt, "{} SID offset {} points into the descriptor header", what, off);
    }
    if (!in_bounds(sd.size(), off, 8)) {
        return failf(Errc::corrupt, "{} SID lies outside the descriptor", what);
    }
    const u8 rev = get<u8>(sd, off);
    const u8 count = get<u8>(sd, off + 1);
    if (rev != 1 || count > 15 || !in_bounds(sd.size(), off, 8U + 4U * count)) {
        return failf(Errc::corrupt, "{} SID is invalid", what);
    }
    return {};
}

Status validate_acl(ByteSpan sd, u32 off, const char* what) {
    if (off < sd_header_size) {
        return failf(Errc::corrupt, "{} offset {} points into the descriptor header", what, off);
    }
    if (!in_bounds(sd.size(), off, 8)) {
        return failf(Errc::corrupt, "{} lies outside the descriptor", what);
    }
    const u8 rev = get<u8>(sd, off);
    const u16 size = get<u16>(sd, off + 2);
    const u16 count = get<u16>(sd, off + 4);
    if ((rev != 2 && rev != 4) || size < 8 || !in_bounds(sd.size(), off, size)) {
        return failf(Errc::corrupt, "{} header is invalid", what);
    }
    u32 pos = off + 8;
    for (u16 i = 0; i < count; ++i) {
        if (!in_bounds(off + size, pos, 4)) {
            return failf(Errc::corrupt, "{} entry {} lies outside the ACL", what, i);
        }
        const u16 ace_size = get<u16>(sd, pos + 2);
        if (ace_size < 8 || ace_size % 4 != 0 || !in_bounds(off + size, pos, ace_size)) {
            return failf(Errc::corrupt, "{} entry {} has invalid size {}", what, i, ace_size);
        }
        pos += ace_size;
    }
    return {};
}
} // namespace

Status validate_security_descriptor(ByteSpan sd) {
    if (sd.size() < 20) {
        return fail(Errc::corrupt, "security descriptor is shorter than its header");
    }
    if (get<u8>(sd, 0) != 1) {
        return fail(Errc::corrupt, "security descriptor revision is not 1");
    }
    constexpr u16 se_dacl_present = 0x0004;
    constexpr u16 se_sacl_present = 0x0010;
    constexpr u16 se_self_relative = 0x8000;
    const u16 control = get<u16>(sd, 2);
    if ((control & se_self_relative) == 0) {
        return fail(Errc::corrupt, "security descriptor is not self-relative");
    }
    const u32 owner = get<u32>(sd, 4);
    const u32 group = get<u32>(sd, 8);
    const u32 sacl = get<u32>(sd, 12);
    const u32 dacl = get<u32>(sd, 16);
    if (owner != 0) {
        if (auto s = validate_sid(sd, owner, "owner"); !s) {
            return s;
        }
    }
    if (group != 0) {
        if (auto s = validate_sid(sd, group, "group"); !s) {
            return s;
        }
    }
    if ((control & se_sacl_present) != 0 && sacl != 0) {
        if (auto s = validate_acl(sd, sacl, "SACL"); !s) {
            return s;
        }
    }
    if ((control & se_dacl_present) != 0 && dacl != 0) {
        if (auto s = validate_acl(sd, dacl, "DACL"); !s) {
            return s;
        }
    }
    return {};
}

SdsScan scan_sds(ByteSpan sds) {
    SdsScan out;
    u64 pos = 0;
    while (pos + 20 <= sds.size()) {
        // Only the even blocks hold the primary entries. The odd blocks hold the copies.
        if ((pos / sds_block_size) % 2 == 1) {
            pos = (pos / sds_block_size + 1) * sds_block_size;
            continue;
        }
        // A header never crosses into the mirror block. Less than a header to the block end is
        // free space.
        if (const u64 end = (pos / sds_block_size + 1) * sds_block_size; pos + 20 > end) {
            pos = end;
            continue;
        }
        SdsEntry e;
        e.hash = get<u32>(sds, pos);
        e.security_id = get<u32>(sds, pos + 4);
        e.offset = get<u64>(sds, pos + 8);
        e.length = get<u32>(sds, pos + 16);
        const u64 block_end = (pos / sds_block_size + 1) * sds_block_size;
        if (e.length == 0 && e.security_id == 0 && e.offset == 0) {
            pos = block_end;
            continue;
        }
        if (e.offset != pos || e.length < 20 || pos + e.length > std::min<u64>(block_end, sds.size())) {
            out.problems.push_back(std::format("$SDS entry at offset {} has an invalid header", pos));
            pos = block_end;
            continue;
        }
        e.descriptor.assign(sds.begin() + static_cast<std::ptrdiff_t>(pos + 20),
                            sds.begin() + static_cast<std::ptrdiff_t>(pos + e.length));
        const u64 mirror = pos + sds_block_size;
        if (mirror + e.length <= sds.size() && std::memcmp(sds.data() + pos, sds.data() + mirror, e.length) != 0) {
            out.problems.push_back(std::format("$SDS entry {} differs from its mirror copy", e.security_id));
        }
        pos = align_up(pos + e.length, 16);
        out.entries.push_back(std::move(e));
    }
    return out;
}

Bytes sds_header_bytes(const SdsEntry& e) {
    Bytes b(20);
    put<u32>(b, 0, e.hash);
    put<u32>(b, 4, e.security_id);
    put<u64>(b, 8, e.offset);
    put<u32>(b, 16, e.length);
    return b;
}

Bytes default_security_descriptor() {
    // Header (20 bytes), owner SID S-1-5-32-544 (16), group SID (16), DACL (8) with one ACE (20).
    Bytes sd(20 + 16 + 16 + 28);
    MutableByteSpan s(sd);
    put<u8>(s, 0, 1);
    put<u16>(s, 2, 0x8004); // SE_SELF_RELATIVE | SE_DACL_PRESENT
    put<u32>(s, 4, 20);
    put<u32>(s, 8, 36);
    put<u32>(s, 12, 0);
    put<u32>(s, 16, 52);
    auto admins = [&](std::size_t at) {
        put<u8>(s, at, 1);
        put<u8>(s, at + 1, 2);
        put<u8>(s, at + 7, 5); // SECURITY_NT_AUTHORITY
        put<u32>(s, at + 8, 32);
        put<u32>(s, at + 12, 544);
    };
    admins(20);
    admins(36);
    put<u8>(s, 52, 2);
    put<u16>(s, 54, 28);
    put<u16>(s, 56, 1);
    // ACCESS_ALLOWED_ACE: Everyone (S-1-1-0) has full access, for files and for subdirectories.
    put<u8>(s, 60, 0);
    put<u8>(s, 61, 0x03);
    put<u16>(s, 62, 20);
    put<u32>(s, 64, 0x001F01FF);
    put<u8>(s, 68, 1);
    put<u8>(s, 69, 1);
    put<u8>(s, 75, 1);
    put<u32>(s, 76, 0);
    return sd;
}

} // namespace ntfs
