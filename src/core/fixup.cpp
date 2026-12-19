// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/fixup.hpp"

#include "ntfs/layout.hpp"

namespace ntfs {

namespace {
Result<FixupInfo> check_header(ByteSpan block, std::size_t stride) {
    if (block.size() < 8 || block.size() % stride != 0) {
        return failf(Errc::corrupt, "protected block size {} is not a multiple of {}", block.size(), stride);
    }
    FixupInfo fi{get<u16>(block, 4), get<u16>(block, 6)};
    const std::size_t strides = block.size() / stride;
    if (fi.usa_count != strides + 1) {
        return failf(Errc::corrupt, "update sequence array has {} entries, expected {}", fi.usa_count, strides + 1);
    }
    if (fi.usa_offset % 2 != 0 || fi.usa_offset < 8 || !in_bounds(stride - 2, fi.usa_offset, 2ULL * fi.usa_count)) {
        return failf(Errc::corrupt, "update sequence array offset 0x{:x} is invalid", fi.usa_offset);
    }
    return fi;
}
} // namespace

Status apply_fixups(MutableByteSpan block, std::size_t stride) {
    auto fi = check_header(block, stride);
    if (!fi) {
        return std::unexpected(fi.error());
    }
    const u16 usn = get<u16>(block, fi->usa_offset);
    for (std::size_t i = 1; i < fi->usa_count; ++i) {
        const std::size_t end = i * stride - 2;
        if (get<u16>(block, end) != usn) {
            return failf(Errc::corrupt, "update sequence mismatch in sector {} (torn or partial write)", i - 1);
        }
    }
    for (std::size_t i = 1; i < fi->usa_count; ++i) {
        put<u16>(block, i * stride - 2, get<u16>(block, fi->usa_offset + i * 2));
    }
    return {};
}

Status prepare_fixups(MutableByteSpan block, std::size_t stride) {
    auto fi = check_header(block, stride);
    if (!fi) {
        return std::unexpected(fi.error());
    }
    u16 usn = get<u16>(block, fi->usa_offset);
    usn = static_cast<u16>(usn + 1);
    if (usn == 0 || usn == 0xFFFF) {
        usn = 1;
    }
    put<u16>(block, fi->usa_offset, usn);
    for (std::size_t i = 1; i < fi->usa_count; ++i) {
        const std::size_t end = i * stride - 2;
        put<u16>(block, fi->usa_offset + i * 2, get<u16>(block, end));
        put<u16>(block, end, usn);
    }
    return {};
}

} // namespace ntfs
