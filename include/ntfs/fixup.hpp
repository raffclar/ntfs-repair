// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#pragma once

#include "ntfs/layout.hpp"

namespace ntfs {

// NTFS protects a multi-sector structure with an update sequence array. The last two bytes of
// each 512-byte stride hold the update sequence number, and the array holds the real bytes.
// See https://learn.microsoft.com/en-us/windows/win32/devnotes/multi-sector-header

struct FixupInfo {
    u16 usa_offset = 0;
    u16 usa_count = 0;
};

// Checks the header and puts the real bytes back. It fails when a stride does not end with the
// update sequence number, which shows a torn write.
Status apply_fixups(MutableByteSpan block, std::size_t stride = fixup_stride);

// Makes the update sequence array before a structure goes to disk. It increments the update
// sequence number and saves the last two bytes of each stride.
Status prepare_fixups(MutableByteSpan block, std::size_t stride = fixup_stride);

} // namespace ntfs
