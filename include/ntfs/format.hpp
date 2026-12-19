// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#pragma once

#include "ntfs/device.hpp"

namespace ntfs {

struct FormatOptions {
    u32 sector_size = 512;
    u32 cluster_size = 4096;
    u32 record_size = 1024;
    u32 index_block_size = 4096;
    u64 mft_records = 128;
    u64 logfile_size = 0; // 0: the formatter selects a size from the volume size
    std::u16string label = u"ntfs-chkdsk";
    u64 serial = 0x1234'5678'9ABC'DEF0ULL; // Made up serial
    u64 timestamp = 0;                     // the FILETIME for all time fields; 0: the current time
};

// Writes a new, empty NTFS 3.1 volume on all of the device. The tests use it to make volumes in
// memory. The tool itself never formats a device.
Status format_volume(Device& dev, const FormatOptions& opts);

inline constexpr u32 default_security_id = 0x100;

} // namespace ntfs
