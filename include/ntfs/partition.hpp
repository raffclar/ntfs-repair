// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#pragma once

#include "ntfs/device.hpp"

namespace ntfs {

struct PartitionInfo {
    unsigned index = 0; // starts at 1, as other tools show it
    u64 offset = 0;
    u64 size = 0;
    std::string scheme; // "mbr" or "gpt"
    bool has_ntfs_signature = false;
};

// Lists the MBR or GPT partitions. The list is empty when sector 0 holds an NTFS boot sector.
[[nodiscard]] Result<std::vector<PartitionInfo>> list_partitions(Device& dev);

} // namespace ntfs
