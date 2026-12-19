// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#pragma once

#include "ntfs/core.hpp"

#include <optional>
#include <vector>

namespace ntfs {

struct BootSector {
    u16 bytes_per_sector = 512;
    u32 cluster_size = 4096;
    u8 raw_sectors_per_cluster = 8;
    u64 total_sectors = 0;
    u64 mft_lcn = 0;
    u64 mftmirr_lcn = 0;
    u32 mft_record_size = 1024;
    u32 index_block_size = 4096;
    i8 raw_clusters_per_mft_record = -10;
    i8 raw_clusters_per_index_block = 1;
    u64 serial = 0;
    u8 media = 0xF8;
    u16 sectors_per_track = 0;
    u16 heads = 0;
    u32 hidden_sectors = 0;

    [[nodiscard]] u64 volume_size() const noexcept { return total_sectors * bytes_per_sector; }
    [[nodiscard]] u64 total_clusters() const noexcept { return volume_size() / cluster_size; }

    static constexpr std::size_t size = 512;
};

struct BootProblem {
    std::string message;
};

// Reads and checks an NTFS boot sector. It fails when a field makes the volume unreadable.
// It adds less serious problems to *problems.
[[nodiscard]] Result<BootSector> parse_boot_sector(ByteSpan sector, std::vector<BootProblem>* problems = nullptr);

// Writes the fields of bs into a boot sector. The boot code in the sector does not change.
void serialize_boot_sector(const BootSector& bs, MutableByteSpan sector);

[[nodiscard]] i8 encode_cluster_count(u32 bytes, u32 cluster_size) noexcept;

} // namespace ntfs
