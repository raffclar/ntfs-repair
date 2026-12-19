// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/partition.hpp"

namespace ntfs {

namespace {
bool ntfs_at(Device& dev, u64 off) {
    auto b = dev.read_bytes(off, 512);
    return b && std::memcmp(b->data() + 3, "NTFS    ", 8) == 0;
}

// The GUID of a Microsoft basic data partition, in the byte order on the disk.
constexpr std::array<u8, 16> basic_data_guid = {0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44,
                                                0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7};
} // namespace

Result<std::vector<PartitionInfo>> list_partitions(Device& dev) {
    std::vector<PartitionInfo> out;
    auto s0 = dev.read_bytes(0, 512);
    if (!s0) {
        return std::unexpected(s0.error());
    }
    if (std::memcmp(s0->data() + 3, "NTFS    ", 8) == 0 || get<u16>(*s0, 510) != 0xAA55) {
        return out;
    }
    const u64 sector = dev.sector_size();
    bool gpt = false;
    for (unsigned i = 0; i < 4; ++i) {
        const std::size_t e = 0x1BE + i * 16U;
        const u8 type = get<u8>(*s0, e + 4);
        const u64 start = get<u32>(*s0, e + 8);
        const u64 count = get<u32>(*s0, e + 12);
        if (type == 0xEE) {
            gpt = true;
            break;
        }
        if (type == 0 || count == 0) {
            continue;
        }
        PartitionInfo p{i + 1, start * sector, count * sector, "mbr", false};
        if (p.offset + p.size <= dev.size()) {
            p.has_ntfs_signature = ntfs_at(dev, p.offset);
            out.push_back(p);
        }
    }
    if (!gpt) {
        return out;
    }
    auto hdr = dev.read_bytes(sector, 512);
    if (!hdr || std::memcmp(hdr->data(), "EFI PART", 8) != 0) {
        return fail(Errc::corrupt, "protective MBR found but the GPT header is missing");
    }
    const u64 entries_lba = get<u64>(*hdr, 0x48);
    const u32 count = get<u32>(*hdr, 0x50);
    const u32 esize = get<u32>(*hdr, 0x54);
    if (esize < 128 || count > 1024) {
        return fail(Errc::corrupt, "GPT header has invalid partition entry fields");
    }
    auto table = dev.read_bytes(entries_lba * sector, static_cast<std::size_t>(count) * esize);
    if (!table) {
        return std::unexpected(table.error());
    }
    for (u32 i = 0; i < count; ++i) {
        const std::size_t e = static_cast<std::size_t>(i) * esize;
        bool empty = true;
        for (std::size_t k = 0; k < 16; ++k) {
            empty = empty && (*table)[e + k] == std::byte{0};
        }
        if (empty) {
            continue;
        }
        const u64 first = get<u64>(*table, e + 0x20);
        const u64 last = get<u64>(*table, e + 0x28);
        if (last < first) {
            continue;
        }
        PartitionInfo p{i + 1, first * sector, (last - first + 1) * sector, "gpt", false};
        if (p.offset + p.size > dev.size()) {
            continue;
        }
        const bool basic = std::memcmp(table->data() + e, basic_data_guid.data(), 16) == 0;
        p.has_ntfs_signature = ntfs_at(dev, p.offset);
        if (basic || p.has_ntfs_signature) {
            out.push_back(p);
        }
    }
    return out;
}

} // namespace ntfs
