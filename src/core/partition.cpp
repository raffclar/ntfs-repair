// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/partition.hpp"

#include <algorithm>
#include <bit>
#include <set>

namespace ntfs {

namespace {
bool ntfs_at(Device& dev, u64 off) {
    auto b = dev.read_bytes(off, 512);
    return b && std::memcmp(b->data() + 3, "NTFS    ", 8) == 0;
}

// The GUID of a Microsoft basic data partition, in the byte order on the disk.
constexpr std::array<u8, 16> basic_data_guid = {0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44,
                                                0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7};
Result<std::vector<PartitionInfo>> no_overlap(std::vector<PartitionInfo> parts) {
    auto sorted = parts;
    std::ranges::sort(sorted, {}, &PartitionInfo::offset);
    for (std::size_t i = 1; i < sorted.size(); ++i) {
        if (sorted[i].offset < sorted[i - 1].offset + sorted[i - 1].size) {
            return failf(Errc::corrupt, "partitions {} and {} overlap", sorted[i - 1].index, sorted[i].index);
        }
    }
    return parts;
}

bool is_extended(u8 type) {
    return type == 0x05 || type == 0x0F || type == 0x85;
}

// Follows the chain of extended boot records (EBRs) in an extended partition. Each EBR holds one
// logical partition (its start is relative to the EBR) and a link to the next EBR (its start is
// relative to the extended partition). A damaged chain can loop, so stop at an EBR that the walk
// saw before, and after a fixed number of EBRs.
void logical_partitions(Device& dev, u64 sector, u64 ext_start, u64 ext_count, std::vector<PartitionInfo>& out) {
    constexpr unsigned max_ebrs = 256;
    std::set<u64> seen;
    u64 ebr = ext_start;
    unsigned index = 5; // Linux and other tools number the logical partitions from 5.
    while (seen.size() < max_ebrs && seen.insert(ebr).second) {
        auto b = dev.read_bytes(ebr * sector, 512);
        if (!b || get<u16>(*b, 510) != 0xAA55) {
            return;
        }
        const u8 type = get<u8>(*b, 0x1BE + 4);
        const u64 start = ebr + get<u32>(*b, 0x1BE + 8);
        const u64 count = get<u32>(*b, 0x1BE + 12);
        if (type != 0 && count != 0 && start + count <= ext_start + ext_count &&
            (start + count) * sector <= dev.size()) {
            PartitionInfo p{index, start * sector, count * sector, "mbr", false};
            p.has_ntfs_signature = ntfs_at(dev, p.offset);
            out.push_back(p);
        }
        // Linux gives a number only to an entry with a size (block/partitions/msdos.c,
        // parse_extended), so an EBR with an empty entry does not use a number.
        if (count != 0 && !is_extended(type)) {
            ++index;
        }
        const u8 next_type = get<u8>(*b, 0x1CE + 4);
        const u64 next = get<u32>(*b, 0x1CE + 8);
        if (!is_extended(next_type) || next == 0 || next >= ext_count) {
            return;
        }
        ebr = ext_start + next;
    }
}

// See the UEFI specification, chapter 5 "GUID Partition Table (GPT) Disk Layout".
// header_lba is 1 for the primary header, and the last sector of the disk for the backup header.
Result<std::vector<PartitionInfo>> read_gpt(Device& dev, u64 sector, u64 header_lba) {
    auto hdr = dev.read_bytes(header_lba * sector, 512);
    if (!hdr || std::memcmp(hdr->data(), "EFI PART", 8) != 0) {
        return fail(Errc::corrupt, "protective MBR found but the GPT header is missing");
    }
    const u32 header_size = get<u32>(*hdr, 0x0C);
    if (header_size < 92 || header_size > 512) {
        return fail(Errc::corrupt, "the GPT header size is invalid");
    }
    Bytes h(hdr->begin(), hdr->begin() + header_size);
    put<u32>(h, 0x10, 0);
    if (crc32(h) != get<u32>(*hdr, 0x10)) {
        return fail(Errc::corrupt, "the CRC of the GPT header is incorrect");
    }
    // MyLBA must be the sector that held the header. A header copied to another place (or read
    // with the wrong sector size) names another sector.
    if (get<u64>(*hdr, 0x18) != header_lba) {
        return fail(Errc::corrupt, "the GPT header names another sector as its own place");
    }
    const u64 first_usable = get<u64>(*hdr, 0x28);
    const u64 last_usable = get<u64>(*hdr, 0x30);
    const u64 entries_lba = get<u64>(*hdr, 0x48);
    const u32 count = get<u32>(*hdr, 0x50);
    const u32 esize = get<u32>(*hdr, 0x54);
    const u64 disk_sectors = dev.size() / sector;
    // The specification sets no maximum count. Limit the table to 1 MiB, so that a bad count
    // cannot cause a very large allocation.
    if (esize < 128 || esize > 4096 || !std::has_single_bit(esize) || count == 0 ||
        u64{count} * esize > (u64{1} << 20) || entries_lba >= disk_sectors) {
        return fail(Errc::corrupt, "GPT header has invalid partition entry fields");
    }
    auto table = dev.read_bytes(entries_lba * sector, static_cast<std::size_t>(count) * esize);
    if (!table) {
        return std::unexpected(table.error());
    }
    if (crc32(*table) != get<u32>(*hdr, 0x58)) {
        return fail(Errc::corrupt, "the CRC of the GPT partition entries is incorrect");
    }
    std::vector<PartitionInfo> out;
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
        if (last < first || last >= disk_sectors || first < first_usable || last > last_usable) {
            continue;
        }
        // last < disk_sectors, so these products are below the device size and cannot wrap.
        PartitionInfo p{i + 1, first * sector, (last - first + 1) * sector, "gpt", false};
        const bool basic = std::memcmp(table->data() + e, basic_data_guid.data(), 16) == 0;
        p.has_ntfs_signature = ntfs_at(dev, p.offset);
        if (basic || p.has_ntfs_signature) {
            out.push_back(p);
        }
    }
    return no_overlap(std::move(out));
}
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
    bool gpt = false;
    auto mbr_entries = [&](u64 sector) {
        std::vector<PartitionInfo> found;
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
            if (is_extended(type)) {
                if ((start + count) * sector <= dev.size()) {
                    logical_partitions(dev, sector, start, count, found);
                }
                continue;
            }
            PartitionInfo p{i + 1, start * sector, count * sector, "mbr", false};
            if (p.offset + p.size <= dev.size()) {
                p.has_ntfs_signature = ntfs_at(dev, p.offset);
                found.push_back(p);
            }
        }
        return found;
    };
    // An image file reports 512-byte sectors, but a 4Kn disk image uses 4096. Use the other size
    // only when it finds NTFS and the reported size does not.
    const u64 other = dev.sector_size() == 512 ? 4096 : 512;
    out = mbr_entries(dev.sector_size());
    if (!gpt) {
        auto has_ntfs = [](const std::vector<PartitionInfo>& v) {
            return std::ranges::any_of(v, [](const PartitionInfo& p) { return p.has_ntfs_signature; });
        };
        if (!has_ntfs(out)) {
            if (auto alt = mbr_entries(other); has_ntfs(alt)) {
                out = std::move(alt);
            }
        }
        return no_overlap(std::move(out));
    }
    // Try the primary header, then the backup header in the last sector, at both sector sizes.
    auto first = read_gpt(dev, dev.sector_size(), 1);
    if (first) {
        return first;
    }
    for (u64 s : {other, u64{dev.sector_size()}}) {
        for (u64 lba : {u64{1}, dev.size() / s - 1}) {
            if (auto next = read_gpt(dev, s, lba); next) {
                return next;
            }
        }
    }
    return first;
}

} // namespace ntfs
