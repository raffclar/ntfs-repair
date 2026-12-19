// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/boot.hpp"

#include <bit>

namespace ntfs {

namespace {
// The size of an MFT record or an index block. A positive value n is n clusters. A negative
// value -n is 2^n bytes.
std::optional<u32> decode_cluster_count(i8 v, u32 cluster_size) {
    if (v > 0) {
        const u64 b = u64{static_cast<u8>(v)} * cluster_size;
        return b <= (1U << 20) ? std::optional<u32>(static_cast<u32>(b)) : std::nullopt;
    }
    if (v < 0 && v >= -31) {
        return 1U << static_cast<unsigned>(-v);
    }
    return std::nullopt;
}
} // namespace

i8 encode_cluster_count(u32 bytes, u32 cluster_size) noexcept {
    // A count of clusters must fit in an i8. Above 127 clusters, use the 2^n bytes form.
    if (bytes >= cluster_size && bytes / cluster_size <= 127) {
        return static_cast<i8>(bytes / cluster_size);
    }
    return static_cast<i8>(-std::countr_zero(bytes));
}

Result<BootSector> parse_boot_sector(ByteSpan s, std::vector<BootProblem>* problems) {
    auto note = [&](std::string m) {
        if (problems != nullptr) {
            problems->push_back({std::move(m)});
        }
    };
    if (s.size() < BootSector::size) {
        return fail(Errc::corrupt, "boot sector is shorter than 512 bytes");
    }
    if (std::memcmp(s.data() + 3, "NTFS    ", 8) != 0) {
        return fail(Errc::corrupt, "boot sector has no NTFS OEM signature");
    }
    BootSector bs;
    bs.bytes_per_sector = get<u16>(s, 0x0B);
    // The update sequence of records and index blocks protects 512-byte strides, so a smaller
    // sector, record or index block cannot work.
    if (bs.bytes_per_sector < 512 || bs.bytes_per_sector > 4096 || !std::has_single_bit(bs.bytes_per_sector)) {
        return failf(Errc::corrupt, "invalid bytes per sector {}", bs.bytes_per_sector);
    }
    bs.raw_sectors_per_cluster = get<u8>(s, 0x0D);
    u32 spc = bs.raw_sectors_per_cluster;
    if (spc > 0x80) {
        const unsigned shift = 256U - spc;
        if (shift > 24) {
            return failf(Errc::corrupt, "invalid sectors per cluster 0x{:02x}", spc);
        }
        spc = 1U << shift;
    }
    if (spc == 0 || !std::has_single_bit(spc)) {
        return failf(Errc::corrupt, "invalid sectors per cluster {}", spc);
    }
    const u64 cs = u64{spc} * bs.bytes_per_sector;
    if (cs > (2ULL << 20)) {
        return failf(Errc::corrupt, "cluster size {} is larger than 2 MiB", cs);
    }
    bs.cluster_size = static_cast<u32>(cs);
    if (get<u16>(s, 0x0E) != 0) {
        note("reserved sectors field is not zero");
    }
    bs.media = get<u8>(s, 0x15);
    bs.sectors_per_track = get<u16>(s, 0x18);
    bs.heads = get<u16>(s, 0x1A);
    bs.hidden_sectors = get<u32>(s, 0x1C);
    bs.total_sectors = get<u64>(s, 0x28);
    bs.mft_lcn = get<u64>(s, 0x30);
    bs.mftmirr_lcn = get<u64>(s, 0x38);
    bs.raw_clusters_per_mft_record = static_cast<i8>(get<u8>(s, 0x40));
    bs.raw_clusters_per_index_block = static_cast<i8>(get<u8>(s, 0x44));
    bs.serial = get<u64>(s, 0x48);

    if (bs.total_sectors == 0) {
        return fail(Errc::corrupt, "total sector count is zero");
    }
    if (bs.total_sectors > ~0ULL / bs.bytes_per_sector) {
        return failf(Errc::corrupt, "total sector count {} is too large", bs.total_sectors);
    }
    const u64 clusters = bs.total_clusters();
    // NTFS addresses at most 2^32 - 1 clusters.
    if (clusters > 0xFFFF'FFFFULL) {
        return failf(Errc::corrupt, "the volume has {} clusters; NTFS allows at most 2^32 - 1", clusters);
    }
    if (clusters == 0) {
        return fail(Errc::corrupt, "volume is smaller than one cluster");
    }
    if (bs.mft_lcn == 0 || bs.mft_lcn >= clusters) {
        return failf(Errc::corrupt, "$MFT location (cluster {}) is outside the volume ({} clusters)", bs.mft_lcn,
                     clusters);
    }
    if (bs.mftmirr_lcn == 0 || bs.mftmirr_lcn >= clusters) {
        return failf(Errc::corrupt, "$MFTMirr location (cluster {}) is outside the volume", bs.mftmirr_lcn);
    }
    auto rec = decode_cluster_count(bs.raw_clusters_per_mft_record, bs.cluster_size);
    if (!rec || *rec < 512 || *rec > 65536 || !std::has_single_bit(*rec) || *rec < bs.bytes_per_sector) {
        return failf(Errc::corrupt, "invalid MFT record size (raw value {})", bs.raw_clusters_per_mft_record);
    }
    bs.mft_record_size = *rec;
    auto idx = decode_cluster_count(bs.raw_clusters_per_index_block, bs.cluster_size);
    if (!idx || *idx < 512 || *idx > 65536 || !std::has_single_bit(*idx)) {
        return failf(Errc::corrupt, "invalid index block size (raw value {})", bs.raw_clusters_per_index_block);
    }
    bs.index_block_size = *idx;
    if (get<u16>(s, 0x1FE) != 0xAA55) {
        note("boot sector end marker 0x55AA is missing");
    }
    return bs;
}

void serialize_boot_sector(const BootSector& bs, MutableByteSpan s) {
    if (std::memcmp(s.data() + 3, "NTFS    ", 8) != 0) {
        std::fill(s.begin(), s.begin() + BootSector::size, std::byte{0});
        s[0] = std::byte{0xEB};
        s[1] = std::byte{0x52};
        s[2] = std::byte{0x90};
        std::memcpy(s.data() + 3, "NTFS    ", 8);
        // The boot code is "jmp $": the computer stops there and shows nothing.
        s[0x54] = std::byte{0xEB};
        s[0x55] = std::byte{0xFE};
    }
    put<u16>(s, 0x0B, bs.bytes_per_sector);
    put<u8>(s, 0x0D, bs.raw_sectors_per_cluster);
    put<u16>(s, 0x0E, 0);
    put<u8>(s, 0x15, bs.media);
    put<u16>(s, 0x18, bs.sectors_per_track);
    put<u16>(s, 0x1A, bs.heads);
    put<u32>(s, 0x1C, bs.hidden_sectors);
    put<u32>(s, 0x24, 0x00800080);
    put<u64>(s, 0x28, bs.total_sectors);
    put<u64>(s, 0x30, bs.mft_lcn);
    put<u64>(s, 0x38, bs.mftmirr_lcn);
    put<u8>(s, 0x40, static_cast<u8>(bs.raw_clusters_per_mft_record));
    put<u8>(s, 0x44, static_cast<u8>(bs.raw_clusters_per_index_block));
    put<u64>(s, 0x48, bs.serial);
    put<u16>(s, 0x1FE, 0xAA55);
}

} // namespace ntfs
