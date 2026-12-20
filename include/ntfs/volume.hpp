// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#pragma once

#include "ntfs/attrs.hpp"
#include "ntfs/boot.hpp"
#include "ntfs/device.hpp"
#include "ntfs/record.hpp"
#include "ntfs/upcase.hpp"

#include <memory>
#include <optional>

namespace ntfs {

struct VolumeOpenOptions {
    bool prefer_backup_boot = false;
};

// Read access to an NTFS volume. Several threads can call all methods at the same time.
class Volume {
public:
    static Result<std::unique_ptr<Volume>> open(Device& dev, VolumeOpenOptions opts = {});

    [[nodiscard]] Device& device() noexcept { return dev_; }
    [[nodiscard]] const BootSector& boot() const noexcept { return boot_; }
    [[nodiscard]] u32 cluster_size() const noexcept { return boot_.cluster_size; }
    [[nodiscard]] u32 record_size() const noexcept { return boot_.mft_record_size; }
    [[nodiscard]] u64 cluster_count() const noexcept { return boot_.total_clusters(); }
    [[nodiscard]] u64 mft_record_count() const noexcept { return mft_records_; }
    // The bytes of $MFT that its runs map from VCN 0 up to the first gap or sparse run.
    [[nodiscard]] u64 mapped_mft_bytes() const;
    [[nodiscard]] const RunList& mft_runs() const noexcept { return mft_runs_; }
    [[nodiscard]] const Attribute& mft_data() const noexcept { return mft_data_; }
    [[nodiscard]] const Upcase& upcase() const noexcept { return upcase_; }
    [[nodiscard]] bool upcase_from_volume() const noexcept { return upcase_ok_; }
    [[nodiscard]] bool used_backup_boot() const noexcept { return used_backup_boot_; }
    [[nodiscard]] bool used_mft_mirror() const noexcept { return used_mirror_; }
    // True when record 0 and its $MFTMirr copy have different runs, and neither copy is better.
    [[nodiscard]] bool mft_copies_disagree() const noexcept { return mft_copies_disagree_; }
    // The $MFT bitmap that the run check uses: of the copy of record 0 in use, or of both copies
    // (joined by OR) when their runs differ.
    [[nodiscard]] ByteSpan mft_bitmap_bits() const noexcept { return mft_bitmap_bits_; }
    // The $MFT bitmaps of both copies of record 0, joined by OR. A record of zeros is in use when
    // either bitmap says so.
    [[nodiscard]] ByteSpan mft_bitmap_any() const noexcept { return mft_bitmap_any_; }
    // The records [first, end) in runs of $MFT that do not hold $MFT records (for example a run
    // that points to the wrong clusters). Their content is not known.
    [[nodiscard]] std::vector<std::pair<u64, u64>> bad_mft_record_ranges() const;
    // The problems that open() found. The checker reports them in stage 0.
    [[nodiscard]] const std::vector<Finding>& open_findings() const noexcept { return open_findings_; }

    // Gives the byte offset of an MFT record on the device, or nullopt when no run maps the record.
    [[nodiscard]] std::optional<u64> record_offset(u64 number) const noexcept;
    [[nodiscard]] Result<Bytes> read_record_raw(u64 number);
    [[nodiscard]] Result<RecordParse> read_record(u64 number);
    // The copy of $MFT record 0 that the volume uses: the $MFTMirr copy when it won, else record 0.
    // Read the $MFT bitmap through this copy.
    [[nodiscard]] Result<RecordParse> mft_record_in_use();

    // Reads len bytes at byte offset off of the stream that runs describes. Sparse runs, and VCNs
    // that no run maps, read as zeros.
    [[nodiscard]] Result<Bytes> read_runs(std::span<const Run> runs, u64 off, std::size_t len);

    struct RunPosition {
        u64 device_offset; // the device offset of the byte
        u64 bytes_left;    // the bytes from that byte to the end of the run
    };
    // Maps byte in_cluster of cluster vcn of run r to the device. Fails when r is not fully inside
    // the volume, so that damaged runs never cause I/O at a wrong offset.
    [[nodiscard]] Result<RunPosition> map_run(const Run& r, u64 vcn, u64 in_cluster) const;

    // All the parts of an attribute. It follows $ATTRIBUTE_LIST into the extension records.
    struct AttrView {
        Attribute first; // the part with lowest_vcn 0, which holds the sizes
        RunList runs;    // the runs of all the parts
        std::vector<u64> extent_records;
    };
    [[nodiscard]] Result<AttrView> attribute(const MftRecord& base, AttrType type, std::u16string_view name = {});
    // Reads all of an attribute value (resident or not), up to max_size bytes.
    [[nodiscard]] Result<Bytes> read_attribute(const MftRecord& base, AttrType type, std::u16string_view name = {},
                                               u64 max_size = 256ULL << 20);

    // Takes a new $DATA attribute for the $MFT after the writer made the $MFT larger.
    void set_mft_data(const Attribute& data) {
        mft_data_ = data;
        mft_runs_ = data.runs;
        mft_records_ = limit_mft_records();
        bad_ranges_.reset();
    }

private:
    explicit Volume(Device& dev) : dev_(dev) {}
    Status bootstrap_mft();
    Status load_upcase();
    [[nodiscard]] u64 limit_mft_records();
    [[nodiscard]] u64 mapped_bytes(const RunList& runs) const;
    [[nodiscard]] bool mft_run_bad(const Run& r, std::span<const Run> all, u64 initialized, ByteSpan bitmap) const;
    [[nodiscard]] bool part_of_record_bad(const Run& r, std::span<const Run> all, u64 initialized, ByteSpan bitmap,
                                          bool outside) const;
    [[nodiscard]] u64 bad_mft_clusters(const RunList& runs, u64 initialized, ByteSpan bitmap) const;
    [[nodiscard]] Bytes read_mft_bitmap(const MftRecord& rec);

    Device& dev_;
    BootSector boot_;
    Attribute mft_data_;
    RunList mft_runs_;
    u64 mft_records_ = 0;
    Upcase upcase_;
    bool upcase_ok_ = false;
    bool used_backup_boot_ = false;
    bool used_mirror_ = false;
    bool mft_copies_disagree_ = false;
    Bytes mft_bitmap_bits_; // $MFT:$BITMAP of the copy of record 0 in use, for the run check
    Bytes mft_bitmap_any_;  // $MFT:$BITMAP of both copies, joined by OR
    // bad_mft_record_ranges() reads up to 8 records of each run. Keep its result until the runs change.
    mutable std::optional<std::vector<std::pair<u64, u64>>> bad_ranges_;
    std::vector<Finding> open_findings_;
};

// Reads the boot sector at offset 0, and the backup boot sector at the end of the volume.
struct BootSectors {
    Bytes primary;
    Bytes backup;
    u64 backup_offset = 0;
};
[[nodiscard]] Result<BootSectors> read_boot_sectors(Device& dev);

// Selects the boot sector to use. When both copies are valid but do not agree, the copy that
// agrees with the device size and with the $MFT and $MFTMirr locations wins. On a tie, the
// primary wins.
struct BootChoice {
    Result<BootSector> primary;
    Result<BootSector> backup;
    bool use_backup = false;
    std::string reason; // why the backup was selected over a valid primary
    [[nodiscard]] const BootSector* chosen() const noexcept {
        if (use_backup) {
            return backup ? &*backup : nullptr;
        }
        return primary ? &*primary : nullptr;
    }
};
[[nodiscard]] BootChoice choose_boot_sector(Device& dev, const BootSectors& s,
                                            std::vector<BootProblem>* problems = nullptr);

// Compares the fields that NTFS uses (the OEM name and the BIOS parameter block), not the boot code.
[[nodiscard]] bool boot_fields_equal(ByteSpan a, ByteSpan b) noexcept;

} // namespace ntfs
