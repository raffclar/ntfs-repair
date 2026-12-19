// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#pragma once

#include "ntfs/findings.hpp"
#include "ntfs/layout.hpp"
#include "ntfs/runlist.hpp"

namespace ntfs {

struct Attribute {
    AttrType type = AttrType::unused;
    std::u16string name;
    u16 flags = 0;
    u16 instance = 0;
    bool resident = true;

    // The fields of a resident attribute.
    Bytes value;
    u8 resident_flags = 0;

    // The fields of a non-resident attribute.
    u64 lowest_vcn = 0;
    u64 highest_vcn = 0;
    u8 compression_unit = 0;
    u64 allocated_size = 0;
    u64 data_size = 0;
    u64 initialized_size = 0;
    u64 compressed_size = 0;
    RunList runs;

    u32 offset_in_record = 0; // only for messages

    [[nodiscard]] u64 size() const noexcept { return resident ? value.size() : data_size; }
    [[nodiscard]] bool has_compressed_size() const noexcept {
        return !resident && lowest_vcn == 0 && (flags & (attr_flags::compression_mask | attr_flags::sparse)) != 0;
    }
};

struct MftRecord {
    u64 number = 0;
    u32 magic = magic_file;
    u16 usa_offset = 0x30;
    u16 usa_count = 3;
    u16 usn = 0;
    u64 lsn = 0;
    u16 sequence = 1;
    u16 link_count = 0;
    u16 attrs_offset = 0;
    u16 flags = 0;
    u32 bytes_in_use = 0;
    u32 bytes_allocated = 0;
    FileRef base;
    u16 next_instance = 0;
    u32 stored_number = 0;
    bool has_stored_number = true;

    std::vector<Attribute> attrs;
    bool attrs_complete = true; // false when the parser stopped at a corrupt attribute

    [[nodiscard]] bool in_use() const noexcept { return (flags & record_flags::in_use) != 0; }
    [[nodiscard]] bool is_directory() const noexcept { return (flags & record_flags::directory) != 0; }
    [[nodiscard]] bool is_base() const noexcept { return base.raw == 0; }
    [[nodiscard]] FileRef ref() const noexcept { return {number, sequence}; }

    [[nodiscard]] const Attribute* find(AttrType t, std::u16string_view name = {}) const noexcept;
    [[nodiscard]] Attribute* find(AttrType t, std::u16string_view name = {}) noexcept;
    [[nodiscard]] std::vector<const Attribute*> find_all(AttrType t) const;
};

struct RecordParse {
    MftRecord record;
    std::vector<Finding> findings;
};

// Parses one MFT record. Apply the fixups to raw first (see apply_fixups). A header problem that
// makes the record unusable gives an error. A problem in one attribute gives a finding, and the
// parser continues when it is safe. LCNs must be below cluster_count (0 disables this check).
// See https://learn.microsoft.com/en-us/windows/win32/devnotes/file-record-segment-header and
// https://learn.microsoft.com/en-us/windows/win32/devnotes/attribute-record-header
[[nodiscard]] Result<RecordParse> parse_record(ByteSpan raw, u64 number, u64 cluster_count);

// Makes the disk form of a record, with the update sequence array. The result is ready to write.
// It fails with Errc::no_space when the attributes do not fit.
[[nodiscard]] Result<Bytes> serialize_record(const MftRecord& rec, u32 record_size);

// Gives the number of bytes that the attribute uses in a record.
[[nodiscard]] u32 attribute_record_length(const Attribute& a);

// Makes an unused record, the same as the free records that mkntfs writes.
[[nodiscard]] Bytes blank_record(u64 number, u32 record_size, u16 sequence = 0);

} // namespace ntfs
