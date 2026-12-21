// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#pragma once

#include "ntfs/core.hpp"

#include <optional>

namespace ntfs {

enum class Severity : u8 {
    info,     // a fact to report; nothing is wrong
    cleanup,  // no risk (lost free space, an unused descriptor); chkdsk exit code 2
    minor,    // incorrect metadata with a low risk (link counts, copies of data in indexes)
    error,    // damage that loses or hides data, or that can make the driver fail
    critical, // the check cannot continue, or a mount is not safe
};

enum class Stage : u8 {
    boot = 0,     // stage 0: boot sector, $MFT bootstrap, $MFTMirr, $Volume, $LogFile
    records = 1,  // stage 1: file record segments and attributes
    names = 2,    // stage 2: file names and indexes
    security = 3, // stage 3: security descriptors
    space = 4,    // stage 4: clusters ($Bitmap) and bad clusters
    surface = 5,  // stage 5: a scan of all clusters (optional)
};

// All the kinds of problems that the checker reports. The JSON report and the test manifests
// use the names, so never change a name. Add a new code at the end of its group.
#define NTFS_FINDING_CODES(X)                                                                                          \
    X(boot_primary_invalid, critical, boot)                                                                            \
    X(boot_backup_invalid, minor, boot)                                                                                \
    X(boot_backup_mismatch, minor, boot)                                                                               \
    X(boot_field_unusual, info, boot)                                                                                  \
    X(volume_too_small, critical, boot)                                                                                \
    X(mft_unreadable, critical, boot)                                                                                  \
    X(mft_system_record_bad, critical, boot)                                                                           \
    X(mftmirr_mismatch, error, boot)                                                                                   \
    X(mftmirr_unreadable, error, boot)                                                                                 \
    X(volume_dirty, info, boot)                                                                                        \
    X(volume_version_unsupported, critical, boot)                                                                      \
    X(volume_info_missing, error, boot)                                                                                \
    X(logfile_unclean, info, boot)                                                                                     \
    X(logfile_invalid, error, boot)                                                                                    \
    X(upcase_invalid, critical, boot)                                                                                  \
    X(attrdef_invalid, error, boot)                                                                                    \
    X(record_magic_invalid, error, records)                                                                            \
    X(record_marked_baad, error, records)                                                                              \
    X(record_fixup_failed, error, records)                                                                             \
    X(record_header_invalid, error, records)                                                                           \
    X(record_number_mismatch, minor, records)                                                                          \
    X(attr_header_invalid, error, records)                                                                             \
    X(attr_unknown_type, error, records)                                                                               \
    X(attr_order_invalid, error, records)                                                                              \
    X(attr_instance_too_large, minor, records)                                                                         \
    X(attr_instance_duplicate, minor, records)                                                                         \
    X(attr_runlist_invalid, error, records)                                                                            \
    X(attr_runlist_out_of_volume, error, records)                                                                      \
    X(attr_sizes_invalid, error, records)                                                                              \
    X(attr_value_invalid, error, records)                                                                              \
    X(record_missing_std_info, error, records)                                                                         \
    X(record_missing_file_name, error, records)                                                                        \
    X(attr_list_invalid, error, records)                                                                               \
    X(attr_list_entry_dangling, error, records)                                                                        \
    X(attr_not_listed, error, records)                                                                                 \
    X(extension_record_orphan, cleanup, records)                                                                       \
    X(directory_flag_mismatch, error, records)                                                                         \
    X(mft_bitmap_mismatch_used, error, records)                                                                        \
    X(mft_bitmap_mismatch_free, cleanup, records)                                                                      \
    X(record_unreadable, error, records)                                                                               \
    X(link_count_mismatch, minor, names)                                                                               \
    X(directory_hard_link, error, names)                                                                               \
    X(index_root_invalid, error, names)                                                                                \
    X(index_block_invalid, error, names)                                                                               \
    X(index_block_unreadable, error, names)                                                                            \
    X(index_entry_invalid, error, names)                                                                               \
    X(index_order_invalid, error, names)                                                                               \
    X(index_structure_invalid, error, names)                                                                           \
    X(index_bitmap_mismatch, minor, names)                                                                             \
    X(index_entry_target_free, error, names)                                                                           \
    X(index_entry_sequence_mismatch, error, names)                                                                     \
    X(index_entry_name_missing, error, names)                                                                          \
    X(index_entry_duplicate, error, names)                                                                             \
    X(file_name_case_duplicate, info, names)                                                                           \
    X(index_entry_dupinfo_stale, minor, names)                                                                         \
    X(file_name_parent_invalid, error, names)                                                                          \
    X(file_name_not_indexed, error, names)                                                                             \
    X(directory_unreachable, error, names)                                                                             \
    X(extend_index_entry_missing, minor, names)                                                                        \
    X(volume_hibernated, info, names)                                                                                  \
    X(file_name_dos_invalid, minor, names)                                                                             \
    X(file_name_dos_missing, minor, names)                                                                             \
    X(link_count_above_names, cleanup, names)                                                                          \
    X(security_stream_invalid, error, security)                                                                        \
    X(security_descriptor_invalid, error, security)                                                                    \
    X(security_hash_mismatch, minor, security)                                                                         \
    X(security_index_mismatch, minor, security)                                                                        \
    X(security_id_unknown, minor, security)                                                                            \
    X(security_descriptor_unused, info, security)                                                                      \
    X(cluster_cross_linked, error, space)                                                                              \
    X(bitmap_used_marked_free, error, space)                                                                           \
    X(bitmap_free_marked_used, cleanup, space)                                                                         \
    X(bitmap_size_invalid, error, space)                                                                               \
    X(bad_cluster_list_invalid, error, space)                                                                          \
    X(bad_clusters_present, info, space)                                                                               \
    X(bitmap_free_space_unchecked, info, space)                                                                        \
    X(cluster_unreadable, error, surface)                                                                              \
    X(check_aborted, critical, boot)

enum class Code : u16 {
#define NTFS_X(name, sev, stage) name,
    NTFS_FINDING_CODES(NTFS_X)
#undef NTFS_X
};

[[nodiscard]] std::string_view code_name(Code c) noexcept;
[[nodiscard]] Severity default_severity(Code c) noexcept;
[[nodiscard]] Stage code_stage(Code c) noexcept;
[[nodiscard]] std::optional<Code> code_from_name(std::string_view name) noexcept;
[[nodiscard]] std::string_view severity_name(Severity s) noexcept;
[[nodiscard]] std::string_view stage_name(Stage s) noexcept;

struct Finding {
    Code code{};
    Severity severity = Severity::error;
    Stage stage = Stage::boot;
    std::optional<u64> record; // the MFT record of the problem (the directory for an index problem)
    std::string message;
    // More data for the repair. The meaning is different for each code.
    u64 arg0 = 0;
    u64 arg1 = 0;
    bool repairable = false;
};

[[nodiscard]] Finding make_finding(Code c, std::optional<u64> record, std::string message, u64 arg0 = 0, u64 arg1 = 0);

} // namespace ntfs
