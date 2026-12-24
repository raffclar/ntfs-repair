// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#pragma once

#include "ntfs/findings.hpp"
#include "ntfs/report.hpp"

#include <array>

namespace ntfs::test {

// The results that the checker and the repair must give for each kind of damage. The fixture
// manifest comes from this table, so the two always agree.
struct Expectation {
    std::string_view kind;
    std::array<std::string_view, 4> codes; // codes that must be in the findings (empty strings are not used)
    int check_exit;
    int repair_exit;
    bool clean_after_repair;
    bool needs_discard_log = false;
};

inline constexpr std::array expectations = {
    Expectation{"stale-index-entry", {"index_entry_target_free"}, exit_code::errors, exit_code::fixed, true},
    Expectation{"orphan-file", {"file_name_not_indexed"}, exit_code::errors, exit_code::fixed, true},
    Expectation{"torn-record", {"record_fixup_failed"}, exit_code::errors, exit_code::fixed, true},
    Expectation{"torn-directory",
                {"record_fixup_failed", "file_name_parent_invalid"},
                exit_code::errors,
                exit_code::fixed,
                true},
    Expectation{"bitmap-leak", {"bitmap_free_marked_used"}, exit_code::cleanup, exit_code::cleanup, true},
    Expectation{"bitmap-hole", {"bitmap_used_marked_free"}, exit_code::errors, exit_code::fixed, true},
    Expectation{"mft-bitmap-hole", {"mft_bitmap_mismatch_used"}, exit_code::errors, exit_code::fixed, true},
    Expectation{"mirror-mismatch", {"mftmirr_mismatch"}, exit_code::errors, exit_code::fixed, true},
    Expectation{"boot-backup", {"boot_backup_invalid"}, exit_code::errors, exit_code::fixed, true},
    Expectation{"boot-primary", {"boot_primary_invalid"}, exit_code::errors, exit_code::fixed, true},
    Expectation{"link-count", {"link_count_mismatch"}, exit_code::errors, exit_code::fixed, true},
    Expectation{"instance-tag", {"attr_instance_too_large"}, exit_code::errors, exit_code::fixed, true},
    Expectation{"index-unsorted", {"index_order_invalid"}, exit_code::errors, exit_code::fixed, true},
    Expectation{"dirty", {"volume_dirty"}, exit_code::clean, exit_code::clean, true},
    Expectation{"bad-security-id", {"security_id_unknown"}, exit_code::errors, exit_code::fixed, true},
    Expectation{"sii-empty", {"security_index_mismatch"}, exit_code::errors, exit_code::fixed, true},
    Expectation{"parent-gone",
                {"file_name_parent_invalid", "index_entry_name_missing"},
                exit_code::errors,
                exit_code::fixed,
                true},
    Expectation{"parent-gone-reused-record",
                {"file_name_parent_invalid", "index_entry_name_missing"},
                exit_code::errors,
                exit_code::fixed,
                true},
    Expectation{"parent-gone-mft-full",
                {"file_name_parent_invalid", "mft_bitmap_mismatch_free"},
                exit_code::errors,
                exit_code::fixed,
                true},
    Expectation{"directory-cycle",
                {"directory_unreachable", "file_name_not_indexed"},
                exit_code::errors,
                exit_code::fixed,
                true},
    Expectation{"self-overlap", {"cluster_cross_linked"}, exit_code::errors, exit_code::fixed, true},
    Expectation{"cross-link", {"cluster_cross_linked"}, exit_code::errors, exit_code::fixed, true},
    Expectation{"logfile-unclean", {"logfile_unclean"}, exit_code::clean, exit_code::fixed, true, true},
    Expectation{"torn-index-block", {"index_block_invalid"}, exit_code::errors, exit_code::fixed, true},
    Expectation{"missing-file-name",
                {"record_missing_file_name", "index_entry_name_missing"},
                exit_code::errors,
                exit_code::fixed,
                true},
    Expectation{"runlist-out-of-volume", {"attr_runlist_out_of_volume"}, exit_code::errors, exit_code::fixed, true},
    Expectation{"extension-orphan", {"extension_record_orphan"}, exit_code::cleanup, exit_code::cleanup, true},
    Expectation{
        "mft-run-sparse", {"mft_system_record_bad", "mftmirr_mismatch"}, exit_code::errors, exit_code::fixed, true},
    Expectation{
        "mft-run-moved", {"mft_system_record_bad", "mftmirr_mismatch"}, exit_code::errors, exit_code::fixed, true},
    Expectation{
        "mft-run-moved-used", {"mft_system_record_bad", "mftmirr_mismatch"}, exit_code::errors, exit_code::fixed, true},
    Expectation{"mft-run-moved-both", {"mft_system_record_bad"}, exit_code::errors, exit_code::errors, false},
    Expectation{"mft-run-moved-sparse-samples",
                {"mft_system_record_bad", "mftmirr_mismatch"},
                exit_code::errors,
                exit_code::fixed,
                true},
    Expectation{"ntfs3-damage",
                {"index_entry_target_free", "file_name_parent_invalid", "record_missing_file_name", "volume_dirty"},
                exit_code::errors,
                exit_code::fixed,
                true},
};

[[nodiscard]] constexpr const Expectation* find_expectation(std::string_view kind) {
    for (const auto& e : expectations) {
        if (e.kind == kind) {
            return &e;
        }
    }
    return nullptr;
}

} // namespace ntfs::test
