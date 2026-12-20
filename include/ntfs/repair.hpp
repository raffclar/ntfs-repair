// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#pragma once

#include "ntfs/checker.hpp"
#include "ntfs/writer.hpp"

namespace ntfs {

struct RepairOptions {
    CheckOptions check;
    bool discard_log = false; // repair also when $LogFile has transactions that Windows did not apply
    // Repair also when the check cannot tell if Windows is hibernated (hiberfil.sys cannot be read).
    // A hiberfil.sys that starts with "hibr" still stops the repair.
    bool assume_not_hibernated = false;
    unsigned max_passes = 4;
    std::function<void(const std::string&)> on_action;
};

// The repair actions that lose user data. The CLI writes them only with --allow-data-loss.
struct DataLoss {
    u64 records_freed = 0;           // corrupt records, and extension records without a base record
    u64 attributes_deleted = 0;      // attributes that the repair cannot correct
    u64 attribute_tails_cut = 0;     // records that lost the attributes after a corrupt attribute header
    u64 ranges_zeroed = 0;           // runs outside the volume that became sparse ranges
    u64 sizes_cut = 0;               // attributes whose data size became smaller
    u64 entries_dropped = 0;         // directory entries that a rebuilt index leaves out (same name)
    u64 security_reset = 0;          // files that get the default security (their descriptor is lost)
    u64 entries_of_zero_records = 0; // directory entries of records that read as zeros but are in use
    [[nodiscard]] bool any() const noexcept {
        return records_freed + attributes_deleted + attribute_tails_cut + ranges_zeroed + sizes_cut + entries_dropped +
                   security_reset + entries_of_zero_records >
               0;
    }
    DataLoss& operator+=(const DataLoss& o) noexcept {
        records_freed += o.records_freed;
        attributes_deleted += o.attributes_deleted;
        attribute_tails_cut += o.attribute_tails_cut;
        ranges_zeroed += o.ranges_zeroed;
        sizes_cut += o.sizes_cut;
        entries_dropped += o.entries_dropped;
        security_reset += o.security_reset;
        entries_of_zero_records += o.entries_of_zero_records;
        return *this;
    }
};

struct RepairResult {
    CheckResult before;
    CheckResult after;
    std::vector<std::string> actions;
    std::vector<std::string> notes; // what the repair says, but did not do
    unsigned passes = 0;
    DataLoss data_loss;
    // True when the last check found no problem of minor severity or higher.
    bool clean = false;
};

// Gives the ways in which the state after the repair is worse than the state before it. Empty when
// it is not worse. The repair must complete, must not add a finding code, must not raise the worst
// severity, and must not raise the count of any finding code.
[[nodiscard]] std::vector<std::string> repair_regressions(const RepairResult& r);
// The findings (cleanup or worse) in after whose code and record are not in before.
[[nodiscard]] std::vector<std::string> new_problems(const CheckResult& before, const CheckResult& after);

// Describes the data loss of a repair in one sentence, for example "deletes 2 file records".
[[nodiscard]] std::string describe(const DataLoss& loss);

// Repairs the volume on dev. Use an OverlayDevice (or a copy) for dev. The caller looks at the
// result, and then writes the changes with the undo journal.
[[nodiscard]] Result<RepairResult> repair_volume(Device& dev, const RepairOptions& opts);

} // namespace ntfs
