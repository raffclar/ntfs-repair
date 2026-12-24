// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#pragma once

#include "ntfs/checker.hpp"
#include "ntfs/writer.hpp"

#include <set>

namespace ntfs {

struct RepairOptions {
    CheckOptions check;
    bool discard_log = false; // repair also when $LogFile has transactions that Windows did not apply
    // Repair also when the check cannot tell if Windows is hibernated (hiberfil.sys cannot be read).
    // A hiberfil.sys that starts with "hibr" still stops the repair.
    bool assume_not_hibernated = false;
    unsigned max_passes = 4;
    std::function<void(const std::string&)> on_action;
    // After each repair step, compare the repair's model of each record that the step wrote with
    // the model that the checker makes from the disk, and stop the repair on a difference. On in
    // the debug and sanitizer builds, so that the tests find a model that does not match the disk.
    // The repair makes its model with the same function after each store, so this finds a write
    // that is not followed by a reload. It does not check the decisions of the repair: the check
    // after each pass does that.
#ifdef NDEBUG
    bool verify_model = false;
#else
    bool verify_model = true;
#endif
};

// The repair actions that lose user data. The CLI writes them only with --allow-data-loss.
// names_lost and records_lost come from a comparison of the volume before and after the repair, and
// from the records that the repair deleted: a name or a file that the repair loses in any way is in them.
struct DataLoss {
    // names that a user could find before the repair and cannot find after it, and whose file no other name leads to
    u64 names_lost = 0;
    // records that the repair deleted (also extension records), and records that held a file and are free after it
    u64 records_lost = 0;
    u64 attributes_deleted = 0;  // attributes that the repair cannot correct
    u64 attribute_tails_cut = 0; // records that lost the attributes after a corrupt attribute header
    u64 ranges_zeroed = 0;       // runs outside the volume that became sparse ranges
    u64 sizes_cut = 0;           // attributes whose data size became smaller
    u64 security_reset = 0;      // files that get the default security (their descriptor is lost)
    [[nodiscard]] bool any() const noexcept {
        return names_lost + records_lost + attributes_deleted + attribute_tails_cut + ranges_zeroed + sizes_cut +
                   security_reset >
               0;
    }
    DataLoss& operator+=(const DataLoss& o) noexcept {
        names_lost += o.names_lost;
        records_lost += o.records_lost;
        attributes_deleted += o.attributes_deleted;
        attribute_tails_cut += o.attribute_tails_cut;
        ranges_zeroed += o.ranges_zeroed;
        sizes_cut += o.sizes_cut;
        security_reset += o.security_reset;
        return *this;
    }
};

// Compares the check before a repair with the check after it. Gives the names that a user could
// find before and cannot find after, and the records that held a file and are free after. The repair
// can put a new file (for example found.000) in a record that it deleted, so the comparison also
// needs deleted, the records that the repair deleted.
void count_lost_names_and_records(const CheckResult& before, const CheckResult& after, const std::set<u64>& deleted,
                                  DataLoss& loss);

struct RepairResult {
    CheckResult before;
    CheckResult after;
    std::vector<std::string> actions;
    std::vector<std::string> notes; // what the repair says, but did not do
    unsigned passes = 0;
    std::set<u64> records_deleted; // the corrupt records and the orphan extension records that the repair deleted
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

// The count of repairable findings that the pass loop compares to see progress. It counts the
// findings over the cap of each code too (CheckResult::suppressed), when a kept finding of that
// code is repairable.
[[nodiscard]] u64 repairable_count(const CheckResult& r);

// Describes the data loss of a repair in one sentence, for example "deletes 2 file records".
[[nodiscard]] std::string describe(const DataLoss& loss);

// Repairs the volume on dev. Use an OverlayDevice (or a copy) for dev. The caller looks at the
// result, and then writes the changes with the undo journal.
[[nodiscard]] Result<RepairResult> repair_volume(Device& dev, const RepairOptions& opts);

} // namespace ntfs
