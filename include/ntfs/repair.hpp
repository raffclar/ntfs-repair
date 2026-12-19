// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#pragma once

#include "ntfs/checker.hpp"
#include "ntfs/writer.hpp"

namespace ntfs {

struct RepairOptions {
    CheckOptions check;
    bool discard_log = false; // repair also when $LogFile has transactions that Windows did not apply
    unsigned max_passes = 4;
    std::function<void(const std::string&)> on_action;
};

struct RepairResult {
    CheckResult before;
    CheckResult after;
    std::vector<std::string> actions;
    unsigned passes = 0;
    // True when the last check found no problem of minor severity or higher.
    bool clean = false;
};

// Repairs the volume on dev. Use an OverlayDevice (or a copy) for dev. The caller looks at the
// result, and then writes the changes with the undo journal.
[[nodiscard]] Result<RepairResult> repair_volume(Device& dev, const RepairOptions& opts);

} // namespace ntfs
