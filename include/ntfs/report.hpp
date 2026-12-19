// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#pragma once

#include "ntfs/repair.hpp"

#include <nlohmann/json.hpp>

namespace ntfs {

// The exit codes are the same as the exit codes of chkdsk. See
// https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/chkdsk
namespace exit_code {
inline constexpr int clean = 0;
inline constexpr int fixed = 1;
inline constexpr int cleanup = 2;
inline constexpr int errors = 3;
inline constexpr int usage = 64;
} // namespace exit_code

[[nodiscard]] int exit_code_for_check(const CheckResult& r) noexcept;
[[nodiscard]] int exit_code_for_repair(const RepairResult& r) noexcept;

enum class Mode : u8 { check, repair, dry_run };

struct ReportInput {
    std::string target;
    Mode mode = Mode::check;
    const CheckResult* check = nullptr; // the check, or the state before the repair
    const RepairResult* repair = nullptr;
    std::string undo_file;
    std::size_t changed_bytes = 0;
    bool committed = false;
    int exit_code = 0;
    bool verbose = false;
};

[[nodiscard]] std::string render_text(const ReportInput& in);
[[nodiscard]] nlohmann::json render_json(const ReportInput& in);
[[nodiscard]] nlohmann::json finding_json(const Finding& f);

// Gives notes in plain language about the probable cause of the findings.
[[nodiscard]] std::vector<std::string> diagnose(const CheckResult& r);

} // namespace ntfs
