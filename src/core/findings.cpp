// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/findings.hpp"

#include <array>

namespace ntfs {

namespace {
struct CodeInfo {
    std::string_view name;
    Severity severity;
    Stage stage;
};

constexpr std::array code_table = {
#define NTFS_X(name, sev, stage) CodeInfo{#name, Severity::sev, Stage::stage},
    NTFS_FINDING_CODES(NTFS_X)
#undef NTFS_X
};
} // namespace

std::string_view code_name(Code c) noexcept {
    return code_table.at(static_cast<std::size_t>(c)).name;
}
Severity default_severity(Code c) noexcept {
    return code_table.at(static_cast<std::size_t>(c)).severity;
}
Stage code_stage(Code c) noexcept {
    return code_table.at(static_cast<std::size_t>(c)).stage;
}

std::optional<Code> code_from_name(std::string_view name) noexcept {
    for (std::size_t i = 0; i < code_table.size(); ++i) {
        if (code_table[i].name == name) {
            return static_cast<Code>(i);
        }
    }
    return std::nullopt;
}

std::string_view severity_name(Severity s) noexcept {
    switch (s) {
    case Severity::info: return "info";
    case Severity::cleanup: return "cleanup";
    case Severity::minor: return "minor";
    case Severity::error: return "error";
    case Severity::critical: return "critical";
    }
    return "?";
}

std::string_view stage_name(Stage s) noexcept {
    switch (s) {
    case Stage::boot: return "Stage 0: Examining boot sector and system files";
    case Stage::records: return "Stage 1: Examining basic file system structure";
    case Stage::names: return "Stage 2: Examining file name linkage";
    case Stage::security: return "Stage 3: Examining security descriptors";
    case Stage::space: return "Stage 4: Examining cluster allocation";
    case Stage::surface: return "Stage 5: Looking for bad clusters";
    }
    return "?";
}

Finding make_finding(Code c, std::optional<u64> record, std::string message, u64 arg0, u64 arg1) {
    Finding f;
    f.code = c;
    f.severity = default_severity(c);
    f.stage = code_stage(c);
    f.record = record;
    f.message = std::move(message);
    f.arg0 = arg0;
    f.arg1 = arg1;
    return f;
}

} // namespace ntfs
