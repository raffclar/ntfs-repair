// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#pragma once

#include "ntfs/core.hpp"

namespace ntfs {

enum class LogFileState : u8 { empty, clean, unclean, invalid };

struct LogFileStatus {
    LogFileState state = LogFileState::invalid;
    std::string detail;
};

// The input is the start of the $LogFile stream, with the two restart pages.
[[nodiscard]] LogFileStatus inspect_logfile(ByteSpan head);

} // namespace ntfs
