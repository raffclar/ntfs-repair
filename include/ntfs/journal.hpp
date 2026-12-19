// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#pragma once

#include "ntfs/device.hpp"

#include <filesystem>

namespace ntfs {

// An undo file holds the old bytes of each range that a repair changes. The tool writes the file
// and flushes it to disk before the repair writes to the device. Thus "undo" can always restore
// the volume, also after a crash during the repair.
enum class UndoState : u32 { prepared = 0, applied = 1, undone = 2 };

struct UndoInfo {
    UndoState state = UndoState::prepared;
    u64 device_size = 0;
    u64 serial = 0;
    u64 created = 0;
    u64 extents = 0;
    u64 bytes = 0;
};

// Writes the undo file (which must not exist), then the changes. Then it sets the file state to
// "applied".
Status commit_changes(Device& target, std::span<const OverlayDevice::Extent> changes,
                      const std::filesystem::path& undo_path, u64 serial);

[[nodiscard]] Result<UndoInfo> read_undo_info(const std::filesystem::path& undo_path);

// Restores the old bytes. Without force, each range must hold the bytes that the repair wrote,
// or the old bytes. If a range holds other bytes, the function writes nothing.
[[nodiscard]] Result<UndoInfo> apply_undo(Device& target, const std::filesystem::path& undo_path, bool force);

} // namespace ntfs
