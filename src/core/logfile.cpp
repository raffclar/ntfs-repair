// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/logfile.hpp"

#include "ntfs/fixup.hpp"
#include "ntfs/layout.hpp"

#include <algorithm>

namespace ntfs {

namespace {
constexpr u16 restart_volume_is_clean = 0x0002;
constexpr u16 no_client = 0xFFFF;

struct RestartPage {
    LogFileStatus status;
    u64 current_lsn = 0;
};

RestartPage inspect_restart_page(ByteSpan head, std::size_t off) {
    if (!in_bounds(head.size(), off, 0x30)) {
        return {{LogFileState::invalid, "restart page lies outside the data"}};
    }
    const u32 magic = get<u32>(head, off);
    if (magic != magic_rstr && magic != magic_chkd) {
        return {{LogFileState::invalid, std::format("restart page at offset {} has no RSTR signature", off)}};
    }
    const u32 sys_page = get<u32>(head, off + 0x10);
    const u32 log_page = get<u32>(head, off + 0x14);
    const u16 ra_off = get<u16>(head, off + 0x18);
    if (sys_page < 512 || (sys_page & (sys_page - 1)) != 0 || log_page < 512 || (log_page & (log_page - 1)) != 0) {
        return {{LogFileState::invalid, std::format("restart page at offset {} has invalid page sizes", off)}};
    }
    if (!in_bounds(head.size(), off, sys_page)) {
        return {{LogFileState::invalid, "restart page is larger than the data read"}};
    }
    Bytes page(head.begin() + static_cast<std::ptrdiff_t>(off),
               head.begin() + static_cast<std::ptrdiff_t>(off + sys_page));
    if (auto s = apply_fixups(page); !s) {
        return {{LogFileState::invalid, std::format("restart page at offset {}: {}", off, s.error().message)}};
    }
    if (!in_bounds(page.size(), ra_off, 0x10)) {
        return {{LogFileState::invalid, "restart area lies outside the restart page"}};
    }
    const u64 lsn = get<u64>(page, ra_off);
    const u16 in_use_list = get<u16>(page, ra_off + 0x0C);
    const u16 flags = get<u16>(page, ra_off + 0x0E);
    if ((flags & restart_volume_is_clean) != 0 || in_use_list == no_client) {
        return {{LogFileState::clean, "the restart area says the volume is clean"}, lsn};
    }
    return {{LogFileState::unclean, "the log has transactions that Windows did not apply (the volume was not "
                                    "shut down cleanly)"},
            lsn};
}
} // namespace

LogFileStatus inspect_logfile(ByteSpan head) {
    if (head.empty()) {
        return {LogFileState::invalid, "$LogFile is empty"};
    }
    // mkntfs and ntfsfix fill the log with 0xFF. Windows starts a new log when it mounts the volume.
    if (std::ranges::all_of(head, [](std::byte b) { return b == std::byte{0xFF}; })) {
        return {LogFileState::empty, "the log is empty"};
    }
    // NTFS writes the two restart pages in turn. The page with the larger current LSN is the
    // newer one. When the two pages have the same LSN but do not agree, the log is not clean.
    auto first = inspect_restart_page(head, 0);
    const u32 sys_page = head.size() >= 0x14 ? get<u32>(head, 0x10) : 4096U;
    auto second = inspect_restart_page(head, sys_page >= 512 && sys_page <= 65536 ? sys_page : 4096U);
    const bool first_ok = first.status.state != LogFileState::invalid;
    const bool second_ok = second.status.state != LogFileState::invalid;
    if (first_ok && second_ok) {
        if (first.current_lsn == second.current_lsn && first.status.state != second.status.state) {
            return first.status.state == LogFileState::unclean ? first.status : second.status;
        }
        return first.current_lsn >= second.current_lsn ? first.status : second.status;
    }
    return second_ok ? second.status : first.status;
}

} // namespace ntfs
