// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#pragma once

#include "ntfs/core.hpp"

namespace ntfs {

// The $UpCase table gives the upper-case form of each UTF-16 code unit. NTFS compares file
// names with the table on the volume, so the checker always uses that table.
class Upcase {
public:
    static constexpr std::size_t entries = 65536;
    static constexpr std::size_t byte_size = entries * 2;

    Upcase();
    [[nodiscard]] static Result<Upcase> from_bytes(ByteSpan data);
    // Makes a table from the Unicode case ranges, as mkntfs does. The formatter uses it.
    [[nodiscard]] static Upcase build_default();
    // The $Info stream of $UpCase for the default table, as mkntfs writes it: the size (32), and a
    // CRC-64 of the table. Windows chkdsk says "bad on-disk uppercase table" without this stream.
    [[nodiscard]] static Bytes default_info();

    [[nodiscard]] char16_t up(char16_t c) const noexcept { return table_[c]; }
    [[nodiscard]] Bytes to_bytes() const;
    // Gives the problems that make name lookup fail (for example, when 'a' does not map to 'A').
    [[nodiscard]] std::vector<std::string> validate() const;

    // The file name collation. It compares the upper-case names first. When they are equal, it
    // compares the names as they are.
    [[nodiscard]] int compare_names(std::u16string_view a, std::u16string_view b) const noexcept;
    [[nodiscard]] bool names_equal_ignore_case(std::u16string_view a, std::u16string_view b) const noexcept;

private:
    std::vector<char16_t> table_;
};

} // namespace ntfs
