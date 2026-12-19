// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#pragma once

#include "ntfs/checker.hpp"
#include "ntfs/format.hpp"
#include "ntfs/writer.hpp"

#include <filesystem>

namespace ntfs::test {

// 2022-06-18. A fixed time for the tests to check against
inline constexpr u64 fixed_time = 133'000'000'000'000'000ULL;

// Fills a volume with a tree that uses most NTFS features: resident and non-resident data, a
// directory with a multi-level index, hard links, an alternate data stream, a sparse file,
// Win32 and DOS names, and a deep path.
Status populate(Device& dev, unsigned many_files = 300);

// Formats a volume in memory, and fills it when fill is true.
[[nodiscard]] Result<std::unique_ptr<MemoryDevice>> make_volume(const FormatOptions& opts, u64 size, bool fill = true,
                                                                unsigned many_files = 300);

// Finds a file from its path ("/docs/readme.txt"). It uses the indexes, as a driver does.
[[nodiscard]] Result<FileRef> find_path(Device& dev, std::string_view path);

struct CorruptionKind {
    std::string_view name;
    std::string_view description;
};
[[nodiscard]] std::span<const CorruptionKind> corruption_kinds();
// Damages the volume with one kind of damage. The volume must have the tree from populate().
Status corrupt(Device& dev, std::string_view kind);

// Puts a volume in a fixed VHD, with an MBR partition at 1 MiB. Windows can then mount the VHD
// (Mount-DiskImage) and run chkdsk on it.
[[nodiscard]] Bytes to_vhd(ByteSpan volume);
// Takes the volume out of a VHD from to_vhd, or from Windows with one partition.
[[nodiscard]] Result<Bytes> from_vhd(ByteSpan vhd);

[[nodiscard]] Result<Bytes> read_file(const std::filesystem::path& p);
Status write_file(const std::filesystem::path& p, ByteSpan data);
[[nodiscard]] Result<Bytes> zstd_decompress(ByteSpan data);
[[nodiscard]] Bytes zstd_compress(ByteSpan data, int level = 19);
[[nodiscard]] std::string sha256_hex(ByteSpan data);

// A new path in the temp directory that no other test or test run uses. Thus parallel runs of
// the tests do not use the same file.
std::filesystem::path temp_path(std::string_view name);

} // namespace ntfs::test
