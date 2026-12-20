// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#pragma once

#include "ntfs/layout.hpp"

namespace ntfs {

// See https://learn.microsoft.com/en-us/windows/win32/devnotes/standard-information
struct StandardInformation {
    u64 creation_time = 0;
    u64 modification_time = 0;
    u64 mft_modification_time = 0;
    u64 access_time = 0;
    u32 file_attributes = 0;
    u32 max_versions = 0;
    u32 version = 0;
    u32 class_id = 0;
    bool extended = true; // NTFS 3.x form (0x48 bytes) with security_id
    u32 owner_id = 0;
    u32 security_id = 0;
    u64 quota_charged = 0;
    u64 usn = 0;

    [[nodiscard]] static Result<StandardInformation> parse(ByteSpan v);
    [[nodiscard]] Bytes serialize() const;
};

// See https://learn.microsoft.com/en-us/windows/win32/devnotes/file-name and
// https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file
struct FileNameAttr {
    FileRef parent;
    u64 creation_time = 0;
    u64 modification_time = 0;
    u64 mft_modification_time = 0;
    u64 access_time = 0;
    u64 allocated_size = 0;
    u64 data_size = 0;
    u32 file_attributes = 0;
    u32 reparse_or_ea = 0;
    FileNameSpace name_space = FileNameSpace::win32_and_dos;
    std::u16string name;

    static constexpr std::size_t header_size = 0x42;
    [[nodiscard]] static Result<FileNameAttr> parse(ByteSpan v);
    [[nodiscard]] Bytes serialize() const;
    [[nodiscard]] bool is_dos_only() const noexcept { return name_space == FileNameSpace::dos; }
};

// A name in the DOS namespace, or in the Win32 and DOS namespace, must be a valid 8.3 name.
// Windows chkdsk says that other names in these namespaces are invalid.
[[nodiscard]] bool is_valid_dos_name(std::u16string_view name) noexcept;
// The namespace of a new name that has no DOS name of its own: Win32 and DOS for a valid 8.3
// name, and POSIX for other names. Windows chkdsk wants a DOS name for each Win32 name, so a long
// name without a DOS name goes in the POSIX namespace, as ntfs-3g does.
[[nodiscard]] FileNameSpace namespace_for(std::u16string_view name) noexcept;

struct VolumeInformation {
    u8 major = 3;
    u8 minor = 1;
    u16 flags = 0;
    [[nodiscard]] static Result<VolumeInformation> parse(ByteSpan v);
    [[nodiscard]] Bytes serialize() const;
};

// See https://learn.microsoft.com/en-us/windows/win32/devnotes/attribute-list-entry
struct AttrListEntry {
    AttrType type = AttrType::unused;
    u16 length = 0;
    u64 lowest_vcn = 0;
    FileRef ref;
    u16 instance = 0;
    std::u16string name;
};

[[nodiscard]] Result<std::vector<AttrListEntry>> parse_attribute_list(ByteSpan v);
[[nodiscard]] Bytes serialize_attribute_list(std::span<const AttrListEntry> entries);

// Gives the current time as a Windows FILETIME (100 ns intervals since 1601-01-01).
// See https://learn.microsoft.com/en-us/windows/win32/sysinfo/file-times
[[nodiscard]] u64 filetime_now();

} // namespace ntfs
