// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#pragma once

#include "ntfs/core.hpp"

namespace ntfs {

// The record numbers of the system files. See
// https://learn.microsoft.com/en-us/windows/win32/devnotes/master-file-table
namespace sysfile {
inline constexpr u64 mft = 0;
inline constexpr u64 mftmirr = 1;
inline constexpr u64 logfile = 2;
inline constexpr u64 volume = 3;
inline constexpr u64 attrdef = 4;
inline constexpr u64 root = 5;
inline constexpr u64 bitmap = 6;
inline constexpr u64 boot = 7;
inline constexpr u64 badclus = 8;
inline constexpr u64 secure = 9;
inline constexpr u64 upcase = 10;
inline constexpr u64 extend = 11;
inline constexpr u64 first_user = 16;
inline constexpr u64 first_normal = 24;
} // namespace sysfile

// $MFTMirr holds copies of records 0 to 3 ($MFT, $MFTMirr, $LogFile, $Volume).
inline constexpr u64 mirror_records = 4;

enum class AttrType : u32 {
    unused = 0,
    standard_information = 0x10,
    attribute_list = 0x20,
    file_name = 0x30,
    object_id = 0x40,
    security_descriptor = 0x50,
    volume_name = 0x60,
    volume_information = 0x70,
    data = 0x80,
    index_root = 0x90,
    index_allocation = 0xA0,
    bitmap = 0xB0,
    reparse_point = 0xC0,
    ea_information = 0xD0,
    ea = 0xE0,
    property_set = 0xF0,
    logged_utility_stream = 0x100,
    end = 0xFFFFFFFF,
};

[[nodiscard]] constexpr std::string_view attr_type_name(AttrType t) noexcept {
    switch (t) {
    case AttrType::standard_information: return "$STANDARD_INFORMATION";
    case AttrType::attribute_list: return "$ATTRIBUTE_LIST";
    case AttrType::file_name: return "$FILE_NAME";
    case AttrType::object_id: return "$OBJECT_ID";
    case AttrType::security_descriptor: return "$SECURITY_DESCRIPTOR";
    case AttrType::volume_name: return "$VOLUME_NAME";
    case AttrType::volume_information: return "$VOLUME_INFORMATION";
    case AttrType::data: return "$DATA";
    case AttrType::index_root: return "$INDEX_ROOT";
    case AttrType::index_allocation: return "$INDEX_ALLOCATION";
    case AttrType::bitmap: return "$BITMAP";
    case AttrType::reparse_point: return "$REPARSE_POINT";
    case AttrType::ea_information: return "$EA_INFORMATION";
    case AttrType::ea: return "$EA";
    case AttrType::property_set: return "$PROPERTY_SET";
    case AttrType::logged_utility_stream: return "$LOGGED_UTILITY_STREAM";
    default: return "unknown";
    }
}

[[nodiscard]] constexpr bool is_known_attr_type(u32 t) noexcept {
    switch (static_cast<AttrType>(t)) {
    case AttrType::standard_information:
    case AttrType::attribute_list:
    case AttrType::file_name:
    case AttrType::object_id:
    case AttrType::security_descriptor:
    case AttrType::volume_name:
    case AttrType::volume_information:
    case AttrType::data:
    case AttrType::index_root:
    case AttrType::index_allocation:
    case AttrType::bitmap:
    case AttrType::reparse_point:
    case AttrType::ea_information:
    case AttrType::ea:
    case AttrType::property_set:
    case AttrType::logged_utility_stream: return true;
    default: return false;
    }
}

namespace record_flags {
inline constexpr u16 in_use = 0x0001;
inline constexpr u16 directory = 0x0002;
inline constexpr u16 in_extend = 0x0004;
inline constexpr u16 view_index = 0x0008;
} // namespace record_flags

namespace attr_flags {
inline constexpr u16 compressed = 0x0001;
inline constexpr u16 compression_mask = 0x00FF;
inline constexpr u16 encrypted = 0x4000;
inline constexpr u16 sparse = 0x8000;
} // namespace attr_flags

// See https://learn.microsoft.com/en-us/windows/win32/fileio/file-attribute-constants
namespace file_attr {
inline constexpr u32 readonly = 0x0001;
inline constexpr u32 hidden = 0x0002;
inline constexpr u32 system = 0x0004;
inline constexpr u32 directory = 0x0010;
inline constexpr u32 archive = 0x0020;
inline constexpr u32 normal = 0x0080;
inline constexpr u32 sparse = 0x0200;
inline constexpr u32 reparse = 0x0400;
inline constexpr u32 compressed = 0x0800;
inline constexpr u32 encrypted = 0x4000;
inline constexpr u32 dup_file_name_index_present = 0x10000000;
inline constexpr u32 dup_view_index_present = 0x20000000;
} // namespace file_attr

enum class FileNameSpace : u8 { posix = 0, win32 = 1, dos = 2, win32_and_dos = 3 };

enum class Collation : u32 {
    binary = 0x00,
    file_name = 0x01,
    unicode_string = 0x02,
    ntofs_ulong = 0x10,
    ntofs_sid = 0x11,
    ntofs_security_hash = 0x12,
    ntofs_ulongs = 0x13,
};

namespace index_entry_flags {
inline constexpr u16 has_subnode = 0x0001;
inline constexpr u16 last = 0x0002;
} // namespace index_entry_flags

namespace index_header_flags {
inline constexpr u8 large_index = 0x01; // the node has child nodes
} // namespace index_header_flags

namespace volume_flags {
inline constexpr u16 dirty = 0x0001;
inline constexpr u16 resize_logfile = 0x0002;
inline constexpr u16 upgrade_on_mount = 0x0004;
inline constexpr u16 mounted_on_nt4 = 0x0008;
inline constexpr u16 delete_usn_underway = 0x0010;
inline constexpr u16 repair_object_id = 0x0020;
inline constexpr u16 chkdsk_underway = 0x4000;
inline constexpr u16 modified_by_chkdsk = 0x8000;
} // namespace volume_flags

inline constexpr u32 magic_file = 0x454C4946; // "FILE"
inline constexpr u32 magic_baad = 0x44414142; // "BAAD"
inline constexpr u32 magic_indx = 0x58444E49; // "INDX"
inline constexpr u32 magic_rstr = 0x52545352; // "RSTR"
inline constexpr u32 magic_rcrd = 0x44524352; // "RCRD"
inline constexpr u32 magic_chkd = 0x444B4843; // "CHKD"

inline constexpr std::size_t fixup_stride = 512;

} // namespace ntfs
