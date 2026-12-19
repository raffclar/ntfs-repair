// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#pragma once

#include "ntfs/core.hpp"

namespace ntfs {

// $Secure:$SDS keeps each descriptor in a 256 KiB block, and a copy in the next block.
inline constexpr u64 sds_block_size = 256 * 1024;

struct SdsEntry {
    u32 hash = 0;
    u32 security_id = 0;
    u64 offset = 0;
    u32 length = 0; // the header (20 bytes) and the descriptor
    Bytes descriptor;
};

[[nodiscard]] u32 security_hash(ByteSpan descriptor) noexcept;

// Checks a self-relative security descriptor, its SIDs and its ACLs. See
// https://learn.microsoft.com/en-us/windows/win32/secauthz/security-descriptors
[[nodiscard]] Status validate_security_descriptor(ByteSpan sd);

struct SdsScan {
    std::vector<SdsEntry> entries;
    std::vector<std::string> problems;
};
[[nodiscard]] SdsScan scan_sds(ByteSpan sds);

// The data part of a $SII or $SDH entry (the same 20-byte header as in $SDS).
[[nodiscard]] Bytes sds_header_bytes(const SdsEntry& e);

// Makes a security descriptor: the owner and group are BUILTIN\Administrators, and the DACL gives
// Everyone full access. The formatter writes it for all files.
[[nodiscard]] Bytes default_security_descriptor();

} // namespace ntfs
