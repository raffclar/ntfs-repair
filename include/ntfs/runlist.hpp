// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#pragma once

#include "ntfs/core.hpp"

#include <optional>

namespace ntfs {

// One run of a non-resident attribute. An lcn below zero shows a sparse run (no clusters).
struct Run {
    u64 vcn = 0;
    i64 lcn = -1;
    u64 length = 0;

    [[nodiscard]] constexpr bool sparse() const noexcept { return lcn < 0; }
    constexpr bool operator==(const Run&) const = default;
};

using RunList = std::vector<Run>;

// Decodes NTFS mapping pairs. It checks the encoding (lengths, signs, LCN >= 0, overflow).
// The caller must check the LCNs against the volume size.
[[nodiscard]] Result<RunList> decode_runlist(ByteSpan mapping_pairs, u64 lowest_vcn);

// Encodes runs with contiguous VCNs as mapping pairs, with a zero byte at the end.
[[nodiscard]] Bytes encode_runlist(std::span<const Run> runs);

// Gives the number of clusters that the runs cover, sparse runs included.
[[nodiscard]] u64 runlist_clusters(std::span<const Run> runs) noexcept;

// Gives the LCN of a VCN: -1 in a sparse run, nullopt when no run contains the VCN.
[[nodiscard]] std::optional<i64> runlist_lookup(std::span<const Run> runs, u64 vcn) noexcept;
// The run that holds vcn, or nullptr. The runs must be in VCN order (as the decoder and the
// attribute views give them). The search is binary, so a long runlist stays fast.
[[nodiscard]] const Run* runlist_find(std::span<const Run> runs, u64 vcn) noexcept;

// Joins adjacent runs that are also contiguous on the disk.
void runlist_normalize(RunList& runs);

} // namespace ntfs
