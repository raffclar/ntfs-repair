// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#pragma once

#include "ntfs/layout.hpp"
#include "ntfs/upcase.hpp"

#include <optional>

namespace ntfs {

struct IndexEntry {
    // In $I30, the file reference. In a view index: data offset (u16), data length (u16), 0 (u32).
    u64 head = 0;
    u16 flags = 0;
    Bytes key;
    Bytes data;                 // only in view indexes
    std::optional<u64> subnode; // the VCN of the child node, which holds the smaller keys

    [[nodiscard]] bool is_end() const noexcept { return (flags & index_entry_flags::last) != 0; }
    [[nodiscard]] FileRef file_ref() const noexcept { return FileRef(head); }
    [[nodiscard]] std::size_t disk_size(bool view) const noexcept;
};

struct IndexNode {
    std::vector<IndexEntry> entries; // the last entry is the end entry
    bool has_children = false;
    u32 index_length = 0;
    u32 allocated_size = 0;
};

// NTFS index blocks are at most 64 KiB. A larger value in $INDEX_ROOT is damage.
inline constexpr u32 max_index_block_size = 65536;

struct IndexRootHeader {
    u32 indexed_type = 0x30; // 0 in view indexes
    Collation collation = Collation::file_name;
    u32 block_size = 4096;
    u8 clusters_per_block = 1;
    [[nodiscard]] bool is_view() const noexcept { return indexed_type == 0; }
};

struct IndexRoot {
    IndexRootHeader header;
    IndexNode node;
};

// Parses the node at an INDEX_HEADER. It adds problems that are not fatal to problems.
[[nodiscard]] Result<IndexNode> parse_index_node(ByteSpan region, std::size_t header_off, bool view,
                                                 std::vector<std::string>& problems);
[[nodiscard]] Result<IndexRoot> parse_index_root(ByteSpan value, std::vector<std::string>& problems);
// Apply the fixups to block first. The VCN in the block must be expected_vcn.
[[nodiscard]] Result<IndexNode> parse_index_block(ByteSpan block, u64 expected_vcn, bool view,
                                                  std::vector<std::string>& problems);

class Collator {
public:
    Collator(Collation rule, const Upcase* upcase) : rule_(rule), upcase_(upcase) {}
    [[nodiscard]] int compare(ByteSpan a, ByteSpan b) const;
    [[nodiscard]] Collation rule() const noexcept { return rule_; }

private:
    Collation rule_;
    const Upcase* upcase_;
};

// Builds a balanced index B-tree from sorted entries. The result is the $INDEX_ROOT value and
// the index blocks, with their fixups. Block i is at VCN i * vcn_per_block.
struct BuiltIndex {
    Bytes root_value;
    std::vector<Bytes> blocks;
    bool large = false;
};

struct IndexBuildParams {
    IndexRootHeader header;
    u32 max_root_value_size = 0; // the space for the $INDEX_ROOT value
    u32 vcn_per_block = 1;       // block_size / (cluster size or 512)
};

[[nodiscard]] Result<BuiltIndex> build_index(const IndexBuildParams& params, std::span<const IndexEntry> sorted);

[[nodiscard]] IndexEntry make_file_name_entry(FileRef ref, Bytes file_name_value);
[[nodiscard]] IndexEntry make_view_entry(Bytes key, Bytes data);

} // namespace ntfs
