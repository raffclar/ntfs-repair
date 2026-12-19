// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/index.hpp"

#include "ntfs/attrs.hpp"
#include "ntfs/fixup.hpp"

#include <algorithm>

namespace ntfs {

std::size_t IndexEntry::disk_size(bool view) const noexcept {
    std::size_t n = 0x10 + key.size();
    if (view) {
        n += data.size();
    }
    n = align_up(n, 8);
    if (subnode) {
        n += 8;
    }
    return n;
}

namespace {

constexpr std::size_t index_header_size = 0x10;
constexpr std::size_t block_header_size = 0x18;

void serialize_entry(const IndexEntry& e, bool view, MutableByteSpan out) {
    const std::size_t len = e.disk_size(view);
    std::fill(out.begin(), out.begin() + static_cast<std::ptrdiff_t>(len), std::byte{0});
    u64 head = e.head;
    if (view && !e.is_end()) {
        const u64 data_off = 0x10 + e.key.size();
        head = data_off | (u64{static_cast<u16>(e.data.size())} << 16);
    }
    put<u64>(out, 0, head);
    put<u16>(out, 8, static_cast<u16>(len));
    put<u16>(out, 0x0A, static_cast<u16>(e.key.size()));
    u16 flags = e.flags & index_entry_flags::last;
    if (e.subnode) {
        flags |= index_entry_flags::has_subnode;
    }
    put<u16>(out, 0x0C, flags);
    std::copy(e.key.begin(), e.key.end(), out.begin() + 0x10);
    if (view) {
        std::copy(e.data.begin(), e.data.end(), out.begin() + 0x10 + static_cast<std::ptrdiff_t>(e.key.size()));
    }
    if (e.subnode) {
        put<u64>(out, len - 8, *e.subnode);
    }
}

} // namespace

Result<IndexNode> parse_index_node(ByteSpan region, std::size_t hdr, bool view, std::vector<std::string>& problems) {
    if (!in_bounds(region.size(), hdr, index_header_size)) {
        return fail(Errc::corrupt, "index header lies outside its buffer");
    }
    IndexNode node;
    const u32 entries_off = get<u32>(region, hdr);
    node.index_length = get<u32>(region, hdr + 4);
    node.allocated_size = get<u32>(region, hdr + 8);
    node.has_children = (get<u8>(region, hdr + 0x0C) & index_header_flags::large_index) != 0;
    if (entries_off < index_header_size || entries_off % 8 != 0) {
        return failf(Errc::corrupt, "index entries offset 0x{:x} is invalid", entries_off);
    }
    if (node.index_length < entries_off || node.index_length > node.allocated_size ||
        !in_bounds(region.size(), hdr, node.allocated_size)) {
        return failf(Errc::corrupt, "index length {} / allocated size {} are invalid", node.index_length,
                     node.allocated_size);
    }
    const std::size_t end = hdr + node.index_length;
    std::size_t pos = hdr + entries_off;
    while (true) {
        if (!in_bounds(end, pos, 0x10)) {
            return failf(Errc::corrupt, "index entry at offset 0x{:x} runs past the end of the node", pos);
        }
        IndexEntry e;
        e.head = get<u64>(region, pos);
        const u16 len = get<u16>(region, pos + 8);
        const u16 key_len = get<u16>(region, pos + 0x0A);
        e.flags = get<u16>(region, pos + 0x0C);
        const bool sub = (e.flags & index_entry_flags::has_subnode) != 0;
        if (len < 0x10 + (sub ? 8U : 0U) || len % 8 != 0 || !in_bounds(end, pos, len)) {
            return failf(Errc::corrupt, "index entry at offset 0x{:x} has invalid length {}", pos, len);
        }
        if ((e.flags & ~(index_entry_flags::has_subnode | index_entry_flags::last)) != 0) {
            problems.push_back(std::format("index entry at offset 0x{:x} has unknown flags 0x{:x}", pos, e.flags));
        }
        if (sub != node.has_children) {
            return failf(Errc::corrupt,
                         "index entry at offset 0x{:x} {} a down pointer, but the node {} children (a downpointer "
                         "does not match the node type)",
                         pos, sub ? "has" : "lacks", node.has_children ? "has" : "has no");
        }
        if (sub) {
            e.subnode = get<u64>(region, pos + len - 8);
        }
        if (!e.is_end()) {
            const std::size_t key_space = len - 0x10 - (sub ? 8U : 0U);
            if (key_len == 0 || key_len > key_space) {
                return failf(Errc::corrupt, "index entry at offset 0x{:x} has invalid key length {}", pos, key_len);
            }
            e.key.assign(region.begin() + static_cast<std::ptrdiff_t>(pos + 0x10),
                         region.begin() + static_cast<std::ptrdiff_t>(pos + 0x10 + key_len));
            if (view) {
                const u16 doff = static_cast<u16>(e.head & 0xFFFF);
                const u16 dlen = static_cast<u16>((e.head >> 16) & 0xFFFF);
                if (dlen > 0) {
                    if (doff < 0x10 + key_len || !in_bounds(len - (sub ? 8U : 0U), doff, dlen)) {
                        return failf(Errc::corrupt, "index entry at offset 0x{:x} has its data outside the entry", pos);
                    }
                    e.data.assign(region.begin() + static_cast<std::ptrdiff_t>(pos + doff),
                                  region.begin() + static_cast<std::ptrdiff_t>(pos + doff + dlen));
                }
            }
        }
        const bool last = e.is_end();
        node.entries.push_back(std::move(e));
        pos += len;
        if (last) {
            break;
        }
    }
    return node;
}

Result<IndexRoot> parse_index_root(ByteSpan v, std::vector<std::string>& problems) {
    if (v.size() < 0x20) {
        return fail(Errc::corrupt, "$INDEX_ROOT is too short");
    }
    IndexRoot r;
    r.header.indexed_type = get<u32>(v, 0);
    r.header.collation = static_cast<Collation>(get<u32>(v, 4));
    r.header.block_size = get<u32>(v, 8);
    r.header.clusters_per_block = get<u8>(v, 0x0C);
    if (r.header.block_size < 512 || r.header.block_size > max_index_block_size ||
        (r.header.block_size & (r.header.block_size - 1)) != 0) {
        return failf(Errc::corrupt, "$INDEX_ROOT index block size {} is invalid", r.header.block_size);
    }
    auto node = parse_index_node(v, 0x10, r.header.is_view(), problems);
    if (!node) {
        return std::unexpected(node.error());
    }
    r.node = std::move(*node);
    return r;
}

Result<IndexNode> parse_index_block(ByteSpan b, u64 expected_vcn, bool view, std::vector<std::string>& problems) {
    if (b.size() < block_header_size + index_header_size) {
        return fail(Errc::corrupt, "index block is too small");
    }
    if (get<u32>(b, 0) != magic_indx) {
        return fail(Errc::corrupt, "index block has no INDX signature");
    }
    const u64 vcn = get<u64>(b, 0x10);
    if (vcn != expected_vcn) {
        return failf(Errc::corrupt, "index block at VCN {} says it is VCN {}", expected_vcn, vcn);
    }
    auto node = parse_index_node(b, block_header_size, view, problems);
    if (!node) {
        return std::unexpected(node.error());
    }
    // The entries must start after the update sequence array, or the fixups change the entries.
    const u32 usa_end = get<u16>(b, 4) + 2U * get<u16>(b, 6);
    if (block_header_size + get<u32>(b, block_header_size) < usa_end) {
        return failf(Errc::corrupt, "index block at VCN {}: the entries overlap the update sequence array", vcn);
    }
    if (block_header_size + node->allocated_size != b.size()) {
        problems.push_back(std::format("index block at VCN {} has allocated size {} (expected {})", vcn,
                                       node->allocated_size, b.size() - block_header_size));
    }
    return node;
}

int Collator::compare(ByteSpan a, ByteSpan b) const {
    auto cmp_u32 = [](u32 x, u32 y) { return x < y ? -1 : (x > y ? 1 : 0); };
    switch (rule_) {
    case Collation::file_name: {
        auto fa = FileNameAttr::parse(a);
        auto fb = FileNameAttr::parse(b);
        if (!fa || !fb) {
            // Keys that do not parse sort after keys that do. Two such keys sort by their bytes,
            // so that two different keys are never equal.
            if (fa || fb) {
                return fa ? -1 : 1;
            }
            const auto c = std::lexicographical_compare_three_way(a.begin(), a.end(), b.begin(), b.end());
            return c < 0 ? -1 : (c > 0 ? 1 : 0);
        }
        return upcase_ != nullptr               ? upcase_->compare_names(fa->name, fb->name)
               : fa->name.compare(fb->name) < 0 ? -1
                                                : (fa->name == fb->name ? 0 : 1);
    }
    case Collation::ntofs_ulong:
        if (a.size() >= 4 && b.size() >= 4) {
            return cmp_u32(get<u32>(a, 0), get<u32>(b, 0));
        }
        break;
    case Collation::ntofs_security_hash:
        if (a.size() >= 8 && b.size() >= 8) {
            if (int c = cmp_u32(get<u32>(a, 0), get<u32>(b, 0)); c != 0) {
                return c;
            }
            return cmp_u32(get<u32>(a, 4), get<u32>(b, 4));
        }
        break;
    case Collation::ntofs_ulongs: {
        const std::size_t n = std::min(a.size(), b.size()) / 4;
        for (std::size_t i = 0; i < n; ++i) {
            if (int c = cmp_u32(get<u32>(a, i * 4), get<u32>(b, i * 4)); c != 0) {
                return c;
            }
        }
        return a.size() < b.size() ? -1 : (a.size() > b.size() ? 1 : 0);
    }
    case Collation::unicode_string: {
        const auto sa = read_utf16(a, 0, a.size() / 2);
        const auto sb = read_utf16(b, 0, b.size() / 2);
        return upcase_ != nullptr ? upcase_->compare_names(sa, sb) : sa.compare(sb);
    }
    case Collation::ntofs_sid:
    case Collation::binary:
    default: break;
    }
    const std::size_t n = std::min(a.size(), b.size());
    if (int c = std::memcmp(a.data(), b.data(), n); c != 0) {
        return c < 0 ? -1 : 1;
    }
    return a.size() < b.size() ? -1 : (a.size() > b.size() ? 1 : 0);
}

IndexEntry make_file_name_entry(FileRef ref, Bytes file_name_value) {
    IndexEntry e;
    e.head = ref.raw;
    e.key = std::move(file_name_value);
    return e;
}

IndexEntry make_view_entry(Bytes key, Bytes data) {
    IndexEntry e;
    e.key = std::move(key);
    e.data = std::move(data);
    return e;
}

namespace {

struct Item {
    IndexEntry entry; // subnode is the left child (no subnode at the leaf level)
};

IndexEntry end_entry(std::optional<u64> child) {
    IndexEntry e;
    e.flags = index_entry_flags::last;
    e.subnode = child;
    return e;
}

std::size_t node_bytes(std::span<const Item> items, std::size_t first, std::size_t last, bool view,
                       std::optional<u64> end_child) {
    std::size_t n = end_entry(end_child).disk_size(view);
    for (std::size_t i = first; i < last; ++i) {
        n += items[i].entry.disk_size(view);
    }
    return n;
}

Bytes write_block(std::span<const IndexEntry> entries, bool has_children, u64 vcn, u32 block_size, bool view) {
    Bytes b(block_size);
    MutableByteSpan s(b);
    const u16 usa_count = static_cast<u16>(block_size / fixup_stride + 1);
    put<u32>(s, 0, magic_indx);
    put<u16>(s, 4, 0x28);
    put<u16>(s, 6, usa_count);
    put<u64>(s, 0x10, vcn);
    put<u16>(s, 0x28, 1);
    const u32 entries_off = static_cast<u32>(align_up(0x28 + 2U * usa_count, 8) - block_header_size);
    std::size_t pos = block_header_size + entries_off;
    for (const auto& e : entries) {
        serialize_entry(e, view, s.subspan(pos));
        pos += e.disk_size(view);
    }
    put<u32>(s, block_header_size, entries_off);
    put<u32>(s, block_header_size + 4, static_cast<u32>(pos - block_header_size));
    put<u32>(s, block_header_size + 8, block_size - static_cast<u32>(block_header_size));
    put<u8>(s, block_header_size + 0x0C, has_children ? index_header_flags::large_index : 0);
    (void)prepare_fixups(s);
    return b;
}

} // namespace

Result<BuiltIndex> build_index(const IndexBuildParams& p, std::span<const IndexEntry> sorted) {
    const bool view = p.header.is_view();
    const u32 bs = p.header.block_size;
    const std::size_t block_entries_off = align_up(0x28 + 2U * (bs / fixup_stride + 1), 8);
    const std::size_t block_capacity = bs - block_entries_off;
    const std::size_t root_capacity =
        p.max_root_value_size > 0x20 ? p.max_root_value_size - 0x20 : 0; // the root header and the index header

    BuiltIndex out;
    std::vector<Item> items;
    items.reserve(sorted.size());
    for (const auto& e : sorted) {
        Item it{e};
        it.entry.subnode.reset();
        it.entry.flags = 0;
        if (it.entry.disk_size(view) + 0x18 + 8 > block_capacity) {
            return fail(Errc::invalid_argument, "an index entry is larger than an index block");
        }
        items.push_back(std::move(it));
    }
    std::optional<u64> last_child;
    bool level_has_children = false;

    while (true) {
        if (node_bytes(items, 0, items.size(), view, last_child) <= root_capacity) {
            break;
        }
        std::vector<Item> parent;
        std::size_t i = 0;
        while (i < items.size()) {
            std::size_t j = i;
            // Put as many entries as possible in the block, but keep space for the end entry.
            while (j < items.size() &&
                   node_bytes(items, i, j + 1, view, level_has_children ? std::optional<u64>(0) : std::nullopt) <=
                       block_capacity) {
                ++j;
            }
            std::optional<u64> end_child;
            std::size_t next = j;
            if (j < items.size()) {
                // items[j] goes up to the parent level. Make sure that a node comes after it.
                if (j + 1 == items.size() && j - i >= 2) {
                    --j;
                }
                end_child = items[j].entry.subnode;
                next = j + 1;
            } else {
                end_child = last_child;
            }
            if (j == i && j < items.size()) {
                return fail(Errc::invalid_argument, "index entries are too large to build a tree");
            }
            std::vector<IndexEntry> node;
            for (std::size_t k = i; k < j; ++k) {
                node.push_back(items[k].entry);
            }
            node.push_back(end_entry(end_child));
            const u64 vcn = static_cast<u64>(out.blocks.size()) * p.vcn_per_block;
            out.blocks.push_back(write_block(node, level_has_children, vcn, bs, view));
            if (j < items.size()) {
                Item sep = items[j];
                sep.entry.subnode = vcn;
                parent.push_back(std::move(sep));
            } else {
                last_child = vcn;
            }
            i = next;
        }
        if (parent.empty() && !last_child) {
            return fail(Errc::invalid_argument, "index build did not converge");
        }
        // The last block set last_child. The parent level holds the keys between the blocks.
        items = std::move(parent);
        level_has_children = true;
        out.large = true;
    }

    std::vector<IndexEntry> root_entries;
    for (auto& it : items) {
        root_entries.push_back(std::move(it.entry));
    }
    root_entries.push_back(end_entry(level_has_children ? last_child : std::nullopt));
    std::size_t len = 0;
    for (const auto& e : root_entries) {
        len += e.disk_size(view);
    }
    out.root_value.resize(0x20 + len);
    MutableByteSpan r(out.root_value);
    put<u32>(r, 0, p.header.indexed_type);
    put<u32>(r, 4, static_cast<u32>(p.header.collation));
    put<u32>(r, 8, p.header.block_size);
    put<u8>(r, 0x0C, p.header.clusters_per_block);
    put<u32>(r, 0x10, 0x10);
    put<u32>(r, 0x14, static_cast<u32>(0x10 + len));
    put<u32>(r, 0x18, static_cast<u32>(0x10 + len));
    put<u8>(r, 0x1C, level_has_children ? index_header_flags::large_index : 0);
    std::size_t pos = 0x20;
    for (const auto& e : root_entries) {
        serialize_entry(e, view, r.subspan(pos));
        pos += e.disk_size(view);
    }
    return out;
}

} // namespace ntfs
