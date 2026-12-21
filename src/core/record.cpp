// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/record.hpp"

#include "ntfs/fixup.hpp"

#include <algorithm>
#include <set>

namespace ntfs {

const Attribute* MftRecord::find(AttrType t, std::u16string_view name) const noexcept {
    for (const auto& a : attrs) {
        if (a.type == t && a.name == name) {
            return &a;
        }
    }
    return nullptr;
}

Attribute* MftRecord::find(AttrType t, std::u16string_view name) noexcept {
    for (auto& a : attrs) {
        if (a.type == t && a.name == name) {
            return &a;
        }
    }
    return nullptr;
}

std::vector<const Attribute*> MftRecord::find_all(AttrType t) const {
    std::vector<const Attribute*> out;
    for (const auto& a : attrs) {
        if (a.type == t) {
            out.push_back(&a);
        }
    }
    return out;
}

Result<RecordParse> parse_record(ByteSpan raw, u64 number, u64 cluster_count) {
    RecordParse out;
    auto& r = out.record;
    r.number = number;
    auto add = [&](Code c, std::string msg, u64 a0 = 0, u64 a1 = 0) {
        out.findings.push_back(make_finding(c, number, std::move(msg), a0, a1));
    };
    if (raw.size() < 0x30) {
        return fail(Errc::corrupt, "record buffer too small");
    }
    r.magic = get<u32>(raw, 0);
    if (r.magic != magic_file) {
        return fail(Errc::corrupt, r.magic == magic_baad ? "record is marked BAAD" : "record has no FILE signature");
    }
    r.usa_offset = get<u16>(raw, 4);
    r.usa_count = get<u16>(raw, 6);
    r.lsn = get<u64>(raw, 8);
    r.sequence = get<u16>(raw, 0x10);
    r.link_count = get<u16>(raw, 0x12);
    r.attrs_offset = get<u16>(raw, 0x14);
    r.flags = get<u16>(raw, 0x16);
    r.bytes_in_use = get<u32>(raw, 0x18);
    r.bytes_allocated = get<u32>(raw, 0x1C);
    r.base = FileRef(get<u64>(raw, 0x20));
    r.next_instance = get<u16>(raw, 0x28);
    if (in_bounds(raw.size(), r.usa_offset, 2)) {
        r.usn = get<u16>(raw, r.usa_offset);
    }
    // NTFS 3.1 keeps the record number at 0x2C. NTFS 3.0 has the update sequence array at 0x2A.
    r.has_stored_number = r.usa_offset >= 0x30;
    if (r.has_stored_number) {
        r.stored_number = get<u32>(raw, 0x2C);
    }

    if (r.bytes_allocated != raw.size()) {
        return failf(Errc::corrupt, "allocated size {} does not match the record size {}", r.bytes_allocated,
                     raw.size());
    }
    if (r.bytes_in_use > r.bytes_allocated || r.bytes_in_use < 0x30 || r.bytes_in_use % 8 != 0) {
        return failf(Errc::corrupt, "bytes in use ({}) is invalid", r.bytes_in_use);
    }
    const u32 usa_end = r.usa_offset + 2U * r.usa_count;
    if (r.attrs_offset % 8 != 0 || r.attrs_offset < usa_end || r.attrs_offset + 8U > r.bytes_in_use) {
        return failf(Errc::corrupt, "first attribute offset 0x{:x} is invalid", r.attrs_offset);
    }
    if (r.has_stored_number && r.stored_number != static_cast<u32>(number)) {
        add(Code::record_number_mismatch,
            std::format("record says it is number {} but sits at position {}", r.stored_number, number));
    }

    std::size_t pos = r.attrs_offset;
    std::set<u16> instances;
    u32 prev_type = 0;
    bool prev_named = false;
    bool saw_end = false;
    while (pos + 4 <= r.bytes_in_use) {
        const u32 type = get<u32>(raw, pos);
        if (type == static_cast<u32>(AttrType::end)) {
            saw_end = true;
            break;
        }
        auto bad = [&](std::string msg) {
            add(Code::attr_header_invalid, std::format("attribute at offset 0x{:x}: {}", pos, msg), pos, type);
            r.attrs_complete = false;
        };
        if (!in_bounds(r.bytes_in_use, pos, 0x18)) {
            bad("header runs past the bytes in use");
            break;
        }
        const u32 len = get<u32>(raw, pos + 4);
        if (len < 0x18 || len % 8 != 0 || !in_bounds(r.bytes_in_use, pos, len)) {
            bad(std::format("length {} is invalid", len));
            break;
        }
        Attribute a;
        a.type = static_cast<AttrType>(type);
        a.offset_in_record = static_cast<u32>(pos);
        a.resident = get<u8>(raw, pos + 8) == 0;
        const u8 name_len = get<u8>(raw, pos + 9);
        const u16 name_off = get<u16>(raw, pos + 0x0A);
        a.flags = get<u16>(raw, pos + 0x0C);
        a.instance = get<u16>(raw, pos + 0x0E);
        const auto attr = raw.subspan(pos, len);
        if (name_len > 0) {
            if (!in_bounds(len, name_off, name_len * 2U)) {
                bad("name lies outside the attribute");
                break;
            }
            a.name = read_utf16(attr, name_off, name_len);
        }
        if (!is_known_attr_type(type)) {
            add(Code::attr_unknown_type, std::format("attribute type 0x{:x} is not a known NTFS attribute", type), pos,
                type);
        }
        if (type < prev_type) {
            add(Code::attr_order_invalid,
                std::format("attribute type 0x{:x} comes after type 0x{:x}; attributes must be sorted", type,
                            prev_type),
                pos, type);
        }
        // Within one type, the unnamed attribute comes first. The full order of names needs $UpCase,
        // which the parser does not have.
        if (type == prev_type && prev_named && name_len == 0) {
            add(Code::attr_order_invalid,
                std::format("an unnamed attribute of type 0x{:x} comes after a named one; attributes must be sorted",
                            type),
                pos, type);
        }
        prev_named = type == prev_type ? (prev_named || name_len > 0) : name_len > 0;
        prev_type = type;
        if (a.instance >= r.next_instance) {
            add(Code::attr_instance_too_large,
                std::format("the instance tag 0x{:x} of attribute of type 0x{:x} is too large; it should be less than "
                            "0x{:x}",
                            a.instance, type, r.next_instance),
                a.instance, type);
        }
        if (!instances.insert(a.instance).second) {
            add(Code::attr_instance_duplicate,
                std::format("instance tag 0x{:x} is used by more than one attribute", a.instance), a.instance, type);
        }

        if (a.resident) {
            const u32 vlen = get<u32>(attr, 0x10);
            const u16 voff = get<u16>(attr, 0x14);
            a.resident_flags = get<u8>(attr, 0x16);
            if (!in_bounds(len, voff, vlen) || (vlen > 0 && voff < 0x18)) {
                bad(std::format("resident value (offset 0x{:x}, length {}) lies outside the attribute", voff, vlen));
                break;
            }
            if (name_len > 0 && name_off < 0x18) {
                bad("the name overlaps the attribute header");
                break;
            }
            if (name_len > 0 && vlen > 0 && name_off < voff + vlen && voff < name_off + name_len * 2U) {
                bad("the name overlaps the value");
                break;
            }
            a.value.assign(attr.begin() + voff, attr.begin() + voff + vlen);
        } else {
            if (len < 0x40) {
                bad("non-resident attribute header is too short");
                break;
            }
            a.lowest_vcn = get<u64>(attr, 0x10);
            a.highest_vcn = get<u64>(attr, 0x18);
            const u16 mp_off = get<u16>(attr, 0x20);
            a.compression_unit = get<u8>(attr, 0x22);
            a.allocated_size = get<u64>(attr, 0x28);
            a.data_size = get<u64>(attr, 0x30);
            a.initialized_size = get<u64>(attr, 0x38);
            if (mp_off < 0x40 || mp_off >= len) {
                bad(std::format("mapping pairs offset 0x{:x} is invalid", mp_off));
                break;
            }
            // The compressed size is in the header only when the header is 0x48 bytes. Do not read
            // it from the mapping pairs.
            const u32 header_end = a.has_compressed_size() && mp_off >= 0x48 ? 0x48U : 0x40U;
            if (header_end == 0x48) {
                a.compressed_size = get<u64>(attr, 0x40);
            }
            if (name_len > 0 && (name_off < header_end || name_off + name_len * 2U > mp_off)) {
                bad("the name overlaps the attribute header or the mapping pairs");
                break;
            }
            // NTFS uses a compression unit of 16 clusters (the value 4), and 0 when the attribute is
            // not compressed.
            const bool compressed = (a.flags & attr_flags::compression_mask) != 0;
            if (compressed && a.compression_unit == 0 && a.lowest_vcn > 0) {
                // ntfs-3g can leave stray flags in a later piece of a file that is not compressed.
                add(Code::attr_header_invalid,
                    std::format("{} attribute: the piece from VCN {} has the compression flags {:#x}, but no "
                                "compression unit",
                                attr_type_name(a.type), a.lowest_vcn, a.flags & attr_flags::compression_mask),
                    pos, type);
            } else if ((a.compression_unit != 0 && a.compression_unit != 4) ||
                       (compressed && a.compression_unit == 0)) {
                add(Code::attr_header_invalid,
                    std::format("{} attribute: the compression unit {} is invalid", attr_type_name(a.type),
                                a.compression_unit),
                    pos, type);
            }
            auto runs = decode_runlist(attr.subspan(mp_off), a.lowest_vcn);
            if (!runs) {
                add(Code::attr_runlist_invalid,
                    std::format("{} attribute: {}", attr_type_name(a.type), runs.error().message), pos, type);
            } else {
                a.runs = std::move(*runs);
                const u64 clusters = runlist_clusters(a.runs);
                const bool empty = a.runs.empty() && a.highest_vcn + 1 == a.lowest_vcn;
                if (a.runs.empty() && a.lowest_vcn == 0 && a.data_size > 0) {
                    add(Code::attr_runlist_invalid,
                        std::format("{} attribute: there are no runs for {} bytes of data", attr_type_name(a.type),
                                    a.data_size),
                        pos, type);
                } else if (a.runs.empty() && a.lowest_vcn > 0 && a.highest_vcn >= a.lowest_vcn) {
                    // A later piece of an attribute with no runs, but the header says it maps clusters.
                    add(Code::attr_runlist_invalid,
                        std::format("{} attribute: there are no runs for VCN {}..{}", attr_type_name(a.type),
                                    a.lowest_vcn, a.highest_vcn),
                        pos, type);
                } else if (!empty && !a.runs.empty() && a.lowest_vcn + clusters != a.highest_vcn + 1) {
                    add(Code::attr_runlist_invalid,
                        std::format("{} attribute: runs cover VCN {}..{} but the header says {}..{}",
                                    attr_type_name(a.type), a.lowest_vcn, a.lowest_vcn + clusters - 1, a.lowest_vcn,
                                    a.highest_vcn),
                        pos, type);
                }
                if (cluster_count != 0) {
                    for (const auto& run : a.runs) {
                        if (!run.sparse() && (static_cast<u64>(run.lcn) >= cluster_count ||
                                              run.length > cluster_count - static_cast<u64>(run.lcn))) {
                            add(Code::attr_runlist_out_of_volume,
                                std::format("{} attribute: run at LCN {} (+{}) lies outside the volume of {} clusters",
                                            attr_type_name(a.type), run.lcn, run.length, cluster_count),
                                pos, type);
                            break;
                        }
                    }
                }
            }
            if (a.lowest_vcn == 0 && (a.data_size > a.allocated_size || a.initialized_size > a.data_size)) {
                add(Code::attr_sizes_invalid,
                    std::format("{} attribute: sizes are inconsistent (allocated {}, data {}, initialized {})",
                                attr_type_name(a.type), a.allocated_size, a.data_size, a.initialized_size),
                    pos, type);
            }
        }
        r.attrs.push_back(std::move(a));
        pos += len;
    }
    if (!saw_end && r.attrs_complete) {
        add(Code::attr_header_invalid, "the attribute list has no end marker", pos, 0);
        r.attrs_complete = false;
    }
    return out;
}

u32 attribute_record_length(const Attribute& a) {
    const u32 name_bytes = static_cast<u32>(a.name.size() * 2);
    if (a.resident) {
        const u32 voff = static_cast<u32>(align_up(0x18 + name_bytes, 8));
        return static_cast<u32>(align_up(voff + a.value.size(), 8));
    }
    const u32 hdr = a.has_compressed_size() ? 0x48 : 0x40;
    const u32 mp_off = static_cast<u32>(align_up(hdr + name_bytes, 8));
    return static_cast<u32>(align_up(mp_off + encode_runlist(a.runs).size(), 8));
}

Result<Bytes> serialize_record(const MftRecord& rec, u32 record_size) {
    if (record_size % fixup_stride != 0 || record_size < 1024) {
        return fail(Errc::invalid_argument, "record size must be a multiple of 512 and at least 1024");
    }
    Bytes buf(record_size);
    MutableByteSpan b(buf);
    const u16 usa_count = static_cast<u16>(record_size / fixup_stride + 1);
    const u16 usa_offset = 0x30;
    const u16 attrs_offset = static_cast<u16>(align_up(usa_offset + 2U * usa_count, 8));
    put<u32>(b, 0, magic_file);
    put<u16>(b, 4, usa_offset);
    put<u16>(b, 6, usa_count);
    put<u64>(b, 8, rec.lsn);
    put<u16>(b, 0x10, rec.sequence);
    put<u16>(b, 0x12, rec.link_count);
    put<u16>(b, 0x14, attrs_offset);
    put<u16>(b, 0x16, rec.flags);
    put<u32>(b, 0x1C, record_size);
    put<u64>(b, 0x20, rec.base.raw);
    put<u16>(b, 0x28, rec.next_instance);
    put<u32>(b, 0x2C, static_cast<u32>(rec.number));
    put<u16>(b, usa_offset, rec.usn);

    std::size_t pos = attrs_offset;
    for (const auto& a : rec.attrs) {
        const u32 len = attribute_record_length(a);
        if (pos + len + 8 > record_size) {
            return failf(Errc::no_space, "attributes of record {} do not fit in {} bytes", rec.number, record_size);
        }
        auto at = b.subspan(pos, len);
        const u32 name_bytes = static_cast<u32>(a.name.size() * 2);
        put<u32>(at, 0, static_cast<u32>(a.type));
        put<u32>(at, 4, len);
        put<u8>(at, 8, a.resident ? 0 : 1);
        put<u8>(at, 9, static_cast<u8>(a.name.size()));
        put<u16>(at, 0x0C, a.flags);
        put<u16>(at, 0x0E, a.instance);
        if (a.resident) {
            put<u16>(at, 0x0A, 0x18);
            write_utf16(at, 0x18, a.name);
            const u32 voff = static_cast<u32>(align_up(0x18 + name_bytes, 8));
            put<u32>(at, 0x10, static_cast<u32>(a.value.size()));
            put<u16>(at, 0x14, static_cast<u16>(voff));
            put<u8>(at, 0x16, a.resident_flags);
            std::copy(a.value.begin(), a.value.end(), at.begin() + voff);
        } else {
            const u32 hdr = a.has_compressed_size() ? 0x48 : 0x40;
            put<u16>(at, 0x0A, static_cast<u16>(hdr));
            write_utf16(at, hdr, a.name);
            const u32 mp_off = static_cast<u32>(align_up(hdr + name_bytes, 8));
            put<u64>(at, 0x10, a.lowest_vcn);
            put<u64>(at, 0x18, a.highest_vcn);
            put<u16>(at, 0x20, static_cast<u16>(mp_off));
            put<u8>(at, 0x22, a.compression_unit);
            put<u64>(at, 0x28, a.allocated_size);
            put<u64>(at, 0x30, a.data_size);
            put<u64>(at, 0x38, a.initialized_size);
            if (hdr == 0x48) {
                put<u64>(at, 0x40, a.compressed_size);
            }
            const auto mp = encode_runlist(a.runs);
            std::copy(mp.begin(), mp.end(), at.begin() + mp_off);
        }
        pos += len;
    }
    put<u32>(b, pos, static_cast<u32>(AttrType::end));
    pos += 8;
    put<u32>(b, 0x18, static_cast<u32>(pos));
    if (auto s = prepare_fixups(b); !s) {
        return std::unexpected(s.error());
    }
    return buf;
}

Bytes blank_record(u64 number, u32 record_size, u16 sequence) {
    MftRecord r;
    r.number = number;
    r.sequence = sequence;
    r.flags = 0;
    auto b = serialize_record(r, record_size);
    return b ? std::move(*b) : Bytes(record_size);
}

} // namespace ntfs
