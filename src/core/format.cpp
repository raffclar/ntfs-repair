// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/format.hpp"

#include "ntfs/attrs.hpp"
#include "ntfs/boot.hpp"
#include "ntfs/index.hpp"
#include "ntfs/record.hpp"
#include "ntfs/security.hpp"
#include "ntfs/upcase.hpp"
#include "ntfs/writer.hpp"

#include <algorithm>
#include <bit>
#include <map>

namespace ntfs {

namespace {

Bytes attrdef_table() {
    struct Def {
        std::u16string_view name;
        u32 type;
        u32 flags;
        i64 min;
        i64 max;
    };
    static constexpr Def defs[] = {
        {u"$STANDARD_INFORMATION", 0x10, 0x40, 0x30, 0x48},
        {u"$ATTRIBUTE_LIST", 0x20, 0x80, 0, -1},
        {u"$FILE_NAME", 0x30, 0x42, 0x44, 0x242},
        {u"$OBJECT_ID", 0x40, 0x40, 0, 0x100},
        {u"$SECURITY_DESCRIPTOR", 0x50, 0x80, 0, -1},
        {u"$VOLUME_NAME", 0x60, 0x40, 2, 0x100},
        {u"$VOLUME_INFORMATION", 0x70, 0x40, 0xC, 0xC},
        {u"$DATA", 0x80, 0x00, 0, -1},
        {u"$INDEX_ROOT", 0x90, 0x40, 0, -1},
        {u"$INDEX_ALLOCATION", 0xA0, 0x80, 0, -1},
        {u"$BITMAP", 0xB0, 0x80, 0, -1},
        {u"$REPARSE_POINT", 0xC0, 0x80, 0, 0x4000},
        {u"$EA_INFORMATION", 0xD0, 0x40, 8, 8},
        {u"$EA", 0xE0, 0x00, 0, 0x10000},
        {u"$LOGGED_UTILITY_STREAM", 0x100, 0x80, 0, 0x10000},
    };
    Bytes t(0xA00);
    std::size_t off = 0;
    for (const auto& d : defs) {
        MutableByteSpan e(t.data() + off, 0xA0);
        write_utf16(e, 0, d.name);
        put<u32>(e, 0x80, d.type);
        // The collation rule stays 0 for each type, also for $FILE_NAME. Windows chkdsk says "Errors
        // were found in the Attribute Definition Table" when it is 1.
        put<u32>(e, 0x8C, d.flags);
        put<u64>(e, 0x90, static_cast<u64>(d.min));
        put<u64>(e, 0x98, static_cast<u64>(d.max));
        off += 0xA0;
    }
    return t;
}

class Formatter {
public:
    Formatter(Device& dev, const FormatOptions& o) : dev_(dev), o_(o) {}

    Status run() {
        if (auto s = geometry(); !s) {
            return s;
        }
        layout();
        if (auto s = write_boot(); !s) {
            return s;
        }
        if (auto s = write_streams(); !s) {
            return s;
        }
        if (auto s = write_records(); !s) {
            return s;
        }
        return build_indexes();
    }

private:
    Status geometry() {
        const u32 ss = o_.sector_size;
        const u32 cs = o_.cluster_size;
        if (!std::has_single_bit(ss) || ss < 512 || ss > 4096 || !std::has_single_bit(cs) || cs < ss ||
            cs > 2U * 1024 * 1024) {
            return fail(Errc::invalid_argument, "invalid sector or cluster size");
        }
        if (o_.record_size != 1024 && o_.record_size != 4096) {
            return fail(Errc::invalid_argument, "record size must be 1024 or 4096");
        }
        if (o_.record_size < ss) {
            return fail(Errc::invalid_argument, "record size must not be smaller than the sector size");
        }
        total_sectors_ = dev_.size() / ss - 1;
        clusters_ = total_sectors_ * ss / cs;
        if (clusters_ < 256 || dev_.size() < 1024 * 1024) {
            return fail(Errc::invalid_argument, "the device is too small for NTFS (at least 1 MiB and 256 clusters)");
        }
        if (o_.mft_records < 32) {
            return fail(Errc::invalid_argument, "the $MFT needs at least 32 records");
        }
        now_ = o_.timestamp != 0 ? o_.timestamp : filetime_now();
        bits_.assign(div_ceil(clusters_, 64), 0);
        return {};
    }

    RunList take(u64 n) {
        RunList r{Run{0, static_cast<i64>(next_), n}};
        for (u64 c = next_; c < next_ + n; ++c) {
            bits_[c / 64] |= 1ULL << (c % 64);
        }
        next_ += n;
        return r;
    }

    RunList take_at(u64 lcn, u64 n) {
        for (u64 c = lcn; c < lcn + n; ++c) {
            bits_[c / 64] |= 1ULL << (c % 64);
        }
        return RunList{Run{0, static_cast<i64>(lcn), n}};
    }

    u64 clusters_for(u64 bytes) const { return std::max<u64>(1, div_ceil(bytes, o_.cluster_size)); }

    void layout() {
        const u64 cs = o_.cluster_size;
        boot_runs_ = take(clusters_for(8192));
        // Leave a small gap, as mkntfs does. The $MFT starts on the next cluster boundary.
        mft_runs_ = take(clusters_for(o_.mft_records * o_.record_size));
        mft_bitmap_bytes_ = align_up(div_ceil(o_.mft_records, 8), 8);
        mft_bitmap_runs_ = take(clusters_for(mft_bitmap_bytes_));
        u64 log = o_.logfile_size;
        if (log == 0) {
            // The sizes of mkntfs. Windows chkdsk adjusts a log file that is too small.
            const u64 size = dev_.size();
            if (size < 2048ULL * 1024) {
                log = 256 * 1024;
            } else if (size < 4'000'000) {
                log = 512 * 1024;
            } else if (size <= 200ULL << 20) {
                log = 2048 * 1024;
            } else {
                log = std::clamp<u64>(size / 100, 4ULL << 20, 64ULL << 20);
            }
        }
        log_bytes_ = align_up(log, std::max<u64>(cs, 4096));
        log_runs_ = take(clusters_for(log_bytes_));
        attrdef_runs_ = take(clusters_for(0xA00));
        bitmap_bytes_ = align_up(div_ceil(clusters_, 8), 8);
        bitmap_runs_ = take(clusters_for(bitmap_bytes_));
        upcase_runs_ = take(clusters_for(Upcase::byte_size));
        sd_ = default_security_descriptor();
        sds_entry_len_ = static_cast<u32>(20 + sd_.size());
        sds_bytes_ = sds_block_size + align_up(sds_entry_len_, 16);
        sds_runs_ = take(clusters_for(sds_bytes_));
        mirror_bytes_ = 4ULL * o_.record_size;
        mirror_lcn_ = clusters_ / 2;
        if (mirror_lcn_ < next_) {
            mirror_lcn_ = next_;
        }
        mirror_runs_ = take_at(mirror_lcn_, clusters_for(mirror_bytes_));
    }

    Status write_boot() {
        BootSector bs;
        bs.bytes_per_sector = static_cast<u16>(o_.sector_size);
        const u32 spc = o_.cluster_size / o_.sector_size;
        bs.raw_sectors_per_cluster = spc <= 128 ? static_cast<u8>(spc) : static_cast<u8>(256 - std::countr_zero(spc));
        bs.cluster_size = o_.cluster_size;
        bs.total_sectors = total_sectors_;
        bs.mft_lcn = static_cast<u64>(mft_runs_[0].lcn);
        bs.mftmirr_lcn = mirror_lcn_;
        bs.raw_clusters_per_mft_record = encode_cluster_count(o_.record_size, o_.cluster_size);
        bs.raw_clusters_per_index_block = encode_cluster_count(o_.index_block_size, o_.cluster_size);
        bs.serial = o_.serial;
        bs.sectors_per_track = 63;
        bs.heads = 255;
        Bytes sector(o_.sector_size);
        serialize_boot_sector(bs, sector);
        if (auto s = dev_.write(0, sector); !s) {
            return s;
        }
        return dev_.write(total_sectors_ * o_.sector_size, sector);
    }

    Status write_run_data(const RunList& runs, ByteSpan data) {
        const u64 off = static_cast<u64>(runs[0].lcn) * o_.cluster_size;
        Bytes padded(data.begin(), data.end());
        padded.resize(runs[0].length * o_.cluster_size);
        return dev_.write(off, padded);
    }

    Status write_streams() {
        Bytes log(log_bytes_, std::byte{0xFF});
        if (auto s = write_run_data(log_runs_, log); !s) {
            return s;
        }
        if (auto s = write_run_data(attrdef_runs_, attrdef_table()); !s) {
            return s;
        }
        if (auto s = write_run_data(upcase_runs_, Upcase::build_default().to_bytes()); !s) {
            return s;
        }
        Bytes sds(sds_bytes_);
        SdsEntry e;
        e.hash = security_hash(sd_);
        e.security_id = default_security_id;
        e.offset = 0;
        e.length = sds_entry_len_;
        auto hdr = sds_header_bytes(e);
        std::ranges::copy(hdr, sds.begin());
        std::ranges::copy(sd_, sds.begin() + 20);
        // Block 1 holds the copy of block 0, at the same position in the block.
        std::copy_n(sds.begin(), sds_entry_len_, sds.begin() + sds_block_size);
        sds_entry_ = e;
        if (auto s = write_run_data(sds_runs_, sds); !s) {
            return s;
        }
        Bytes bitmap(bitmap_bytes_);
        for (u64 c = 0; c < clusters_; ++c) {
            if (((bits_[c / 64] >> (c % 64)) & 1U) != 0) {
                bitmap[c / 8] |= static_cast<std::byte>(1U << (c % 8));
            }
        }
        // Set the bits after the end of the volume, so that no code uses these clusters.
        for (u64 c = clusters_; c < bitmap_bytes_ * 8; ++c) {
            bitmap[c / 8] |= static_cast<std::byte>(1U << (c % 8));
        }
        if (auto s = write_run_data(bitmap_runs_, bitmap); !s) {
            return s;
        }
        Bytes mbm(mft_bitmap_bytes_);
        for (u64 n = 0; n < 16; ++n) {
            mbm[n / 8] |= static_cast<std::byte>(1U << (n % 8));
        }
        for (u64 n = 24; n < 27; ++n) {
            mbm[n / 8] |= static_cast<std::byte>(1U << (n % 8));
        }
        return write_run_data(mft_bitmap_runs_, mbm);
    }

    Attribute std_info(u32 attrs) {
        StandardInformation si;
        si.creation_time = si.modification_time = si.mft_modification_time = si.access_time = now_;
        si.file_attributes = attrs;
        si.security_id = default_security_id;
        Attribute a;
        a.type = AttrType::standard_information;
        a.value = si.serialize();
        return a;
    }

    Attribute file_name(u64 parent, u16 parent_seq, std::u16string_view name, u32 attrs, u64 alloc, u64 size) {
        FileNameAttr fn;
        fn.parent = FileRef(parent, parent_seq);
        fn.creation_time = fn.modification_time = fn.mft_modification_time = fn.access_time = now_;
        fn.allocated_size = alloc;
        fn.data_size = size;
        fn.file_attributes = attrs;
        fn.name = std::u16string(name);
        fn.name_space = FileNameSpace::win32_and_dos;
        Attribute a;
        a.type = AttrType::file_name;
        a.value = fn.serialize();
        a.resident_flags = 1;
        return a;
    }

    Attribute nonresident(AttrType t, std::u16string_view name, const RunList& runs, u64 size) {
        Attribute a;
        a.type = t;
        a.name = std::u16string(name);
        a.resident = false;
        a.runs = runs;
        const u64 n = runlist_clusters(runs);
        a.highest_vcn = n - 1;
        a.allocated_size = n * o_.cluster_size;
        a.data_size = size;
        a.initialized_size = size;
        return a;
    }

    Attribute resident(AttrType t, std::u16string_view name, Bytes value) {
        Attribute a;
        a.type = t;
        a.name = std::u16string(name);
        a.value = std::move(value);
        return a;
    }

    Attribute empty_root(std::u16string_view name, u32 indexed_type, Collation c) {
        IndexBuildParams p;
        p.header.indexed_type = indexed_type;
        p.header.collation = c;
        p.header.block_size = o_.index_block_size;
        p.header.clusters_per_block = clusters_per_block();
        p.max_root_value_size = 0x100;
        auto built = build_index(p, {});
        return resident(AttrType::index_root, name, std::move(built->root_value));
    }

    u8 clusters_per_block() const {
        return static_cast<u8>(o_.index_block_size >= o_.cluster_size ? o_.index_block_size / o_.cluster_size
                                                                      : o_.index_block_size / 512);
    }

    Status store(u64 n, u16 flags, std::vector<Attribute> attrs) {
        MftRecord r;
        r.number = n;
        r.sequence = n < 16 ? static_cast<u16>(n == 0 ? 1 : n) : 1;
        r.flags = flags;
        r.link_count =
            std::ranges::any_of(attrs, [](const Attribute& a) { return a.type == AttrType::file_name; }) ? 1 : 0;
        for (auto& a : attrs) {
            a.instance = r.next_instance++;
        }
        std::ranges::stable_sort(attrs, [](const Attribute& a, const Attribute& b) {
            return a.type != b.type ? a.type < b.type : a.name < b.name;
        });
        r.attrs = std::move(attrs);
        auto raw = serialize_record(r, o_.record_size);
        if (!raw) {
            return std::unexpected(raw.error());
        }
        return write_record(n, *raw);
    }

    Status write_record(u64 n, ByteSpan raw) {
        const u64 off = static_cast<u64>(mft_runs_[0].lcn) * o_.cluster_size + n * o_.record_size;
        if (auto s = dev_.write(off, raw); !s) {
            return s;
        }
        if (n < 4) {
            return dev_.write(mirror_lcn_ * o_.cluster_size + n * o_.record_size, raw);
        }
        return {};
    }

    u16 seq(u64 n) const { return n < 16 ? static_cast<u16>(n == 0 ? 1 : n) : 1; }

    Status write_records() {
        constexpr u32 hs = file_attr::hidden | file_attr::system;
        const u16 used = record_flags::in_use;
        auto fn = [&](u64 n, std::u16string_view name, u64 alloc = 0, u64 size = 0, u32 extra = 0) {
            (void)n;
            return file_name(sysfile::root, seq(sysfile::root), name, hs | extra, alloc, size);
        };
        const u64 cs = o_.cluster_size;
        const u64 mft_bytes = o_.mft_records * o_.record_size;
        std::vector<std::pair<u64, std::vector<Attribute>>> recs;
        auto add = [&](u64 n, u16 flags, std::vector<Attribute> attrs) -> Status {
            return store(n, flags, std::move(attrs));
        };
        if (auto s = add(sysfile::mft, used,
                         {std_info(hs), fn(0, u"$MFT", runlist_clusters(mft_runs_) * cs, mft_bytes),
                          nonresident(AttrType::data, {}, mft_runs_, mft_bytes),
                          nonresident(AttrType::bitmap, {}, mft_bitmap_runs_, mft_bitmap_bytes_)});
            !s) {
            return s;
        }
        if (auto s = add(sysfile::mftmirr, used,
                         {std_info(hs), fn(1, u"$MFTMirr", runlist_clusters(mirror_runs_) * cs, mirror_bytes_),
                          nonresident(AttrType::data, {}, mirror_runs_, mirror_bytes_)});
            !s) {
            return s;
        }
        if (auto s = add(sysfile::logfile, used,
                         {std_info(hs), fn(2, u"$LogFile", log_bytes_, log_bytes_),
                          nonresident(AttrType::data, {}, log_runs_, log_bytes_)});
            !s) {
            return s;
        }
        Bytes label(o_.label.size() * 2);
        write_utf16(label, 0, o_.label);
        if (auto s = add(sysfile::volume, used,
                         {std_info(hs), fn(3, u"$Volume"), resident(AttrType::volume_name, {}, label),
                          resident(AttrType::volume_information, {}, VolumeInformation{}.serialize()),
                          resident(AttrType::data, {}, {})});
            !s) {
            return s;
        }
        if (auto s = add(sysfile::attrdef, used,
                         {std_info(hs), fn(4, u"$AttrDef", runlist_clusters(attrdef_runs_) * cs, 0xA00),
                          nonresident(AttrType::data, {}, attrdef_runs_, 0xA00)});
            !s) {
            return s;
        }
        if (auto s = add(sysfile::root, used | record_flags::directory,
                         {std_info(hs | file_attr::directory),
                          fn(5, u".", 0, 0, file_attr::directory | file_attr::dup_file_name_index_present),
                          empty_root(u"$I30", 0x30, Collation::file_name)});
            !s) {
            return s;
        }
        if (auto s = add(sysfile::bitmap, used,
                         {std_info(hs), fn(6, u"$Bitmap", runlist_clusters(bitmap_runs_) * cs, bitmap_bytes_),
                          nonresident(AttrType::data, {}, bitmap_runs_, bitmap_bytes_)});
            !s) {
            return s;
        }
        if (auto s = add(sysfile::boot, used,
                         {std_info(hs), fn(7, u"$Boot", runlist_clusters(boot_runs_) * cs, 8192),
                          nonresident(AttrType::data, {}, boot_runs_, 8192)});
            !s) {
            return s;
        }
        Attribute bad = nonresident(AttrType::data, u"$Bad", RunList{Run{0, -1, clusters_}}, clusters_ * cs);
        if (auto s =
                add(sysfile::badclus, used, {std_info(hs), fn(8, u"$BadClus"), resident(AttrType::data, {}, {}), bad});
            !s) {
            return s;
        }
        if (auto s = add(sysfile::secure, used | record_flags::view_index,
                         {std_info(hs | file_attr::dup_view_index_present),
                          fn(9, u"$Secure", 0, 0, file_attr::dup_view_index_present),
                          nonresident(AttrType::data, u"$SDS", sds_runs_, sds_bytes_),
                          empty_root(u"$SDH", 0, Collation::ntofs_security_hash),
                          empty_root(u"$SII", 0, Collation::ntofs_ulong)});
            !s) {
            return s;
        }
        if (auto s = add(sysfile::upcase, used,
                         {std_info(hs), fn(10, u"$UpCase", runlist_clusters(upcase_runs_) * cs, Upcase::byte_size),
                          nonresident(AttrType::data, {}, upcase_runs_, Upcase::byte_size),
                          resident(AttrType::data, u"$Info", Upcase::default_info())});
            !s) {
            return s;
        }
        if (auto s = add(sysfile::extend, used | record_flags::directory,
                         {std_info(hs | file_attr::directory),
                          fn(11, u"$Extend", 0, 0, file_attr::directory | file_attr::dup_file_name_index_present),
                          empty_root(u"$I30", 0x30, Collation::file_name)});
            !s) {
            return s;
        }
        // The $STANDARD_INFORMATION and the $FILE_NAME of these files have the same attributes, as
        // mkntfs writes them. Windows chkdsk says "Incorrect information" when they are different.
        const u32 ext_attrs = hs | file_attr::archive | file_attr::dup_view_index_present;
        auto ext_fn = [&](std::u16string_view name) {
            return file_name(sysfile::extend, seq(sysfile::extend), name, ext_attrs, 0, 0);
        };
        const u16 view = used | record_flags::in_extend | record_flags::view_index;
        if (auto s = add(24, view,
                         {std_info(ext_attrs), ext_fn(u"$Quota"), empty_root(u"$O", 0, Collation::ntofs_sid),
                          empty_root(u"$Q", 0, Collation::ntofs_ulong)});
            !s) {
            return s;
        }
        if (auto s =
                add(25, view, {std_info(ext_attrs), ext_fn(u"$ObjId"), empty_root(u"$O", 0, Collation::ntofs_ulongs)});
            !s) {
            return s;
        }
        if (auto s = add(26, view,
                         {std_info(ext_attrs), ext_fn(u"$Reparse"), empty_root(u"$R", 0, Collation::ntofs_ulongs)});
            !s) {
            return s;
        }
        // The $MFT bitmap marks records 12 to 15 in use. Windows chkdsk fails with an internal error
        // when they are not in use. mkntfs gives them a $STANDARD_INFORMATION and an empty $DATA.
        for (u64 n = 12; n < 16; ++n) {
            if (auto s = add(n, used, {std_info(hs), resident(AttrType::data, {}, {})}); !s) {
                return s;
            }
        }
        for (u64 n = 16; n < o_.mft_records; ++n) {
            if (n >= 24 && n <= 26) {
                continue;
            }
            auto blank = blank_record(n, o_.record_size, n < 16 ? static_cast<u16>(n) : 0);
            if (auto s = write_record(n, blank); !s) {
                return s;
            }
        }
        return {};
    }

    Status build_indexes() {
        auto w = VolumeWriter::open(dev_);
        if (!w) {
            return std::unexpected(w.error());
        }
        auto& writer = **w;
        const Collator by_name(Collation::file_name, &writer.upcase());
        auto dir_entries = [&](u64 dir, std::initializer_list<u64> members) -> Result<std::vector<IndexEntry>> {
            std::vector<IndexEntry> out;
            for (u64 n : members) {
                auto rec = writer.load(n);
                if (!rec) {
                    return std::unexpected(rec.error());
                }
                for (const auto* a : rec->find_all(AttrType::file_name)) {
                    auto f = FileNameAttr::parse(a->value);
                    if (f && f->parent.record() == dir) {
                        out.push_back(make_file_name_entry(rec->ref(), a->value));
                    }
                }
            }
            std::ranges::sort(
                out, [&](const IndexEntry& a, const IndexEntry& b) { return by_name.compare(a.key, b.key) < 0; });
            return out;
        };
        IndexRootHeader dir;
        dir.block_size = o_.index_block_size;
        dir.clusters_per_block = clusters_per_block();
        auto root = dir_entries(sysfile::root, {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11});
        if (!root) {
            return std::unexpected(root.error());
        }
        if (auto s = writer.rebuild_index(sysfile::root, u"$I30", dir, *root); !s) {
            return s;
        }
        auto ext = dir_entries(sysfile::extend, {24, 25, 26});
        if (!ext) {
            return std::unexpected(ext.error());
        }
        if (auto s = writer.rebuild_index(sysfile::extend, u"$I30", dir, *ext); !s) {
            return s;
        }
        IndexRootHeader view;
        view.indexed_type = 0;
        view.block_size = o_.index_block_size;
        view.clusters_per_block = clusters_per_block();
        Bytes sii_key(4);
        put<u32>(sii_key, 0, default_security_id);
        Bytes sdh_key(8);
        put<u32>(sdh_key, 0, sds_entry_.hash);
        put<u32>(sdh_key, 4, default_security_id);
        view.collation = Collation::ntofs_ulong;
        const std::vector<IndexEntry> sii{make_view_entry(sii_key, sds_header_bytes(sds_entry_))};
        if (auto s = writer.rebuild_index(sysfile::secure, u"$SII", view, sii); !s) {
            return s;
        }
        view.collation = Collation::ntofs_security_hash;
        const std::vector<IndexEntry> sdh{make_view_entry(sdh_key, sds_header_bytes(sds_entry_))};
        if (auto s = writer.rebuild_index(sysfile::secure, u"$SDH", view, sdh); !s) {
            return s;
        }
        // Windows chkdsk needs the default quota record (owner ID 1) in $Q of $Quota.
        Bytes quota_key(4);
        put<u32>(quota_key, 0, 1);
        Bytes quota(0x30);
        put<u32>(quota, 0, 2);       // version
        put<u32>(quota, 4, 1);       // flags: default limits
        put<u64>(quota, 0x10, now_); // change time
        put<u64>(quota, 0x18, ~u64{0});
        put<u64>(quota, 0x20, ~u64{0});
        view.collation = Collation::ntofs_ulong;
        const std::vector<IndexEntry> q{make_view_entry(quota_key, quota)};
        if (auto s = writer.rebuild_index(24, u"$Q", view, q); !s) {
            return s;
        }
        return writer.flush();
    }

    Device& dev_;
    FormatOptions o_;
    u64 total_sectors_ = 0;
    u64 clusters_ = 0;
    u64 next_ = 0;
    u64 now_ = 0;
    std::vector<u64> bits_;
    RunList boot_runs_, mft_runs_, mft_bitmap_runs_, log_runs_, attrdef_runs_, bitmap_runs_, upcase_runs_, sds_runs_,
        mirror_runs_;
    u64 mft_bitmap_bytes_ = 0;
    u64 log_bytes_ = 0;
    u64 bitmap_bytes_ = 0;
    u64 sds_bytes_ = 0;
    u64 mirror_bytes_ = 0;
    u64 mirror_lcn_ = 0;
    u32 sds_entry_len_ = 0;
    Bytes sd_;
    SdsEntry sds_entry_;
};

} // namespace

Status format_volume(Device& dev, const FormatOptions& opts) {
    if (!dev.writable()) {
        return fail(Errc::permission, "the device is not writable");
    }
    return Formatter(dev, opts).run();
}

} // namespace ntfs
