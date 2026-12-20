// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/volume.hpp"

#include "ntfs/fixup.hpp"
#include "ntfs/record.hpp"

#include <algorithm>
#include <limits>
#include <set>

namespace ntfs {

Result<BootSectors> read_boot_sectors(Device& dev) {
    BootSectors b;
    auto p = dev.read_bytes(0, BootSector::size);
    if (!p) {
        return std::unexpected(p.error());
    }
    b.primary = std::move(*p);
    // The backup is in the last sector of the volume. A damaged primary can give a wrong volume
    // size, so also try the last sector of the device, and use the first copy that is valid.
    std::vector<u64> places;
    if (auto bs = parse_boot_sector(b.primary); bs) {
        const u64 off = bs->total_sectors * bs->bytes_per_sector;
        if (off + BootSector::size <= dev.size()) {
            places.push_back(off);
        }
    }
    for (u64 sector : {u64{dev.sector_size()}, u64{512}, u64{4096}}) {
        if (dev.size() >= sector && std::ranges::find(places, dev.size() - sector) == places.end()) {
            places.push_back(dev.size() - sector);
        }
    }
    for (u64 off : places) {
        auto q = dev.read_bytes(off, BootSector::size);
        if (!q) {
            continue;
        }
        if (b.backup.empty() || parse_boot_sector(*q)) {
            b.backup = std::move(*q);
            b.backup_offset = off;
        }
        if (parse_boot_sector(b.backup)) {
            break;
        }
    }
    return b;
}

namespace {
bool file_record_at(Device& dev, const BootSector& bs, u64 lcn) {
    auto r = dev.read_bytes(lcn * bs.cluster_size, 4);
    return r && get<u32>(*r, 0) == magic_file;
}

// True when the $Bitmap of the volume that bs describes holds a bit for each cluster of bs. A boot
// sector with a size that is too large (for example an old one from before a shrink) does not agree.
bool bitmap_agrees(Device& dev, const BootSector& bs) {
    const u64 off = bs.mft_lcn * bs.cluster_size + sysfile::bitmap * u64{bs.mft_record_size};
    if (bs.mft_lcn >= bs.total_clusters()) {
        return false;
    }
    auto raw = dev.read_bytes(off, bs.mft_record_size);
    if (!raw || !apply_fixups(*raw)) {
        return false;
    }
    auto p = parse_record(*raw, sysfile::bitmap, bs.total_clusters());
    if (!p) {
        return false;
    }
    const Attribute* d = p->record.find(AttrType::data);
    if (d == nullptr) {
        return false;
    }
    const u64 size = d->resident ? d->value.size() : d->data_size;
    // $Bitmap can be larger than the volume needs: formatters round it up, and a shrink can leave
    // it larger. It cannot be smaller. So only a bitmap that is too small for bs disagrees.
    return size >= div_ceil(bs.total_clusters(), 8);
}

// A boot sector names the place of its backup: the sector after the volume. When the valid backup
// was found at that place, the copy agrees with the backup about the volume size. An old boot
// sector at the end of a partition that a shrink left can also name its own place, so this counts
// only when $Bitmap agrees with the size too.
int plausibility(Device& dev, const BootSector& bs, std::optional<u64> backup_offset) {
    int score = 0;
    const bool bitmap_ok = bitmap_agrees(dev, bs);
    if (bitmap_ok) {
        score += 2;
    }
    if (bitmap_ok && backup_offset && bs.total_sectors * bs.bytes_per_sector == *backup_offset) {
        score += 8;
    }
    if (bs.volume_size() <= dev.size()) {
        score += 4;
    }
    if (bs.mft_lcn < bs.total_clusters() && file_record_at(dev, bs, bs.mft_lcn)) {
        score += 2;
    }
    if (bs.mftmirr_lcn < bs.total_clusters() && file_record_at(dev, bs, bs.mftmirr_lcn)) {
        score += 1;
    }
    return score;
}
} // namespace

bool boot_fields_equal(ByteSpan a, ByteSpan b) noexcept {
    constexpr std::size_t first = 0x03;
    constexpr std::size_t end = 0x54;
    return a.size() >= end && b.size() >= end &&
           std::ranges::equal(a.subspan(first, end - first), b.subspan(first, end - first));
}

BootChoice choose_boot_sector(Device& dev, const BootSectors& s, std::vector<BootProblem>* problems) {
    BootChoice c{parse_boot_sector(s.primary, problems),
                 s.backup.empty() ? Result<BootSector>(fail(Errc::corrupt, "no backup boot sector"))
                                  : parse_boot_sector(s.backup),
                 false,
                 {}};
    if (!c.backup) {
        return c;
    }
    if (!c.primary) {
        c.use_backup = true;
        return c;
    }
    if (boot_fields_equal(s.primary, s.backup)) {
        return c;
    }
    const std::optional<u64> at = s.backup_offset;
    const int p = plausibility(dev, *c.primary, at);
    const int b = plausibility(dev, *c.backup, at);
    if (b > p) {
        c.use_backup = true;
        c.reason = c.primary->volume_size() > dev.size()
                       ? std::format("the boot sector describes {} bytes but the device has only {}",
                                     c.primary->volume_size(), dev.size())
                       : std::string("the boot sector does not agree with the $MFT location, but the backup does");
    }
    return c;
}

Result<std::unique_ptr<Volume>> Volume::open(Device& dev, VolumeOpenOptions opts) {
    std::unique_ptr<Volume> v(new Volume(dev));
    auto sectors = read_boot_sectors(dev);
    if (!sectors) {
        return std::unexpected(sectors.error());
    }
    auto choice = choose_boot_sector(dev, *sectors);
    if (choice.use_backup && choice.primary) {
        v->open_findings_.push_back(make_finding(Code::boot_primary_invalid, std::nullopt,
                                                 std::format("{}; using the backup boot sector", choice.reason)));
    }
    if (opts.prefer_backup_boot && choice.backup) {
        v->boot_ = *choice.backup;
        v->used_backup_boot_ = true;
    } else if (const auto* bs = choice.chosen(); bs != nullptr) {
        v->boot_ = *bs;
        v->used_backup_boot_ = choice.use_backup;
    } else {
        return failf(Errc::corrupt, "no valid NTFS boot sector: {}", choice.primary.error().message);
    }
    if (v->boot_.volume_size() > dev.size()) {
        v->open_findings_.push_back(
            make_finding(Code::volume_too_small, std::nullopt,
                         std::format("the boot sector describes {} bytes but the device has only {}",
                                     v->boot_.volume_size(), dev.size())));
    }
    if (auto s = v->bootstrap_mft(); !s) {
        return std::unexpected(s.error());
    }
    if (auto s = v->load_upcase(); !s) {
        return std::unexpected(s.error());
    }
    return v;
}

std::optional<u64> Volume::record_offset(u64 number) const noexcept {
    const u64 byte = number * boot_.mft_record_size;
    const u64 cs = boot_.cluster_size;
    const u64 vcn = byte / cs;
    auto lcn = runlist_lookup(mft_runs_, vcn);
    if (!lcn || *lcn < 0 || static_cast<u64>(*lcn) >= cluster_count()) {
        return std::nullopt;
    }
    // When a cluster is smaller than a record, a record uses more than one cluster. The offset is
    // correct only when these clusters are contiguous, so check the last byte too.
    const u64 last_vcn = (byte + boot_.mft_record_size - 1) / cs;
    if (last_vcn != vcn) {
        auto lcn2 = runlist_lookup(mft_runs_, last_vcn);
        if (!lcn2 || *lcn2 != *lcn + static_cast<i64>(last_vcn - vcn) || static_cast<u64>(*lcn2) >= cluster_count()) {
            return std::nullopt;
        }
    }
    return static_cast<u64>(*lcn) * cs + byte % cs;
}

Result<Bytes> Volume::read_record_raw(u64 number) {
    if (number >= mft_records_ && !mft_runs_.empty()) {
        return failf(Errc::out_of_range, "record {} is beyond the end of $MFT ({} records)", number, mft_records_);
    }
    if (auto off = record_offset(number); off) {
        return dev_.read_bytes(*off, boot_.mft_record_size);
    }
    // The clusters of the record are not contiguous. Read through the runlist.
    return read_runs(mft_runs_, number * boot_.mft_record_size, boot_.mft_record_size);
}

Result<RecordParse> Volume::mft_record_in_use() {
    if (!used_mirror_) {
        return read_record(sysfile::mft);
    }
    auto raw = dev_.read_bytes(boot_.mftmirr_lcn * boot_.cluster_size, boot_.mft_record_size);
    if (!raw) {
        return std::unexpected(raw.error());
    }
    if (auto s = apply_fixups(*raw); !s) {
        return std::unexpected(s.error());
    }
    return parse_record(*raw, sysfile::mft, cluster_count());
}

Result<RecordParse> Volume::read_record(u64 number) {
    auto raw = read_record_raw(number);
    if (!raw) {
        return std::unexpected(raw.error());
    }
    if (auto s = apply_fixups(*raw); !s) {
        return std::unexpected(s.error());
    }
    return parse_record(*raw, number, cluster_count());
}

Result<Bytes> Volume::read_runs(std::span<const Run> runs, u64 off, std::size_t len) {
    Bytes out(len);
    const u64 cs = boot_.cluster_size;
    std::size_t done = 0;
    while (done < len) {
        const u64 pos = off + done;
        const u64 vcn = pos / cs;
        const u64 in_cluster = pos % cs;
        const Run* run = runlist_find(runs, vcn);
        if (run == nullptr || run->sparse()) {
            // Fill with zeros to the next cluster boundary, or to the next run.
            const std::size_t n = std::min<std::size_t>(len - done, static_cast<std::size_t>(cs - in_cluster));
            done += n;
            continue;
        }
        auto at = map_run(*run, vcn, in_cluster);
        if (!at) {
            return std::unexpected(at.error());
        }
        const std::size_t n = static_cast<std::size_t>(std::min<u64>(len - done, at->bytes_left));
        if (auto s = dev_.read(at->device_offset, std::span(out).subspan(done, n)); !s) {
            return std::unexpected(s.error());
        }
        done += n;
    }
    return out;
}

Result<Volume::RunPosition> Volume::map_run(const Run& r, u64 vcn, u64 in_cluster) const {
    const u64 clusters = cluster_count();
    if (r.lcn < 0 || r.length > clusters || static_cast<u64>(r.lcn) > clusters - r.length || vcn < r.vcn ||
        vcn - r.vcn >= r.length || in_cluster >= cluster_size()) {
        return failf(Errc::corrupt, "the run at LCN {} (+{}) is not inside the volume of {} clusters", r.lcn, r.length,
                     clusters);
    }
    // The run is inside the volume, so these products are below the volume size and cannot wrap.
    const u64 cs = cluster_size();
    return RunPosition{(static_cast<u64>(r.lcn) + (vcn - r.vcn)) * cs + in_cluster,
                       (r.vcn + r.length - vcn) * cs - in_cluster};
}

// More runs than any real attribute has. A 16 MiB attribute list of pieces can name millions.
constexpr std::size_t max_attribute_runs = std::size_t{1} << 22;

Result<Volume::AttrView> Volume::attribute(const MftRecord& base, AttrType type, std::u16string_view name) {
    AttrView view;
    std::vector<Attribute> extents;
    for (const auto& a : base.attrs) {
        if (a.type == type && a.name == name) {
            extents.push_back(a);
        }
    }
    if (const auto* al = base.find(AttrType::attribute_list); al != nullptr && type != AttrType::attribute_list) {
        Bytes list;
        if (al->resident) {
            list = al->value;
        } else {
            auto l = read_runs(al->runs, 0, static_cast<std::size_t>(std::min<u64>(al->data_size, 16ULL << 20)));
            if (!l) {
                return std::unexpected(l.error());
            }
            list = std::move(*l);
        }
        auto entries = parse_attribute_list(list);
        if (!entries) {
            return std::unexpected(entries.error());
        }
        std::set<std::pair<u64, u16>> seen;
        for (const auto& e : *entries) {
            if (e.type != type || e.name != name || e.ref.record() == base.number) {
                continue;
            }
            // A crafted list can name the same piece many times, which costs memory and time.
            if (!seen.emplace(e.ref.record(), e.instance).second) {
                return failf(Errc::corrupt, "the attribute list of record {} names piece {} of record {} twice",
                             base.number, e.instance, e.ref.record());
            }
            auto rec = read_record(e.ref.record());
            if (!rec) {
                return failf(Errc::corrupt, "extension record {} of record {} is unreadable: {}", e.ref.record(),
                             base.number, rec.error().message);
            }
            // The record must be an extension record of this file, in use, with the sequence
            // number in the list. A base record has the base reference 0, which also is the
            // number of $MFT, so a base record must never pass as an extension of $MFT.
            const auto& x = rec->record;
            // ntfs-3g and the Linux driver read a sequence number of 0 in a list entry as "do not
            // check".
            if (x.is_base() || !x.in_use() || x.base.record() != base.number || x.base.sequence() != base.sequence ||
                (e.ref.sequence() != 0 && x.sequence != e.ref.sequence())) {
                return failf(Errc::corrupt, "record {} is not an extension record of record {}", e.ref.record(),
                             base.number);
            }
            bool found = false;
            for (auto& a : rec->record.attrs) {
                if (a.type == type && a.name == name && a.instance == e.instance) {
                    extents.push_back(std::move(a));
                    found = true;
                    break;
                }
            }
            if (!found) {
                return failf(Errc::corrupt, "extension record {} does not hold the listed {} attribute", e.ref.record(),
                             attr_type_name(type));
            }
            view.extent_records.push_back(e.ref.record());
        }
    }
    if (extents.empty()) {
        return failf(Errc::corrupt, "record {} has no {} attribute", base.number, attr_type_name(type));
    }
    std::ranges::sort(extents, {}, &Attribute::lowest_vcn);
    view.first = extents.front();
    if (!view.first.resident) {
        for (const auto& e : extents) {
            if (e.resident) {
                return fail(Errc::corrupt, "attribute mixes resident and non-resident extents");
            }
            if (e.highest_vcn < e.lowest_vcn) {
                return failf(Errc::corrupt, "a {} extent of record {} ends before it starts", attr_type_name(type),
                             base.number);
            }
            if (view.runs.size() + e.runs.size() > max_attribute_runs) {
                return failf(Errc::corrupt, "{} of record {} has more than {} runs", attr_type_name(type), base.number,
                             max_attribute_runs);
            }
            // A run past highest_vcn of its extent (the parse reports it) would overlap the next
            // extent, and then the joined runs are not sorted by VCN. Lookups need sorted runs, so
            // use only the part of each extent that its header gives. One extent overlaps nothing:
            // keep all its runs, as the repair does when it corrects highest_vcn.
            if (extents.size() == 1) {
                view.runs = e.runs;
                continue;
            }
            for (const auto& r : e.runs) {
                if (r.vcn > e.highest_vcn) {
                    break;
                }
                Run cut = r;
                // highest_vcn - r.vcn + 1 wraps to 0 for a highest_vcn of 2^64 - 1.
                const u64 room = e.highest_vcn - r.vcn;
                cut.length = room < r.length ? room + 1 : r.length;
                view.runs.push_back(cut);
            }
        }
        for (std::size_t i = 1; i < extents.size(); ++i) {
            if (extents[i - 1].highest_vcn == std::numeric_limits<u64>::max() ||
                extents[i].lowest_vcn != extents[i - 1].highest_vcn + 1) {
                return failf(Errc::corrupt, "{} extents of record {} are not contiguous", attr_type_name(type),
                             base.number);
            }
        }
    }
    return view;
}

Result<Bytes> Volume::read_attribute(const MftRecord& base, AttrType type, std::u16string_view name, u64 max_size) {
    auto view = attribute(base, type, name);
    if (!view) {
        return std::unexpected(view.error());
    }
    if (view->first.resident) {
        return view->first.value;
    }
    if (view->first.data_size > max_size) {
        return failf(Errc::unsupported, "{} attribute of record {} is too large to load ({} bytes)",
                     attr_type_name(type), base.number, view->first.data_size);
    }
    auto data = read_runs(view->runs, 0, static_cast<std::size_t>(view->first.data_size));
    if (!data) {
        return data;
    }
    // Bytes after the initialized size read as zero.
    if (view->first.initialized_size < view->first.data_size) {
        std::fill(data->begin() + static_cast<std::ptrdiff_t>(view->first.initialized_size), data->end(), std::byte{0});
    }
    return data;
}

namespace {
// True when two runlists map the same clusters, also when they split the runs in other places.
bool same_runs(RunList a, RunList b) {
    runlist_normalize(a);
    runlist_normalize(b);
    return a == b;
}
} // namespace

Status Volume::bootstrap_mft() {
    const u64 rs = boot_.mft_record_size;
    auto load = [&](u64 lcn) -> Result<RecordParse> {
        auto raw = dev_.read_bytes(lcn * boot_.cluster_size, static_cast<std::size_t>(rs));
        if (!raw) {
            return std::unexpected(raw.error());
        }
        if (auto s = apply_fixups(*raw); !s) {
            return std::unexpected(s.error());
        }
        return parse_record(*raw, 0, cluster_count());
    };
    auto rec = load(boot_.mft_lcn);
    const Attribute* data = nullptr;
    if (rec && rec->record.in_use()) {
        data = rec->record.find(AttrType::data);
    }
    if (data == nullptr || data->resident || data->runs.empty()) {
        const std::string why = rec ? "it has no usable $DATA attribute" : rec.error().message;
        auto mirror = load(boot_.mftmirr_lcn);
        const Attribute* mdata = mirror && mirror->record.in_use() ? mirror->record.find(AttrType::data) : nullptr;
        if (mdata == nullptr || mdata->resident || mdata->runs.empty()) {
            return failf(Errc::corrupt, "cannot read $MFT: record 0 is unusable ({}) and so is its mirror copy", why);
        }
        // A stale or damaged mirror copy can point to other clusters. Then nothing tells where the
        // records are.
        if (mdata->runs.front().lcn < 0 || static_cast<u64>(mdata->runs.front().lcn) != boot_.mft_lcn) {
            return failf(Errc::corrupt,
                         "cannot read $MFT: record 0 is unusable ({}), and the first run of its mirror copy does "
                         "not start at cluster {}, where the boot sector puts $MFT",
                         why, boot_.mft_lcn);
        }
        open_findings_.push_back(make_finding(Code::mft_system_record_bad, 0,
                                              std::format("$MFT record 0 is unusable ({}); using $MFTMirr", why)));
        used_mirror_ = true;
        rec = std::move(mirror);
        data = rec->record.find(AttrType::data);
    }
    // A damaged runlist in record 0 can point to the wrong clusters, or make a run sparse. When the
    // runs of the $MFTMirr copy are different, use the copy whose runs lead to the right records.
    // The first run of the mirror copy must start where the boot sector says, as record 0 does.
    Bytes either;             // the $MFT bitmaps of both copies, joined by OR
    bool runs_differ = false; // the $DATA runs of the two copies are not the same
    if (!used_mirror_ && rec->record.find(AttrType::attribute_list) == nullptr) {
        auto mirror = load(boot_.mftmirr_lcn);
        const Attribute* mdata = mirror && mirror->record.in_use() ? mirror->record.find(AttrType::data) : nullptr;
        const bool mirror_usable = mdata != nullptr && !mdata->resident && !mdata->runs.empty() &&
                                   mirror->record.find(AttrType::attribute_list) == nullptr &&
                                   mdata->runs.front().lcn >= 0 &&
                                   static_cast<u64>(mdata->runs.front().lcn) == boot_.mft_lcn;
        if (mirror_usable) {
            // A record of zeros is in use when either bitmap says so: a damaged bitmap of one copy
            // can read as zeros, also when the $DATA runs of the two copies are the same.
            const Bytes bits_p = read_mft_bitmap(rec->record);
            const Bytes bits_m = read_mft_bitmap(mirror->record);
            either = bits_p.size() >= bits_m.size() ? bits_p : bits_m;
            const Bytes& other = bits_p.size() >= bits_m.size() ? bits_m : bits_p;
            for (std::size_t i = 0; i < other.size(); ++i) {
                either[i] |= other[i];
            }
        }
        runs_differ = mirror_usable && !same_runs(mdata->runs, data->runs);
        if (runs_differ) {
            // Both copies are checked against the same size and the same bitmap, so that a copy
            // with a small initialized size cannot hide its wrong runs.
            const u64 initialized = std::max(data->initialized_size, mdata->initialized_size);
            const Bytes& bits = either;
            const u64 bad_p = bad_mft_clusters(data->runs, initialized, bits);
            const u64 bad_m = bad_mft_clusters(mdata->runs, initialized, bits);
            const u64 mapped_p = mapped_bytes(data->runs);
            const u64 mapped_m = mapped_bytes(mdata->runs);
            if (bad_m < bad_p || (bad_m == bad_p && mapped_m > mapped_p)) {
                open_findings_.push_back(make_finding(
                    Code::mft_system_record_bad, 0,
                    std::format(
                        "the runs of $MFT record 0 have {} clusters that do not hold $MFT records and map {} "
                        "bytes, and the runs of its $MFTMirr copy have {} such clusters and map {} bytes; using "
                        "$MFTMirr",
                        bad_p, mapped_p, bad_m, mapped_m)));
                used_mirror_ = true;
                rec = std::move(mirror);
                data = rec->record.find(AttrType::data);
            } else if (bad_m == bad_p && mapped_m == mapped_p) {
                // Neither copy is better. Use record 0, but do not copy it over the mirror.
                open_findings_.push_back(make_finding(
                    Code::mft_system_record_bad, 0,
                    "$MFT record 0 and its $MFTMirr copy have different runs, and neither copy is better"));
                mft_copies_disagree_ = true;
            }
        }
    }
    mft_data_ = *data;
    mft_runs_ = data->runs;
    // The run check uses the OR only when the runs differ. A damaged bitmap of the other copy can
    // read as 0xFF bytes, and then a run of free records of zeros looks bad.
    mft_bitmap_bits_ = runs_differ ? either : read_mft_bitmap(rec->record);
    mft_bitmap_any_ = either.empty() ? mft_bitmap_bits_ : std::move(either);
    // A fragmented $MFT can have an $ATTRIBUTE_LIST. Follow it. Its extension records must be
    // in the part of the $MFT that record 0 maps, so allow reads of that part first.
    if (rec->record.find(AttrType::attribute_list) != nullptr) {
        mft_records_ = mapped_mft_bytes() / rs;
        auto view = attribute(rec->record, AttrType::data);
        if (!view) {
            return failf(Errc::corrupt, "cannot assemble $MFT runs from its attribute list: {}", view.error().message);
        }
        mft_runs_ = view->runs;
        mft_data_ = view->first;
    }
    mft_records_ = limit_mft_records();
    if (mft_records_ < sysfile::first_user) {
        return failf(Errc::corrupt, "$MFT holds only {} records", mft_records_);
    }
    return {};
}

// The record count comes from the $DATA size, and damage can make that size very large. Use only
// the records that the runs map, from VCN 0 up to the first VCN that cannot be read: a gap, a sparse
// run, or a cluster that is not in the volume or on the device. A run that goes past the end of
// the device counts up to that end, so the readable records of a cut image (for example a partial
// copy of a failing disk) stay. A small crafted image cannot make the checker allocate memory for
// millions of records, and a crafted run cannot make the sum or the product wrap.
u64 Volume::mapped_mft_bytes() const {
    return mapped_bytes(mft_runs_);
}

// True when a run of $MFT does not hold $MFT records. Up to 8 records that start in the run and in
// the initialized size are read, spread over the run. The run is good when one of them has the
// FILE (or BAAD) signature with its own record number. A record of zeros that the $MFT bitmap
// marks free (a record that was never written) tells nothing. The run is bad when no record is
// good and one or more records are wrong: zeros where the bitmap marks a record in use, other
// bytes, or a read error. A sparse run and a run outside the volume are bad. One damaged record in
// a good run does not make the run bad.
bool Volume::mft_run_bad(const Run& r, std::span<const Run> all, u64 initialized, ByteSpan bitmap) const {
    const u64 cs = boot_.cluster_size;
    const u64 rs = boot_.mft_record_size;
    const u64 clusters = std::min(boot_.total_clusters(), dev_.size() / cs);
    constexpr u64 max = std::numeric_limits<u64>::max();
    if (r.length == 0 || r.vcn > max / cs || r.length > (max - r.vcn * cs) / cs) {
        return true;
    }
    const u64 start = r.vcn * cs;
    const u64 end = std::min(start + r.length * cs, initialized);
    const u64 first = div_ceil(start, rs);
    const bool outside =
        r.sparse() || static_cast<u64>(r.lcn) >= clusters || r.length > clusters - static_cast<u64>(r.lcn);
    if (first * rs + rs > end) {
        // No whole record is in this run. Look at the record that has a part in it.
        return part_of_record_bad(r, all, initialized, bitmap, outside);
    }
    const u64 last = end / rs - 1;
    if (outside) {
        return true;
    }
    // Sample the records that the $MFT bitmap marks in use: a free record of zeros tells nothing, so
    // samples on free records could hide a run that points to the wrong clusters. With no record
    // in use (or no bitmap), sample evenly.
    auto in_use = [&](u64 i) {
        return i / 8 >= bitmap.size() || (static_cast<u8>(bitmap[i / 8]) & (1U << (i % 8))) != 0;
    };
    u64 used = 0;
    for (u64 i = first; i <= last; ++i) {
        used += in_use(i) ? 1U : 0U;
    }
    std::vector<u64> picks;
    if (used > 0) {
        const u64 n = std::min<u64>(8, used);
        u64 seen = 0;
        for (u64 i = first; i <= last && picks.size() < n; ++i) {
            if (!in_use(i)) {
                continue;
            }
            const u64 want = n == 1 ? 0 : (used - 1) * picks.size() / (n - 1);
            if (seen == want) {
                picks.push_back(i);
            }
            ++seen;
        }
    } else {
        const u64 n = std::min<u64>(8, last - first + 1);
        for (u64 j = 0; j < n; ++j) {
            picks.push_back(n == 1 ? first : first + (last - first) * j / (n - 1));
        }
    }
    bool wrong = false;
    for (const u64 index : picks) {
        auto raw = dev_.read_bytes(static_cast<u64>(r.lcn) * cs + (index * rs - start), static_cast<std::size_t>(rs));
        if (!raw) {
            wrong = true;
            continue;
        }
        const u32 magic = get<u32>(*raw, 0);
        const bool free = index / 8 < bitmap.size() && (static_cast<u8>(bitmap[index / 8]) & (1U << (index % 8))) == 0;
        if (magic == 0 && free && std::ranges::all_of(*raw, [](std::byte b) { return b == std::byte{0}; })) {
            continue;
        }
        if (magic == magic_baad) {
            return false;
        }
        // NTFS 3.1 keeps the record number at 0x2C. Older records have the update sequence there.
        if (magic == magic_file && (get<u16>(*raw, 4) < 0x30 || get<u32>(*raw, 0x2C) == static_cast<u32>(index))) {
            return false;
        }
        wrong = true;
    }
    return wrong;
}

// A run shorter than a record holds a part of one record. That part is wrong when the record must
// be in use and reads as zeros, or when the last 2 bytes of a sector in the part are not the update
// sequence number of the record. The header of the record can be in another run.
bool Volume::part_of_record_bad(const Run& r, std::span<const Run> all, u64 initialized, ByteSpan bitmap,
                                bool outside) const {
    const u64 cs = boot_.cluster_size;
    const u64 rs = boot_.mft_record_size;
    const u64 start = r.vcn * cs;
    const u64 index = start / rs;
    if (index * rs + rs > initialized || rs < 512) {
        return false;
    }
    if (outside) {
        return true;
    }
    auto at = [&](u64 off) -> std::optional<u64> {
        for (const auto& x : all) {
            if (!x.sparse() && x.lcn >= 0 && off >= x.vcn * cs && off - x.vcn * cs < x.length * cs) {
                return static_cast<u64>(x.lcn) * cs + (off - x.vcn * cs);
            }
        }
        return std::nullopt;
    };
    const bool header_here = index * rs >= start;
    auto where = at(index * rs);
    if (!where) {
        return false;
    }
    auto head = dev_.read_bytes(*where, 512);
    if (!head) {
        return header_here;
    }
    const u32 magic = get<u32>(*head, 0);
    const bool free = index / 8 < bitmap.size() && (static_cast<u8>(bitmap[index / 8]) & (1U << (index % 8))) == 0;
    if (magic == magic_baad) {
        return false;
    }
    if (magic != magic_file) {
        // Zeros in a free record tell nothing. A header in another run is the problem of that run.
        const bool zeros = std::ranges::all_of(*head, [](std::byte b) { return b == std::byte{0}; });
        return header_here && !(zeros && free);
    }
    const u16 usa = get<u16>(*head, 4);
    if (usa < 0x30 || usa + 2U > 512) {
        return false;
    }
    // NTFS 3.1 keeps the record number at 0x2C. A header of another record is wrong.
    if (header_here && get<u32>(*head, 0x2C) != static_cast<u32>(index)) {
        return true;
    }
    const u16 usn = get<u16>(*head, usa);
    const u64 run_end = start + r.length * cs;
    for (u64 s = index * rs + 510; s < index * rs + rs; s += 512) {
        if (s < start || s + 2 > run_end) {
            continue;
        }
        auto tail = dev_.read_bytes(static_cast<u64>(r.lcn) * cs + (s - start), 2);
        if (!tail || get<u16>(*tail, 0) != usn) {
            return true;
        }
    }
    return false;
}

// The clusters in the bad runs. A count of clusters, not of runs, does not depend on how a copy
// splits its runs.
u64 Volume::bad_mft_clusters(const RunList& runs, u64 initialized, ByteSpan bitmap) const {
    u64 sum = 0;
    for (const auto& r : runs) {
        sum += mft_run_bad(r, runs, initialized, bitmap) ? r.length : 0;
    }
    return sum;
}

// The $MFT bitmap that a copy of record 0 gives, or nothing when it cannot be read.
Bytes Volume::read_mft_bitmap(const MftRecord& rec) {
    const Attribute* b = rec.find(AttrType::bitmap);
    if (b == nullptr) {
        return {};
    }
    if (b->resident) {
        return b->value;
    }
    const u64 size = std::min<u64>(b->initialized_size, 64ULL << 20);
    auto bits = read_runs(b->runs, 0, static_cast<std::size_t>(size));
    return bits ? std::move(*bits) : Bytes{};
}

std::vector<std::pair<u64, u64>> Volume::bad_mft_record_ranges() const {
    if (bad_ranges_) {
        return *bad_ranges_;
    }
    const u64 cs = boot_.cluster_size;
    const u64 rs = boot_.mft_record_size;
    std::vector<std::pair<u64, u64>> out;
    for (const auto& r : mft_runs_) {
        if (r.sparse() || !mft_run_bad(r, mft_runs_, mft_data_.initialized_size, mft_bitmap_bits_)) {
            continue;
        }
        // Every record with a part in the run. With clusters smaller than a record, a record can
        // start in the run before and end in this one, or start here and end in the next run.
        const u64 first = r.vcn * cs / rs;
        const u64 end = std::min(div_ceil((r.vcn + r.length) * cs, rs), mft_records_);
        if (first < end) {
            out.emplace_back(first, end);
        }
    }
    bad_ranges_ = out;
    return out;
}

u64 Volume::mapped_bytes(const RunList& runs) const {
    const u64 cs = boot_.cluster_size;
    const u64 limit = std::min(boot_.total_clusters(), dev_.size() / cs);
    u64 vcn = 0;
    for (const auto& r : runs) {
        if (r.vcn != vcn || r.sparse() || r.lcn < 0 || static_cast<u64>(r.lcn) >= limit) {
            break;
        }
        const u64 usable = std::min(r.length, limit - static_cast<u64>(r.lcn));
        vcn += usable;
        if (usable < r.length || vcn >= limit) {
            break;
        }
    }
    return std::min(vcn, limit) * cs;
}

u64 Volume::limit_mft_records() {
    const u64 rs = boot_.mft_record_size;
    const u64 limit = mapped_mft_bytes();
    if (mft_data_.data_size > limit) {
        open_findings_.push_back(make_finding(
            Code::mft_system_record_bad, 0,
            std::format("the $MFT size ({} bytes) is larger than the clusters it uses ({} bytes); using {} records",
                        mft_data_.data_size, limit, limit / rs)));
        return limit / rs;
    }
    return mft_data_.data_size / rs;
}

Status Volume::load_upcase() {
    auto rec = read_record(sysfile::upcase);
    if (rec && rec->record.in_use()) {
        // $UpCase has a fixed size. Do not read more (a crafted size can ask for 256 MiB).
        if (auto data = read_attribute(rec->record, AttrType::data, {}, Upcase::byte_size); data) {
            if (auto u = Upcase::from_bytes(*data); u) {
                upcase_ = std::move(*u);
                upcase_ok_ = true;
                if (auto issues = upcase_.validate(); !issues.empty()) {
                    open_findings_.push_back(make_finding(Code::upcase_invalid, sysfile::upcase, issues.front()));
                }
                return {};
            }
        }
    }
    open_findings_.push_back(make_finding(Code::upcase_invalid, sysfile::upcase,
                                          "$UpCase cannot be read; a built-in table is used for name checks"));
    upcase_ = Upcase::build_default();
    return {};
}

} // namespace ntfs
