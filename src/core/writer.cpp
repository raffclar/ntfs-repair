// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/writer.hpp"

#include "ntfs/fixup.hpp"

#include <algorithm>
#include <functional>
#include <tuple>

namespace ntfs {

namespace {
void sort_attributes(std::vector<Attribute>& attrs) {
    std::ranges::stable_sort(attrs, [](const Attribute& a, const Attribute& b) {
        if (a.type != b.type) {
            return a.type < b.type;
        }
        return a.name < b.name;
    });
}

u16 take_instance(MftRecord& rec) {
    return rec.next_instance++;
}
} // namespace

namespace {
// The first runs of runs that map need clusters.
RunList trim_runs(const RunList& runs, u64 need) {
    RunList out;
    u64 have = 0;
    for (auto r : runs) {
        if (have >= need) {
            break;
        }
        r.length = std::min(r.length, need - have);
        have += r.length;
        out.push_back(r);
    }
    return out;
}
} // namespace

Result<std::unique_ptr<VolumeWriter>> VolumeWriter::open(Device& dev) {
    if (!dev.writable()) {
        return fail(Errc::permission, "the device is not writable");
    }
    std::unique_ptr<VolumeWriter> w(new VolumeWriter(dev));
    auto vol = Volume::open(dev);
    if (!vol) {
        return std::unexpected(vol.error());
    }
    w->vol_ = std::move(*vol);
    if (auto s = w->load_bitmaps(); !s) {
        return std::unexpected(s.error());
    }
    return w;
}

Status VolumeWriter::load_bitmaps() {
    auto mft = vol_->mft_record_in_use();
    if (!mft) {
        return std::unexpected(mft.error());
    }
    auto mb = vol_->read_attribute(mft->record, AttrType::bitmap);
    if (!mb) {
        return std::unexpected(mb.error());
    }
    mft_bitmap_ = std::move(*mb);
    auto bm = vol_->read_record(sysfile::bitmap);
    if (!bm) {
        return std::unexpected(bm.error());
    }
    auto cb = vol_->read_attribute(bm->record, AttrType::data, {}, 1ULL << 31);
    if (!cb) {
        return std::unexpected(cb.error());
    }
    cluster_bitmap_ = std::move(*cb);
    if (cluster_bitmap_.size() * 8 < vol_->cluster_count()) {
        return fail(Errc::corrupt, "$Bitmap is smaller than the volume");
    }
    auto mirr = vol_->read_record(sysfile::mftmirr);
    if (mirr) {
        if (const auto* d = mirr->record.find(AttrType::data); d != nullptr && !d->resident) {
            mftmirr_runs_ = d->runs;
            mirror_records_ = d->data_size / vol_->record_size();
        }
    }
    return {};
}

Result<MftRecord> VolumeWriter::load(u64 number) {
    auto r = vol_->read_record(number);
    if (!r) {
        return std::unexpected(r.error());
    }
    return std::move(r->record);
}

Status VolumeWriter::write_raw_record(u64 number, ByteSpan raw) {
    const u32 rs = vol_->record_size();
    ++device_writes_;
    written_records_.insert(number);
    if (auto off = vol_->record_offset(number); off) {
        if (auto s = dev_.write(*off, raw); !s) {
            return s;
        }
    } else if (auto s = write_stream(vol_->mft_runs(), number * rs, raw); !s) {
        return s;
    }
    if (number < mirror_records_) {
        return write_stream(mftmirr_runs_, number * rs, raw);
    }
    return {};
}

// The writer does not update $ATTRIBUTE_LIST. For a record that has a list on the disk, or that is
// an extension record, refuse a change to the set of attributes: the list would point to wrong
// or missing attributes. Changes to the values and sizes are safe.
Status VolumeWriter::check_attribute_set(const MftRecord& rec) {
    auto old = load(rec.number);
    if (!old || !old->in_use()) {
        return {};
    }
    // The parse of a record stops at a bad attribute header, so a store deletes the attributes
    // after it. The repair counts that loss for a file. A system file (records 0 to 23) must keep
    // every attribute, so refuse it there.
    if (rec.number < sysfile::first_normal && !old->attrs_complete) {
        return failf(Errc::unsupported,
                     "system file record segment {} has a corrupt attribute header, and a store would delete the "
                     "attributes after it",
                     rec.number);
    }
    if (old->is_base() && old->find(AttrType::attribute_list) == nullptr) {
        return {};
    }
    using Key = std::tuple<AttrType, std::u16string, u16, u64>;
    auto keys = [](const MftRecord& r) {
        std::vector<Key> k;
        for (const auto& a : r.attrs) {
            if (a.type != AttrType::attribute_list) {
                k.emplace_back(a.type, a.name, a.instance, a.lowest_vcn);
            }
        }
        std::ranges::sort(k);
        return k;
    };
    if (keys(*old) != keys(rec) ||
        (old->find(AttrType::attribute_list) == nullptr) != (rec.find(AttrType::attribute_list) == nullptr)) {
        return failf(Errc::unsupported,
                     "record {} is part of a file with an attribute list, and the writer cannot update the list",
                     rec.number);
    }
    return {};
}

Result<FileRecords> VolumeWriter::load_file(u64 base, std::span<const u64> extra) {
    auto b = load(base);
    if (!b) {
        return std::unexpected(b.error());
    }
    FileRecords f;
    f.base = std::move(*b);
    if (!f.base.attrs_complete) {
        return failf(Errc::unsupported, "record {} has a corrupt attribute, so its attributes are not all known", base);
    }
    std::set<u64> numbers(extra.begin(), extra.end());
    if (f.base.find(AttrType::attribute_list) != nullptr) {
        if (auto bytes = vol_->read_attribute(f.base, AttrType::attribute_list, {}, 1ULL << 20); bytes) {
            if (auto list = parse_attribute_list(*bytes); list) {
                for (const auto& e : *list) {
                    numbers.insert(e.ref.record());
                }
            }
        }
    }
    for (u64 n : numbers) {
        if (n == base) {
            continue;
        }
        auto r = load(n);
        if (!r || !r->in_use() || r->base.record() != base ||
            (r->base.sequence() != 0 && r->base.sequence() != f.base.sequence)) {
            continue;
        }
        if (!r->attrs_complete) {
            return failf(Errc::unsupported, "extension record {} has a corrupt attribute", n);
        }
        f.extensions.push_back(std::move(*r));
    }
    return f;
}

Status VolumeWriter::store_file(FileRecords& f) {
    const u32 rs = vol_->record_size();
    const u32 cs = vol_->cluster_size();
    const u32 attrs_off = static_cast<u32>(align_up(0x30 + 2U * (rs / fixup_stride + 1), 8));
    // Nothing goes to the device before all the records are known to fit. Until then, a failure
    // gives back the records and the clusters that this call took, so the call changes nothing.
    // A grow of $MFT writes to the device, so after one nothing is given back.
    std::vector<u64> taken_records;
    RunList taken_clusters;
    std::vector<u64> to_free; // empty extension records, freed after the new records are written
    const ClusterMark mark = cluster_mark();
    const bool mft_dirty = mft_bitmap_dirty_;
    const u64 grows = mft_grows_;
    struct Guard {
        std::function<void()> undo;
        explicit Guard(std::function<void()> f) : undo(std::move(f)) {}
        Guard(const Guard&) = delete;
        Guard& operator=(const Guard&) = delete;
        ~Guard() {
            if (undo) {
                undo();
            }
        }
    } guard{[&] {
        if (mft_grows_ != grows) {
            return;
        }
        for (u64 n : taken_records) {
            set_mft_bit(n, false);
        }
        release_clusters(mark, taken_clusters);
        mft_bitmap_dirty_ = mft_dirty;
    }};
    auto used = [&](const MftRecord& r) {
        u32 u = attrs_off + 8;
        for (const auto& a : r.attrs) {
            u += attribute_record_length(a);
        }
        return u;
    };
    auto movable = [](const Attribute& a) {
        return a.type != AttrType::standard_information && a.type != AttrType::attribute_list;
    };
    // The largest attribute that can move out of r, or none.
    auto largest = [&](const MftRecord& r) -> std::optional<std::size_t> {
        std::optional<std::size_t> best;
        for (std::size_t i = 0; i < r.attrs.size(); ++i) {
            if (movable(r.attrs[i]) &&
                (!best || attribute_record_length(r.attrs[i]) > attribute_record_length(r.attrs[*best]))) {
                best = i;
            }
        }
        return best;
    };
    std::optional<Attribute> old_list;
    if (auto it = std::ranges::find(f.base.attrs, AttrType::attribute_list, &Attribute::type);
        it != f.base.attrs.end()) {
        old_list = std::move(*it);
        f.base.attrs.erase(it);
    }
    // Puts a in an extension record that has space, or in a new extension record. skip is the
    // record that a comes from.
    auto place = [&](Attribute a, std::optional<std::size_t> skip) -> Status {
        const u32 len = attribute_record_length(a);
        if (attrs_off + 8 + len > rs) {
            return failf(Errc::no_space, "an attribute of {} bytes does not fit in a file record", len);
        }
        for (std::size_t i = 0; i < f.extensions.size(); ++i) {
            auto& e = f.extensions[i];
            if (skip != i && used(e) + len <= rs) {
                a.instance = e.next_instance++;
                e.attrs.push_back(std::move(a));
                sort_attributes(e.attrs);
                return {};
            }
        }
        auto ref = allocate_record();
        if (!ref) {
            return std::unexpected(ref.error());
        }
        taken_records.push_back(ref->record());
        MftRecord e;
        e.number = ref->record();
        e.sequence = ref->sequence();
        e.flags = record_flags::in_use;
        e.base = f.base.ref();
        a.instance = e.next_instance++;
        e.attrs.push_back(std::move(a));
        f.extensions.push_back(std::move(e));
        return {};
    };
    for (std::size_t i = 0; i < f.extensions.size(); ++i) {
        while (used(f.extensions[i]) > rs) {
            auto k = largest(f.extensions[i]);
            if (!k) {
                return failf(Errc::no_space, "the attributes of extension record {} do not fit",
                             f.extensions[i].number);
            }
            Attribute a = std::move(f.extensions[i].attrs[*k]);
            f.extensions[i].attrs.erase(f.extensions[i].attrs.begin() + static_cast<std::ptrdiff_t>(*k));
            if (auto s = place(std::move(a), i); !s) {
                return s;
            }
        }
    }
    // The base record holds the list. Make the list resident when it fits, else non-resident.
    auto entries = [&] {
        std::vector<AttrListEntry> list;
        auto add = [&](const MftRecord& r) {
            for (const auto& a : r.attrs) {
                list.push_back({a.type, 0, a.resident ? 0 : a.lowest_vcn, r.ref(), a.instance, a.name});
            }
        };
        add(f.base);
        for (const auto& e : f.extensions) {
            add(e);
        }
        std::ranges::stable_sort(list, [](const AttrListEntry& a, const AttrListEntry& b) {
            return std::tie(a.type, a.name, a.lowest_vcn) < std::tie(b.type, b.name, b.lowest_vcn);
        });
        return list;
    };
    auto list_attr = [&](bool resident, const Bytes& bytes, const RunList& runs) {
        Attribute al;
        al.type = AttrType::attribute_list;
        al.instance = old_list ? old_list->instance : f.base.next_instance;
        al.resident = resident;
        if (resident) {
            al.value = bytes;
        } else {
            const u64 clusters = runlist_clusters(runs);
            al.runs = runs;
            al.highest_vcn = clusters - 1;
            al.allocated_size = clusters * cs;
            al.data_size = bytes.size();
            al.initialized_size = bytes.size();
        }
        return al;
    };
    // When another record uses the clusters of the old list too (a cross-link), the new list gets
    // new clusters, and the old ones stay in use for the other record (as in rebuild_index).
    const bool shared = shared_records_.contains(f.base.number);
    const RunList old_runs = old_list && !old_list->resident && !shared ? old_list->runs : RunList{};
    std::optional<Attribute> new_list;
    Bytes list_bytes;
    for (;;) {
        std::erase_if(f.extensions, [&](const MftRecord& e) {
            if (!e.attrs.empty()) {
                return false;
            }
            to_free.push_back(e.number);
            return true;
        });
        if (!old_list && f.extensions.empty() && used(f.base) <= rs) {
            break;
        }
        list_bytes = serialize_attribute_list(entries());
        if (list_bytes.size() > (256U << 10)) {
            return failf(Errc::unsupported, "the attribute list of record {} would be larger than 256 KiB",
                         f.base.number);
        }
        if (f.extensions.empty() && used(f.base) <= rs) {
            break; // all attributes are in the base record again: no list
        }
        const auto resident = list_attr(true, list_bytes, {});
        if (used(f.base) + attribute_record_length(resident) <= rs) {
            new_list = resident;
            break;
        }
        // The size of a non-resident list: its runs are not known yet, so count one run with the
        // largest LCN.
        const u64 need = div_ceil(list_bytes.size(), cs);
        RunList guess =
            runlist_clusters(old_runs) >= need ? old_runs : RunList{{0, static_cast<i64>(vol_->cluster_count()), need}};
        const auto nonresident = list_attr(false, list_bytes, guess);
        if (used(f.base) + attribute_record_length(nonresident) <= rs) {
            new_list = nonresident;
            break;
        }
        // The attributes of a system record stay where they are: the place of an extension record
        // of $MFT would depend on the runs that move to it, and Windows looks for the attributes
        // of the other system records in the base record.
        if (f.base.number < sysfile::first_user) {
            return failf(Errc::unsupported,
                         "the attributes of system record {} do not fit, and the attributes of a system record are "
                         "not moved to an extension record",
                         f.base.number);
        }
        auto k = largest(f.base);
        if (!k) {
            return failf(Errc::no_space, "the attributes of record {} do not fit", f.base.number);
        }
        Attribute a = std::move(f.base.attrs[*k]);
        f.base.attrs.erase(f.base.attrs.begin() + static_cast<std::ptrdiff_t>(*k));
        if (auto s = place(std::move(a), std::nullopt); !s) {
            return s;
        }
    }
    if (new_list && !new_list->resident) {
        const u64 need = div_ceil(list_bytes.size(), cs);
        RunList runs = old_runs;
        if (runlist_clusters(old_runs) < need) {
            auto fresh = allocate_clusters(need);
            if (!fresh) {
                return std::unexpected(fresh.error());
            }
            taken_clusters.insert(taken_clusters.end(), fresh->begin(), fresh->end());
            runs = std::move(*fresh);
        }
        *new_list = list_attr(false, list_bytes, runs);
    }
    RunList list_runs;
    Bytes padded;
    if (new_list && !new_list->resident) {
        list_runs = new_list->runs;
        padded = list_bytes;
        padded.resize(new_list->allocated_size, std::byte{0});
    }
    const bool free_old_runs = !old_runs.empty() && list_runs != old_runs;
    if (new_list) {
        if (!old_list) {
            ++f.base.next_instance;
        }
        f.base.attrs.push_back(std::move(*new_list));
    }
    sort_attributes(f.base.attrs);
    std::vector<std::pair<u64, Bytes>> raws;
    for (auto& e : f.extensions) {
        sort_attributes(e.attrs);
        auto raw = serialize_record(e, rs);
        if (!raw) {
            return std::unexpected(raw.error());
        }
        raws.emplace_back(e.number, std::move(*raw));
    }
    auto raw = serialize_record(f.base, rs);
    if (!raw) {
        return std::unexpected(raw.error());
    }
    raws.emplace_back(f.base.number, std::move(*raw));
    // All the records fit: write them. A failure from here on is a failure of the device.
    guard.undo = nullptr;
    if (!list_runs.empty()) {
        if (auto s = write_stream(list_runs, 0, padded); !s) {
            return s;
        }
    }
    for (const auto& [n, b] : raws) {
        if (auto s = write_raw_record(n, b); !s) {
            return s;
        }
    }
    for (u64 n : to_free) {
        if (auto s = free_record(n); !s) {
            return s;
        }
    }
    // Free the old clusters of the list when the new list does not use them.
    if (free_old_runs) {
        for (const auto& r : old_runs) {
            if (!r.sparse()) {
                set_cluster_bits(static_cast<u64>(r.lcn), r.length, false);
            }
        }
    }
    return {};
}

Status VolumeWriter::store(const MftRecord& rec) {
    if (auto s = check_attribute_set(rec); !s) {
        return s;
    }
    auto raw = serialize_record(rec, vol_->record_size());
    if (!raw) {
        return std::unexpected(raw.error());
    }
    return write_raw_record(rec.number, *raw);
}

Status VolumeWriter::free_record(u64 number) {
    u16 seq = 1;
    if (auto old = vol_->read_record_raw(number); old && get<u32>(*old, 0) == magic_file) {
        seq = get<u16>(*old, 0x10);
    }
    seq = static_cast<u16>(seq + 1);
    if (seq == 0) {
        seq = 1;
    }
    auto blank = blank_record(number, vol_->record_size(), seq);
    if (auto s = write_raw_record(number, blank); !s) {
        return s;
    }
    set_mft_bit(number, false);
    return {};
}

bool VolumeWriter::mft_bit(u64 n) const noexcept {
    return n / 8 < mft_bitmap_.size() && (static_cast<u8>(mft_bitmap_[n / 8]) & (1U << (n % 8))) != 0;
}

void VolumeWriter::set_mft_bit(u64 n, bool used) {
    if (n / 8 >= mft_bitmap_.size()) {
        return;
    }
    auto& b = mft_bitmap_[n / 8];
    const auto mask = static_cast<std::byte>(1U << (n % 8));
    b = used ? (b | mask) : (b & ~mask);
    mft_bitmap_dirty_ = true;
    ++bitmap_changes_;
}

Result<FileRef> VolumeWriter::allocate_record() {
    const u64 count = vol_->mft_record_count();
    // A run of $MFT that does not hold $MFT records points to the wrong clusters. A record there
    // would go over those clusters, which can belong to another file.
    const auto bad = vol_->bad_mft_record_ranges();
    auto in_bad_run = [&](u64 n) {
        return std::ranges::any_of(bad, [&](const auto& r) { return n >= r.first && n < r.second; });
    };
    auto take = [&](u64 first, u64 end) -> std::optional<FileRef> {
        for (u64 n = first; n < end; ++n) {
            if (mft_bit(n) || in_bad_run(n)) {
                continue;
            }
            // A record that cannot be read can hold data that a later repair can recover. The
            // bitmap can be wrong, so do not write over it.
            auto old = vol_->read_record_raw(n);
            if (!old) {
                continue;
            }
            u16 seq = 1;
            if (get<u32>(*old, 0) == magic_file) {
                if ((get<u16>(*old, 0x16) & record_flags::in_use) != 0) {
                    continue; // the bitmap is incorrect; do not use a record that is in use
                }
                seq = std::max<u16>(1, get<u16>(*old, 0x10));
            }
            set_mft_bit(n, true);
            return FileRef(n, seq);
        }
        return std::nullopt;
    };
    if (auto ref = take(sysfile::first_normal, count)) {
        return *ref;
    }
    if (auto s = grow_mft(64); !s) {
        return std::unexpected(s.error());
    }
    if (auto ref = take(count, vol_->mft_record_count())) {
        return *ref;
    }
    return fail(Errc::io, "no new $MFT record can be read after the $MFT grew");
}

Status VolumeWriter::grow_mft(u64 add_records) {
    auto mft = load(sysfile::mft);
    if (!mft) {
        return std::unexpected(mft.error());
    }
    if (mft->find(AttrType::attribute_list) != nullptr) {
        return fail(Errc::unsupported, "the $MFT has an attribute list; growing it is not supported");
    }
    auto* data = mft->find(AttrType::data);
    auto* bitmap = mft->find(AttrType::bitmap);
    if (data == nullptr || data->resident || bitmap == nullptr) {
        return fail(Errc::corrupt, "the $MFT has no non-resident $DATA or no $BITMAP");
    }
    // The volume can use the runs of the mirror copy of record 0. Record 0 then holds other runs,
    // and a store of it would make the volume use the runs that it did not use.
    if (data->runs != vol_->mft_runs()) {
        return fail(Errc::unsupported,
                    "record 0 of $MFT does not hold the runs that the volume uses, so it cannot grow");
    }
    const u64 rs = vol_->record_size();
    const u64 cs = vol_->cluster_size();
    const u64 bytes = align_up(add_records * rs, cs);
    // The records between the initialized size and the allocated size were never written. The
    // growth makes them part of the $MFT, so write blank records there first. These clusters can
    // hold the data of another file when the $MFT shares them. Then keep them, as store() keeps
    // the runs of such a record. Refuse before the allocation, so that the refusal changes nothing.
    const u64 first_slack = div_ceil(std::min(data->initialized_size, data->data_size), rs);
    const u64 first_new = data->allocated_size / rs;
    if (first_slack < first_new && shared_records_.contains(sysfile::mft)) {
        return fail(Errc::unsupported, "the $MFT shares clusters with another file, so it cannot grow");
    }
    // When the runs of $MFT end before its data size, the volume uses only the records before
    // the cut. New runs after the allocated size do not add records that the volume can use.
    if (vol_->mft_record_count() < data->data_size / rs) {
        return fail(Errc::unsupported, "the runs of $MFT end before its data size, so it cannot grow");
    }
    // The new runs start at the allocated size. When the runs end before it, a gap is left, and the
    // new records cannot be used.
    if (vol_->mapped_mft_bytes() < data->allocated_size) {
        return fail(Errc::unsupported, "the runs of $MFT end before its allocated size, so it cannot grow");
    }
    // When the runs map more than the allocated size, the new runs would map VCNs again.
    if (vol_->mapped_mft_bytes() > data->allocated_size) {
        return fail(Errc::unsupported, "the runs of $MFT go past its allocated size, so it cannot grow");
    }
    auto runs = allocate_clusters(bytes / cs);
    if (!runs) {
        return std::unexpected(runs.error());
    }

    if (first_slack < first_new) {
        Bytes slack;
        slack.reserve((first_new - first_slack) * rs);
        for (u64 n = first_slack; n < first_new; ++n) {
            const Bytes b = blank_record(n, static_cast<u32>(rs));
            slack.insert(slack.end(), b.begin(), b.end());
        }
        if (auto s = write_stream(data->runs, first_slack * rs, slack); !s) {
            return s;
        }
    }

    // Write the new records before the $MFT points to them. Then a reader never sees random bytes.
    Bytes blanks;
    blanks.reserve(bytes);
    for (u64 n = first_new; n < first_new + bytes / rs; ++n) {
        const Bytes b = blank_record(n, static_cast<u32>(rs));
        blanks.insert(blanks.end(), b.begin(), b.end());
    }
    if (auto s = write_stream(*runs, 0, blanks); !s) {
        return s;
    }

    const u64 vcn = data->allocated_size / cs;
    for (auto r : *runs) {
        r.vcn += vcn;
        data->runs.push_back(r);
    }
    runlist_normalize(data->runs);
    data->allocated_size += bytes;
    data->data_size = data->allocated_size;
    data->initialized_size = data->allocated_size;
    data->highest_vcn = data->allocated_size / cs - 1;

    // NTFS keeps the $MFT bitmap a multiple of 8 bytes long. Windows can make it longer than the
    // records need (4104 bytes for 768 records). Do not shrink it: Windows chkdsk then reports
    // that the $MFT bitmap is incorrect.
    const u64 records = data->data_size / rs;
    mft_bitmap_.resize(std::max<u64>(mft_bitmap_.size(), align_up(div_ceil(records, 8), 8)), std::byte{0});
    if (bitmap->resident) {
        bitmap->value = mft_bitmap_;
    } else {
        if (bitmap->allocated_size < mft_bitmap_.size()) {
            auto more = allocate_clusters(div_ceil(mft_bitmap_.size() - bitmap->allocated_size, cs));
            if (!more) {
                return std::unexpected(more.error());
            }
            const u64 bvcn = bitmap->allocated_size / cs;
            for (auto r : *more) {
                r.vcn += bvcn;
                bitmap->runs.push_back(r);
                bitmap->allocated_size += r.length * cs;
            }
            runlist_normalize(bitmap->runs);
            bitmap->highest_vcn = bitmap->allocated_size / cs - 1;
        }
        bitmap->data_size = mft_bitmap_.size();
        bitmap->initialized_size = mft_bitmap_.size();
    }
    // Map the new records first, because store() must find the records that it writes.
    vol_->set_mft_data(*data);
    if (auto s = store(*mft); !s) {
        return s;
    }
    ++mft_grows_;
    mft_bitmap_dirty_ = true;
    return flush();
}

bool VolumeWriter::cluster_bit(u64 lcn) const noexcept {
    return lcn / 8 < cluster_bitmap_.size() && (static_cast<u8>(cluster_bitmap_[lcn / 8]) & (1U << (lcn % 8))) != 0;
}

void VolumeWriter::set_cluster_bits(u64 lcn, u64 len, bool used) {
    for (u64 c = lcn; c < lcn + len && c / 8 < cluster_bitmap_.size(); ++c) {
        auto& b = cluster_bitmap_[c / 8];
        const auto mask = static_cast<std::byte>(1U << (c % 8));
        b = used ? (b | mask) : (b & ~mask);
    }
    cluster_bitmap_dirty_ = true;
    ++bitmap_changes_;
}

void VolumeWriter::replace_cluster_bitmap(const std::vector<u64>& words) {
    const u64 clusters = vol_->cluster_count();
    for (u64 c = 0; c < clusters; ++c) {
        const bool used = ((words[c / 64] >> (c % 64)) & 1U) != 0;
        auto& b = cluster_bitmap_[c / 8];
        const auto mask = static_cast<std::byte>(1U << (c % 8));
        b = used ? (b | mask) : (b & ~mask);
    }
    cluster_bitmap_dirty_ = true;
    ++bitmap_changes_;
}

void VolumeWriter::release_clusters(const ClusterMark& mark, std::span<const Run> runs) {
    for (const auto& r : runs) {
        if (!r.sparse()) {
            set_cluster_bits(static_cast<u64>(r.lcn), r.length, false);
        }
    }
    bitmap_changes_ = mark.changes;
    cluster_bitmap_dirty_ = mark.dirty;
    next_cluster_hint_ = mark.hint;
}

Result<RunList> VolumeWriter::allocate_clusters(u64 count) {
    const u64 clusters = vol_->cluster_count();
    auto free_at = [&](u64 c) {
        if (cluster_bit(c)) {
            return false;
        }
        return reserved_.empty() || ((reserved_[c / 64] >> (c % 64)) & 1U) == 0;
    };
    // Look for one contiguous run first. If there is none, use fragments.
    u64 start = 0;
    u64 len = 0;
    for (u64 i = 0; i < clusters; ++i) {
        const u64 c = (next_cluster_hint_ + i) % clusters;
        if (c == 0) {
            len = 0;
        }
        if (free_at(c)) {
            if (len == 0) {
                start = c;
            }
            if (++len == count) {
                set_cluster_bits(start, count, true);
                next_cluster_hint_ = start + count;
                return RunList{Run{0, static_cast<i64>(start), count}};
            }
        } else {
            len = 0;
        }
    }
    RunList runs;
    u64 got = 0;
    for (u64 c = 0; c < clusters && got < count; ++c) {
        if (!free_at(c)) {
            continue;
        }
        if (!runs.empty() && runs.back().lcn + static_cast<i64>(runs.back().length) == static_cast<i64>(c)) {
            ++runs.back().length;
        } else {
            runs.push_back(Run{got, static_cast<i64>(c), 1});
        }
        ++got;
    }
    if (got < count) {
        return failf(Errc::no_space, "the volume has no {} free clusters", count);
    }
    for (const auto& r : runs) {
        set_cluster_bits(static_cast<u64>(r.lcn), r.length, true);
    }
    return runs;
}

Status VolumeWriter::write_stream(std::span<const Run> runs, u64 off, ByteSpan data) {
    ++device_writes_;
    const u64 cs = vol_->cluster_size();
    std::size_t done = 0;
    while (done < data.size()) {
        const u64 pos = off + done;
        const u64 vcn = pos / cs;
        const u64 in_cluster = pos % cs;
        const Run* run = nullptr;
        for (const auto& r : runs) {
            if (vcn >= r.vcn && vcn - r.vcn < r.length) {
                run = &r;
                break;
            }
        }
        if (run == nullptr || run->sparse()) {
            return failf(Errc::invalid_argument, "write to VCN {}, which has no clusters", vcn);
        }
        auto at = vol_->map_run(*run, vcn, in_cluster);
        if (!at) {
            return std::unexpected(at.error());
        }
        const auto n = static_cast<std::size_t>(std::min<u64>(data.size() - done, at->bytes_left));
        if (auto s = dev_.write(at->device_offset, data.subspan(done, n)); !s) {
            return s;
        }
        done += n;
    }
    return {};
}

Status VolumeWriter::rebuild_index(u64 number, std::u16string_view name, const IndexRootHeader& header,
                                   std::span<const IndexEntry> sorted) {
    auto loaded = load(number);
    if (!loaded) {
        return std::unexpected(loaded.error());
    }
    // In a file with an $ATTRIBUTE_LIST, the parts of the index can be in extension records. Load
    // all the records of the file, take the index out of each, and write the file again with
    // store_file, which also writes a new list.
    FileRecords file;
    file.base = std::move(*loaded);
    const bool listed = file.base.find(AttrType::attribute_list) != nullptr;
    if (listed) {
        auto all = load_file(number);
        if (!all) {
            return std::unexpected(all.error());
        }
        file = std::move(*all);
    }
    MftRecord& rec = file.base;
    // Nothing goes to the device before the new record is known to fit. On a failure, the
    // cluster bitmap goes back to its old state, so the old index stays as it was.
    const Bytes bitmap_before = cluster_bitmap_;
    const bool dirty_before = cluster_bitmap_dirty_;
    const u64 bitmap_changes_before = bitmap_changes_;
    auto give_up = [&](Error e) -> Status {
        cluster_bitmap_ = bitmap_before;
        cluster_bitmap_dirty_ = dirty_before;
        bitmap_changes_ = bitmap_changes_before;
        return std::unexpected(std::move(e));
    };
    RunList block_runs;
    std::optional<u16> inst_root;
    std::optional<u16> inst_alloc;
    std::optional<u16> inst_bitmap;
    RunList old_runs;
    std::vector<Attribute> pieces; // the parts of the old index allocation, from all records
    for (auto& e : file.extensions) {
        std::erase_if(e.attrs, [&](const Attribute& a) {
            const bool part = a.name == name && (a.type == AttrType::index_root ||
                                                 a.type == AttrType::index_allocation || a.type == AttrType::bitmap);
            if (part && a.type == AttrType::index_allocation) {
                pieces.push_back(a);
            }
            return part;
        });
    }
    std::vector<Attribute> keep;
    for (auto& a : rec.attrs) {
        if (a.name == name && a.type == AttrType::index_root) {
            inst_root = a.instance;
        } else if (a.name == name && a.type == AttrType::index_allocation) {
            inst_alloc = a.instance;
            pieces.push_back(a);
            if (a.lowest_vcn != 0 && !listed) {
                return fail(Errc::unsupported, "index allocation in several extents is not supported");
            }
        } else if (a.name == name && a.type == AttrType::bitmap) {
            inst_bitmap = a.instance;
        } else {
            keep.push_back(std::move(a));
        }
    }
    std::ranges::sort(pieces, {}, &Attribute::lowest_vcn);
    for (const auto& p : pieces) {
        old_runs.insert(old_runs.end(), p.runs.begin(), p.runs.end());
    }
    const u32 rs = vol_->record_size();
    const u32 cs = vol_->cluster_size();
    const u32 bs = header.block_size;
    const u32 attrs_off = static_cast<u32>(align_up(0x30 + 2U * (rs / fixup_stride + 1), 8));
    u32 used = attrs_off + 8;
    for (const auto& a : keep) {
        used += attribute_record_length(a);
    }
    const u32 name_bytes = static_cast<u32>(name.size() * 2);
    const u32 root_hdr = static_cast<u32>(align_up(0x18 + name_bytes, 8));
    const u32 alloc_hdr = static_cast<u32>(align_up(0x40 + name_bytes, 8)) + 32;
    const u32 bitmap_attr = static_cast<u32>(align_up(0x18 + name_bytes, 8)) + 16;
    // In a listed file, store_file puts the root in the base record or in an extension record, and
    // moves other attributes out to make space. Keep the root at most half a record, so that it
    // fits in any record of the file.
    if (listed) {
        used = rs / 2;
    }
    if (used + root_hdr + 0x30 > rs) {
        return failf(Errc::no_space, "record {} has no space for an index root", number);
    }
    IndexBuildParams p;
    p.header = header;
    p.vcn_per_block = bs >= cs ? bs / cs : bs / 512;
    p.max_root_value_size = rs - used - root_hdr;
    auto built = build_index(p, sorted);
    if (built && built->large) {
        const u32 room = rs - used - root_hdr;
        p.max_root_value_size = room > alloc_hdr + bitmap_attr ? room - alloc_hdr - bitmap_attr : 0x30;
        built = build_index(p, sorted);
    }
    if (!built) {
        return std::unexpected(built.error());
    }
    Attribute root;
    root.type = AttrType::index_root;
    root.name = std::u16string(name);
    root.value = std::move(built->root_value);
    root.instance = inst_root ? *inst_root : take_instance(rec);
    keep.push_back(std::move(root));

    if (!built->blocks.empty()) {
        const u64 bytes = built->blocks.size() * u64{bs};
        const u64 need = div_ceil(bytes, cs);
        RunList runs;
        // The old clusters of a fragmented index can need more runs than a record can hold. Use
        // them only when the runs take at most a quarter of a record.
        auto short_enough = [&](const RunList& r) {
            Attribute trial;
            trial.type = AttrType::index_allocation;
            trial.name = std::u16string(name);
            trial.resident = false;
            trial.runs = r;
            return attribute_record_length(trial) <= rs / 4;
        };
        if (shared_records_.contains(number)) {
            // Another record uses the old clusters too. Do not write to them, and do not free them.
            auto fresh = allocate_clusters(need);
            if (!fresh) {
                return give_up(fresh.error());
            }
            runs = std::move(*fresh);
        } else if (!old_runs.empty() && runlist_clusters(old_runs) >= need &&
                   std::ranges::none_of(old_runs, [](const Run& r) { return r.sparse(); }) &&
                   short_enough(trim_runs(old_runs, need))) {
            runs = trim_runs(old_runs, need);
            u64 have = 0;
            for (const auto& r : old_runs) {
                const u64 take = have >= need ? 0 : std::min(r.length, need - have);
                if (take < r.length) {
                    set_cluster_bits(static_cast<u64>(r.lcn) + take, r.length - take, false);
                }
                have += take;
            }
        } else {
            for (const auto& r : old_runs) {
                if (!r.sparse()) {
                    set_cluster_bits(static_cast<u64>(r.lcn), r.length, false);
                }
            }
            auto fresh = allocate_clusters(need);
            if (!fresh) {
                return give_up(fresh.error());
            }
            runs = std::move(*fresh);
        }
        block_runs = runs;
        Attribute alloc;
        alloc.type = AttrType::index_allocation;
        alloc.name = std::u16string(name);
        alloc.resident = false;
        alloc.runs = runs;
        alloc.lowest_vcn = 0;
        alloc.highest_vcn = need - 1;
        alloc.allocated_size = need * cs;
        alloc.data_size = bytes;
        alloc.initialized_size = bytes;
        alloc.instance = inst_alloc ? *inst_alloc : take_instance(rec);
        keep.push_back(std::move(alloc));

        Attribute bm;
        bm.type = AttrType::bitmap;
        bm.name = std::u16string(name);
        bm.value.assign(align_up(div_ceil(built->blocks.size(), 8), 8), std::byte{0});
        for (std::size_t i = 0; i < built->blocks.size(); ++i) {
            bm.value[i / 8] |= static_cast<std::byte>(1U << (i % 8));
        }
        bm.instance = inst_bitmap ? *inst_bitmap : take_instance(rec);
        keep.push_back(std::move(bm));
    } else if (!shared_records_.contains(number)) {
        for (const auto& r : old_runs) {
            if (!r.sparse()) {
                set_cluster_bits(static_cast<u64>(r.lcn), r.length, false);
            }
        }
    }
    sort_attributes(keep);
    rec.attrs = std::move(keep);
    if (name == u"$I30") {
        rec.flags |= record_flags::directory;
    }
    if (!listed) {
        if (auto s = check_attribute_set(rec); !s) {
            return give_up(s.error());
        }
        if (auto raw = serialize_record(rec, rs); !raw) {
            return give_up(raw.error());
        }
    }
    // In a listed file, store_file can still find that the records do not fit; it then changes
    // nothing. So store the records first, and write the blocks after them.
    if (listed) {
        if (auto s = store_file(file); !s) {
            return give_up(s.error());
        }
    }
    for (std::size_t i = 0; built && i < built->blocks.size(); ++i) {
        if (auto s = write_stream(block_runs, i * u64{bs}, built->blocks[i]); !s) {
            // After store_file, the records point to the new clusters: keep them in use.
            return listed ? s : give_up(s.error());
        }
    }
    return listed ? Status{} : store(rec);
}

Result<NewFile> VolumeWriter::create_file(const NewFileSpec& spec) {
    auto ref = allocate_record();
    if (!ref) {
        return std::unexpected(ref.error());
    }
    const u64 now = spec.timestamp != 0 ? spec.timestamp : filetime_now();
    const u32 cs = vol_->cluster_size();
    MftRecord rec;
    rec.number = ref->record();
    rec.sequence = ref->sequence();
    rec.flags = record_flags::in_use | (spec.directory ? record_flags::directory : 0);
    rec.link_count = 1;

    StandardInformation si;
    si.creation_time = si.modification_time = si.mft_modification_time = si.access_time = now;
    si.file_attributes = spec.file_attributes | (spec.sparse ? file_attr::sparse : 0);
    si.security_id = spec.security_id;
    Attribute sia;
    sia.type = AttrType::standard_information;
    sia.value = si.serialize();
    sia.instance = take_instance(rec);
    rec.attrs.push_back(std::move(sia));

    FileNameAttr fn;
    fn.parent = spec.parent;
    fn.creation_time = fn.modification_time = fn.mft_modification_time = fn.access_time = now;
    fn.name = spec.name;
    fn.name_space = spec.name_space == FileNameSpace::win32_and_dos ? namespace_for(spec.name) : spec.name_space;
    fn.file_attributes = si.file_attributes | (spec.directory ? file_attr::dup_file_name_index_present : 0);

    Attribute data;
    data.type = AttrType::data;
    if (!spec.directory) {
        const u64 size = spec.data.size();
        if (spec.sparse) {
            const u64 clusters = std::max<u64>(1, div_ceil(size, cs));
            data.resident = false;
            data.flags = attr_flags::sparse;
            data.runs = {Run{0, -1, clusters}};
            data.highest_vcn = clusters - 1;
            data.allocated_size = clusters * cs;
            data.data_size = size;
            data.initialized_size = size;
            data.compressed_size = 0;
            data.compression_unit = 4;
        } else if (size <= 512) {
            data.value = spec.data;
        } else {
            const u64 clusters = div_ceil(size, cs);
            auto runs = allocate_clusters(clusters);
            if (!runs) {
                return std::unexpected(runs.error());
            }
            Bytes padded = spec.data;
            padded.resize(clusters * cs);
            if (auto s = write_stream(*runs, 0, padded); !s) {
                return std::unexpected(s.error());
            }
            data.resident = false;
            data.runs = std::move(*runs);
            data.highest_vcn = clusters - 1;
            data.allocated_size = clusters * cs;
            data.data_size = size;
            data.initialized_size = size;
        }
        fn.data_size = size;
        fn.allocated_size = data.resident ? align_up(size, 8) : data.allocated_size;
    }
    Attribute fna;
    fna.type = AttrType::file_name;
    fna.value = fn.serialize();
    fna.resident_flags = 1; // indexed
    fna.instance = take_instance(rec);
    NewFile out{*ref, fna.value};
    rec.attrs.push_back(std::move(fna));
    if (!spec.directory) {
        data.instance = take_instance(rec);
        rec.attrs.push_back(std::move(data));
    }
    if (auto s = store(rec); !s) {
        return std::unexpected(s.error());
    }
    if (spec.directory) {
        IndexRootHeader h;
        h.block_size = vol_->boot().index_block_size;
        h.clusters_per_block = static_cast<u8>(h.block_size >= cs ? h.block_size / cs : h.block_size / 512);
        if (auto s = rebuild_index(rec.number, u"$I30", h, {}); !s) {
            return std::unexpected(s.error());
        }
    }
    return out;
}

Status VolumeWriter::flush() {
    if (mft_bitmap_dirty_) {
        // Write the $BITMAP of the copy of record 0 that the volume uses. It is the bitmap that
        // load_bitmaps() read.
        auto parsed = vol_->mft_record_in_use();
        if (!parsed) {
            return std::unexpected(parsed.error());
        }
        auto mft = Result<MftRecord>(std::move(parsed->record));
        auto view = vol_->attribute(*mft, AttrType::bitmap);
        if (!view) {
            return std::unexpected(view.error());
        }
        if (view->first.resident) {
            // store() writes the whole record at record 0. When the volume uses the mirror copy
            // and a run of $MFT is bad, the runs of the mirror copy can be wrong, and the repair
            // keeps record 0 as it is.
            if (vol_->used_mft_mirror() && !vol_->bad_mft_record_ranges().empty()) {
                return fail(Errc::unsupported,
                            "cannot write the resident $MFT bitmap: the volume uses the $MFTMirr copy of record 0, "
                            "and a run of $MFT does not hold $MFT records");
            }
            auto* a = mft->find(AttrType::bitmap);
            a->value = mft_bitmap_;
            if (auto s = store(*mft); !s) {
                return s;
            }
        } else if (auto s = write_stream(view->runs, 0, mft_bitmap_); !s) {
            return s;
        }
        mft_bitmap_dirty_ = false;
    }
    if (cluster_bitmap_dirty_) {
        auto bm = load(sysfile::bitmap);
        if (!bm) {
            return std::unexpected(bm.error());
        }
        auto view = vol_->attribute(*bm, AttrType::data);
        if (!view) {
            return std::unexpected(view.error());
        }
        if (view->first.resident) {
            bm->find(AttrType::data)->value = cluster_bitmap_;
            if (auto s = store(*bm); !s) {
                return s;
            }
        } else if (auto s = write_stream(view->runs, 0, cluster_bitmap_); !s) {
            return s;
        }
        cluster_bitmap_dirty_ = false;
    }
    return dev_.flush();
}

} // namespace ntfs
