// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/repair.hpp"

#include "ntfs/fixup.hpp"
#include "ntfs/security.hpp"

#include <algorithm>
#include <map>

namespace ntfs {

namespace {

bool needs_repair(const CheckResult& r) {
    return std::ranges::any_of(r.findings, [](const Finding& f) { return f.repairable; }) || r.model.mft_bitmap_wrong ||
           r.model.cluster_bitmap_wrong;
}

u64 repairable_count(const CheckResult& r) {
    return static_cast<u64>(std::ranges::count_if(r.findings, [](const Finding& f) { return f.repairable; }));
}

// The records that share at least one cluster with another record. The records that the
// repair deleted have no extents, so they do not count.
std::set<u64> records_sharing_clusters(const std::vector<FileInfo>& files, u64 clusters) {
    struct Span {
        u64 lcn;
        u64 end;
        u64 record;
    };
    std::vector<Span> spans;
    for (u64 k = 0; k < files.size(); ++k) {
        if (!files[k].usable()) {
            continue;
        }
        for (const auto& e : files[k].extents) {
            if (e.length > 0 && e.lcn < clusters) {
                spans.push_back({e.lcn, e.lcn + std::min(e.length, clusters - e.lcn), k});
            }
        }
    }
    std::ranges::sort(spans, {}, &Span::lcn);
    std::set<u64> out;
    // Keep the span that reaches furthest. Each later span that starts before its end overlaps it.
    const Span* reach = nullptr;
    for (const auto& s : spans) {
        if (reach != nullptr && s.lcn < reach->end) {
            if (s.record != reach->record) {
                out.insert(s.record);
                out.insert(reach->record);
            }
        }
        if (reach == nullptr || s.end > reach->end) {
            reach = &s;
        }
    }
    return out;
}

// Gives a system file that the repair writes in place, and whose clusters file n also uses. Only
// the clusters that the checker counts are compared: it skips a run that goes past the end of
// the volume, and the repair makes such a run sparse.
std::optional<u64> system_file_sharing(const std::vector<FileInfo>& files, u64 n, u64 clusters) {
    auto inside = [&](const Extent& e) { return e.lcn < clusters && e.length <= clusters - e.lcn; };
    for (u64 k : {sysfile::mft, sysfile::mftmirr, sysfile::bitmap, sysfile::boot, sysfile::secure}) {
        if (k == n || k >= files.size() || !files[k].usable()) {
            continue;
        }
        for (const auto& s : files[k].extents) {
            for (const auto& e : files[n].extents) {
                if (inside(s) && inside(e) && s.lcn < e.lcn + e.length && e.lcn < s.lcn + s.length) {
                    return k;
                }
            }
        }
    }
    return std::nullopt;
}

class Repairer {
public:
    Repairer(Device& dev, const RepairOptions& opts, RepairResult& out) : dev_(dev), opts_(opts), out_(out) {}

    Status pass(const CheckResult& state) {
        const auto& m = state.model;
        if (auto s = fix_boot(m); !s) {
            return s;
        }
        auto w = VolumeWriter::open(dev_);
        if (!w) {
            return std::unexpected(w.error());
        }
        writer_ = std::move(*w);
        writer_->reserve_clusters(m.computed_bitmap);
        files_ = m.files;

        for (u64 n : m.records_to_free) {
            if (auto s = attempt(std::format("delete file record segment {}", n), [&] { return free_record(n); }); !s) {
                return s;
            }
        }
        // Separate the cross-linked clusters before any other step writes. Otherwise a step can
        // write the data of one owner into the clusters of the other owner.
        for (u64 n : m.records_cross_linked) {
            if (m.records_to_free.contains(n)) {
                continue;
            }
            if (auto s = attempt(std::format("separate the cross-linked clusters of file {}", n),
                                 [&] { return unshare_clusters(n, m); });
                !s) {
                return s;
            }
        }
        // A record that still shares clusters (because a step above was skipped) keeps them.
        const auto shared = records_sharing_clusters(files_, writer_->volume().cluster_count());
        // The repair writes system files ($Bitmap, $MFT, $MFTMirr, $Secure) in each pass. A write
        // into clusters that a file still shares would destroy the data of that file. Stop.
        for (u64 n : shared) {
            if (n < sysfile::first_user) {
                continue;
            }
            if (auto k = system_file_sharing(files_, n, writer_->volume().cluster_count())) {
                return failf(Errc::unsupported,
                             "file {} still shares clusters with system file {}, and a write to the system file "
                             "would destroy the data of the file",
                             n, *k);
            }
        }
        writer_->keep_runs_of(shared);
        if (m.mftmirr_wrong) {
            if (auto s = attempt("correct $MFTMirr",
                                 [&]() -> Status {
                                     if (shared.contains(sysfile::mft) || shared.contains(sysfile::mftmirr)) {
                                         return fail(Errc::unsupported,
                                                     "$MFT or $MFTMirr shares clusters with another file, so the "
                                                     "repair cannot write the mirror without damage to that file");
                                     }
                                     return fix_mirror();
                                 });
                !s) {
                return s;
            }
        }
        for (u64 n : m.records_to_rewrite) {
            if (m.records_to_free.contains(n)) {
                continue;
            }
            // When the volume uses the mirror copy of record 0, the record at the start of $MFT is
            // the copy that lost. A rewrite would store that copy and its runs.
            if (n == sysfile::mft && writer_->volume().used_mft_mirror()) {
                note("$MFT record 0 was not rewritten: the volume uses its $MFTMirr copy.");
                continue;
            }
            if (auto s =
                    attempt(std::format("rewrite file record segment {}", n), [&] { return rewrite_record(n, state); });
                !s) {
                return s;
            }
        }
        for (u64 n : m.records_bad_security_id) {
            if (auto s = attempt(std::format("correct the security id of file {}", n),
                                 [&] { return fix_security_id(n, m.default_security_id); });
                !s) {
                return s;
            }
        }
        for (u64 n : m.attr_lists_to_rebuild) {
            if (m.records_to_free.contains(n)) {
                continue;
            }
            if (auto s = attempt(std::format("rebuild the attribute list of file {}", n),
                                 [&] { return rebuild_attribute_list(n); });
                !s) {
                return s;
            }
        }
        if (!m.orphans_to_lost_found.empty()) {
            if (auto s = attempt("recover the orphan files", [&] { return recover_orphans(m.orphans_to_lost_found); });
                !s) {
                return s;
            }
        }
        for (u64 n : m.names_bad_namespace) {
            if (m.records_to_free.contains(n)) {
                continue;
            }
            if (auto s = attempt(std::format("correct the namespace of the names of file {}", n),
                                 [&] { return fix_name_namespaces(n); });
                !s) {
                return s;
            }
        }
        std::set<u64> dirs = m.dirs_to_rebuild;
        dirs.insert(extra_dirs_.begin(), extra_dirs_.end());
        if (!dirs.empty()) {
            if (auto s = rebuild_directories(dirs, m.entries_to_keep); !s) {
                return s;
            }
        }
        if (m.reparse_index_wrong) {
            if (auto s = attempt("rebuild the $R index of $Reparse", [&] { return rebuild_reparse_index(); }); !s) {
                return s;
            }
        }
        if (m.security_indexes_wrong) {
            if (auto s = attempt("rebuild the security indexes", [&] { return rebuild_security(m); }); !s) {
                return s;
            }
        }
        if (auto s = writer_->flush(); !s) {
            return s;
        }
        writer_.reset();
        return {};
    }

    // Correct the bitmaps last. They must show the volume after all the other changes.
    Status fix_bitmaps(const CheckResult& state) {
        const auto& m = state.model;
        if (!m.mft_bitmap_wrong && !m.cluster_bitmap_wrong) {
            return {};
        }
        auto w = VolumeWriter::open(dev_);
        if (!w) {
            return std::unexpected(w.error());
        }
        if (m.cluster_bitmap_wrong) {
            (*w)->replace_cluster_bitmap(m.computed_bitmap);
            log("Corrected the volume bitmap ($Bitmap).");
        }
        if (m.mft_bitmap_wrong) {
            for (u64 n = 0; n < m.files.size(); ++n) {
                if (n < 16) {
                    (*w)->set_mft_bit(n, true);
                } else if (m.files[n].state == RecordState::unreadable) {
                    continue; // keep the bit of a record that cannot be read
                } else if (n >= sysfile::first_normal || m.files[n].usable()) {
                    (*w)->set_mft_bit(n, m.files[n].usable());
                }
            }
            log("Corrected the $MFT bitmap.");
        }
        return (*w)->flush();
    }

    Status set_dirty(bool dirty) {
        auto w = VolumeWriter::open(dev_);
        if (!w) {
            return std::unexpected(w.error());
        }
        auto rec = (*w)->load(sysfile::volume);
        if (!rec) {
            return std::unexpected(rec.error());
        }
        auto* vi = rec->find(AttrType::volume_information);
        if (vi == nullptr) {
            return fail(Errc::corrupt, "$Volume has no $VOLUME_INFORMATION");
        }
        auto info = VolumeInformation::parse(vi->value);
        if (!info) {
            return std::unexpected(info.error());
        }
        const u16 before = info->flags;
        info->flags = dirty ? static_cast<u16>(info->flags | volume_flags::dirty)
                            : static_cast<u16>(info->flags & ~volume_flags::dirty);
        if (info->flags == before) {
            return {};
        }
        vi->value = info->serialize();
        log(dirty ? "Marked the volume dirty, so that Windows checks it at the next start."
                  : "Cleared the dirty flag of the volume.");
        return (*w)->store(*rec);
    }

private:
    // A step that attempt() runs keeps its log lines until it completes. A skipped step did
    // not change the volume, so its lines are not given.
    void log(std::string s) {
        if (held_ != nullptr) {
            held_->push_back(std::move(s));
            return;
        }
        if (opts_.on_action) {
            opts_.on_action(s);
        }
        out_.actions.push_back(std::move(s));
    }

    // Gives a line that says what the repair did not do. Each pass can give the same line, so give
    // it once.
    void note(std::string s) {
        if (std::ranges::find(out_.notes, s) != out_.notes.end()) {
            return;
        }
        if (opts_.on_action) {
            opts_.on_action(s);
        }
        out_.notes.push_back(std::move(s));
    }

    Status fix_boot(const VolumeModel& m) {
        if (!m.boot_primary_wrong && !m.boot_backup_wrong) {
            return {};
        }
        auto sectors = read_boot_sectors(dev_);
        if (!sectors) {
            return std::unexpected(sectors.error());
        }
        if (m.boot_primary_wrong) {
            log("Restored the primary boot sector from the backup boot sector.");
            return dev_.write(0, sectors->backup);
        }
        auto bs = parse_boot_sector(sectors->primary);
        if (!bs) {
            return std::unexpected(bs.error());
        }
        // Write the backup only where it was read. A primary that names another place can have a
        // wrong volume size, and that place can be inside the volume.
        const u64 off = bs->total_sectors * bs->bytes_per_sector;
        if (off != sectors->backup_offset || off + BootSector::size > dev_.size()) {
            log("The primary boot sector names a backup place where no backup was found; the backup was not "
                "written.");
            return {};
        }
        log("Replaced the backup boot sector with a copy of the primary boot sector.");
        return dev_.write(off, sectors->primary);
    }

public:
    // True when $LogFile shares clusters with a file that the repair keeps. The repair separates
    // the clusters first, then it can reset $LogFile.
    Result<bool> logfile_shared(const VolumeModel& m) {
        auto vol = Volume::open(dev_);
        if (!vol) {
            return std::unexpected(vol.error());
        }
        std::vector<FileInfo> kept = m.files;
        for (u64 n : m.records_to_free) {
            if (n < kept.size()) {
                kept[n] = FileInfo{};
            }
        }
        return records_sharing_clusters(kept, (*vol)->cluster_count()).contains(sysfile::logfile);
    }

    Status reset_logfile(const VolumeModel& m) {
        auto vol = Volume::open(dev_);
        if (!vol) {
            return std::unexpected(vol.error());
        }
        if (auto shared = logfile_shared(m); !shared) {
            return std::unexpected(shared.error());
        } else if (*shared) {
            return fail(Errc::unsupported, "$LogFile shares clusters with another file, so --discard-log cannot "
                                           "reset it without damage to that file");
        }
        auto rec = (*vol)->read_record(sysfile::logfile);
        if (!rec) {
            return std::unexpected(rec.error());
        }
        const auto* d = rec->record.find(AttrType::data);
        if (d == nullptr || d->resident) {
            return fail(Errc::corrupt, "$LogFile has no non-resident $DATA");
        }
        const u64 cs = (*vol)->cluster_size();
        const Bytes chunk(cs, std::byte{0xFF});
        // Check all runs before the first write, so that a bad run causes no write at all.
        std::vector<u64> starts;
        for (const auto& r : d->runs) {
            if (r.sparse()) {
                continue;
            }
            auto at = (*vol)->map_run(r, r.vcn, 0);
            if (!at) {
                return failf(Errc::corrupt, "$LogFile was not reset: {}", at.error().message);
            }
            starts.push_back(at->device_offset);
        }
        std::size_t i = 0;
        for (const auto& r : d->runs) {
            if (r.sparse()) {
                continue;
            }
            for (u64 c = 0; c < r.length; ++c) {
                if (auto s = dev_.write(starts[i] + c * cs, chunk); !s) {
                    return s;
                }
            }
            ++i;
        }
        log("Discarded the transactions in $LogFile that Windows did not apply (--discard-log).");
        return {};
    }

private:
    // Windows keeps only records 0 to 3 of the mirror current. For each record, keep the copy
    // that passes the fixups and parses, and prefer the $MFT copy when both are good.
    Status fix_mirror() {
        auto& vol = writer_->volume();
        auto rec = vol.read_record(sysfile::mftmirr);
        if (!rec) {
            return std::unexpected(rec.error());
        }
        const auto* d = rec->record.find(AttrType::data);
        if (d == nullptr || d->resident) {
            return fail(Errc::corrupt, "$MFTMirr has no non-resident $DATA");
        }
        const u32 rs = vol.record_size();
        const u64 count = std::min<u64>(mirror_records, d->data_size / rs);
        const u64 clusters = vol.cluster_count();
        const bool bad_mft_runs = !vol.bad_mft_record_ranges().empty();
        auto good = [&](const Bytes& raw, u64 i) {
            Bytes copy = raw;
            if (!apply_fixups(copy)) {
                return false;
            }
            auto p = parse_record(copy, i, clusters);
            return p && p->record.in_use() && p->record.attrs_complete;
        };
        for (u64 i = 0; i < count; ++i) {
            auto primary = vol.read_record_raw(i);
            auto mirror = vol.read_runs(d->runs, i * rs, rs);
            // When the runs of record 0 map fewer records than the runs of the mirror copy, the
            // volume uses the mirror copy. Then the mirror copy is the better copy of record 0.
            const bool p_ok = primary && good(*primary, i) && !(i == sysfile::mft && vol.used_mft_mirror());
            if (i == sysfile::mft && vol.mft_copies_disagree()) {
                log("The two copies of $MFT record 0 have different runs, and neither copy is better; neither copy "
                    "was written.");
                continue;
            }
            // When a run of $MFT holds no $MFT records, the runs of the copy in use are wrong too.
            // The other copy can hold the right runs, so keep it.
            if (i == sysfile::mft && bad_mft_runs) {
                log("A run of $MFT does not hold $MFT records, so neither copy of $MFT record 0 was written.");
                continue;
            }
            const bool m_ok = mirror && good(*mirror, i);
            if (p_ok) {
                if (auto s = writer_->write_stream(d->runs, i * rs, *primary); !s) {
                    return s;
                }
                log(std::format("Copied $MFT record {} to $MFTMirr.", i));
            } else if (m_ok) {
                if (auto s = writer_->write_stream(vol.mft_runs(), i * rs, *mirror); !s) {
                    return s;
                }
                log(std::format("Restored $MFT record {} from $MFTMirr.", i));
            } else {
                log(std::format("Both copies of $MFT record {} are corrupt; neither copy was written.", i));
            }
        }
        return {};
    }

    // Stores rec. When rec is part of a file with an $ATTRIBUTE_LIST, write all the records of the
    // file with store_file, so that the list follows a change to the attributes of rec.
    Status store_record(const MftRecord& rec) {
        if (rec.is_base() && rec.find(AttrType::attribute_list) == nullptr) {
            return writer_->store(rec);
        }
        const u64 b = rec.is_base() ? rec.number : rec.base.record();
        if (b >= files_.size() || !files_[b].usable()) {
            return writer_->store(rec);
        }
        auto file = writer_->load_file(b, files_[b].extensions);
        if (!file) {
            return std::unexpected(file.error());
        }
        if (rec.number == b) {
            file->base = rec;
        } else if (auto it = std::ranges::find(file->extensions, rec.number, &MftRecord::number);
                   it != file->extensions.end()) {
            *it = rec;
        } else {
            file->extensions.push_back(rec);
        }
        if (auto s = writer_->store_file(*file); !s) {
            return s;
        }
        refresh_file(b, *file);
        return {};
    }

    Status rewrite_record(u64 n, const CheckResult& state) {
        auto raw = writer_->volume().read_record_raw(n);
        if (!raw) {
            return std::unexpected(raw.error());
        }
        if (auto s = apply_fixups(*raw); !s) {
            return s;
        }
        auto parsed = parse_record(*raw, n, writer_->volume().cluster_count());
        if (!parsed) {
            return std::unexpected(parsed.error());
        }
        auto rec = std::move(parsed->record);
        std::set<u32> bad_offsets;
        std::set<u32> size_offsets;
        for (const auto& f : parsed->findings) {
            switch (f.code) {
            case Code::attr_unknown_type: bad_offsets.insert(static_cast<u32>(f.arg0)); break;
            case Code::attr_runlist_invalid:
            case Code::attr_runlist_out_of_volume:
            case Code::attr_sizes_invalid: size_offsets.insert(static_cast<u32>(f.arg0)); break;
            default: break;
            }
        }
        const u64 clusters = writer_->volume().cluster_count();
        const u64 cs = writer_->volume().cluster_size();
        // Count the loss here, and add it to the result only when the store succeeds.
        DataLoss loss;
        // Read the list before the loop below moves the attributes out of rec.
        const auto pieces = later_pieces(rec);
        std::map<std::pair<AttrType, std::u16string>, Attribute> firsts;
        for (const auto& a : rec.attrs) {
            if (!a.resident && a.lowest_vcn > 0) {
                if (auto f = first_piece(rec, a)) {
                    firsts.emplace(std::pair{a.type, a.name}, std::move(*f));
                }
            }
        }
        bool made_sparse = false;
        std::vector<PieceRef> sparse_pieces;
        std::vector<Attribute> keep;
        for (auto& a : rec.attrs) {
            bool drop = bad_offsets.contains(a.offset_in_record);
            if (!drop && size_offsets.contains(a.offset_in_record) && !a.resident) {
                // When the attribute goes, nothing in it was zeroed: count only the deletion.
                const DataLoss kept = loss;
                drop = !fix_attribute_header(pieces, a, n, clusters, cs, loss, made_sparse, sparse_pieces);
                if (drop) {
                    loss = kept;
                }
            }
            if (!drop && a.type == AttrType::standard_information) {
                drop = !a.resident || !StandardInformation::parse(a.value);
            }
            // The check accepts a compression unit of 0 or 4 (16 clusters), and 4 for a compressed
            // attribute. A later piece takes the flags and the unit of the first piece, which tells
            // whether the attribute is compressed. Else write 4 for a compressed attribute and 0 for
            // any other.
            if (!drop && !a.resident) {
                const bool compressed = (a.flags & attr_flags::compression_mask) != 0;
                if ((a.compression_unit != 0 && a.compression_unit != 4) || (compressed && a.compression_unit == 0)) {
                    const u16 old_flags = a.flags;
                    const u8 old_unit = a.compression_unit;
                    if (auto first = firsts.find({a.type, a.name}); first != firsts.end() && a.lowest_vcn > 0) {
                        constexpr u16 mask = attr_flags::compression_mask | attr_flags::sparse;
                        a.flags = static_cast<u16>((a.flags & ~mask) | (first->second.flags & mask));
                        a.compression_unit = first->second.compression_unit;
                    } else {
                        a.compression_unit = compressed ? 4 : 0;
                    }
                    log(std::format("Corrected the compression flags ({:#x} to {:#x}) and unit ({} to {}) of the {} "
                                    "attribute from VCN {} in file record segment {}.",
                                    old_flags, a.flags, old_unit, a.compression_unit, attr_type_name(a.type),
                                    a.lowest_vcn, n));
                }
            }
            if (!drop && a.type == AttrType::file_name) {
                drop = !a.resident || !FileNameAttr::parse(a.value);
            }
            if (drop) {
                log(std::format("Deleting corrupt attribute record ({:#x}, \"{}\") from file record segment {}.",
                                static_cast<u32>(a.type), to_utf8(a.name), n));
                // The blocks of a directory index hold only names that the files also hold, so the
                // index is rebuilt from those names. A name that the rebuild cannot give back (for
                // example of a record that reads as zeros) is in DataLoss::names_lost.
                if (a.type == AttrType::index_allocation && a.name == u"$I30" &&
                    !bad_offsets.contains(a.offset_in_record)) {
                    extra_dirs_.insert(n);
                    continue;
                }
                ++loss.attributes_deleted;
                continue;
            }
            keep.push_back(std::move(a));
        }
        if (!rec.attrs_complete) {
            ++loss.attribute_tails_cut;
            log(std::format("Deleted the corrupt end of the attribute list in file record segment {}.", n));
        }
        std::ranges::stable_sort(keep, [](const Attribute& a, const Attribute& b) {
            return a.type != b.type ? a.type < b.type : a.name < b.name;
        });
        // Give each attribute a different instance tag below next_instance.
        std::set<u16> used;
        bool renumber = false;
        for (const auto& a : keep) {
            renumber = renumber || !used.insert(a.instance).second;
        }
        u16 next = 0;
        if (renumber) {
            for (auto& a : keep) {
                a.instance = next++;
            }
            log(std::format("Cleaning up instance tags for file {:#x}.", n));
        } else {
            for (const auto& a : keep) {
                next = std::max<u16>(next, static_cast<u16>(a.instance + 1));
            }
        }
        if (rec.next_instance < next) {
            log(std::format("Corrected the next instance tag of file {:#x}.", n));
        }
        rec.next_instance = std::max(rec.next_instance, next);
        rec.attrs = std::move(keep);
        // The file attributes in $STANDARD_INFORMATION also say that the file is sparse.
        if (made_sparse) {
            if (auto* sa = rec.find(AttrType::standard_information); sa != nullptr && sa->resident) {
                if (auto si = StandardInformation::parse(sa->value); si) {
                    si->file_attributes |= file_attr::sparse;
                    sa->value = si->serialize();
                }
            }
        }

        if (std::ranges::none_of(rec.attrs,
                                 [](const Attribute& a) { return a.type == AttrType::standard_information; }) &&
            rec.is_base()) {
            // $FILE_NAME holds a copy of the times and the file attributes. Use it, and the flags of
            // $DATA, so that the file keeps its hidden, system, sparse and compressed state.
            StandardInformation si;
            si.creation_time = si.modification_time = si.mft_modification_time = si.access_time = filetime_now();
            u32 attrs = 0;
            for (const auto& a : rec.attrs) {
                if (a.type == AttrType::file_name) {
                    if (auto fn = FileNameAttr::parse(a.value); fn) {
                        si.creation_time = fn->creation_time;
                        si.modification_time = fn->modification_time;
                        si.mft_modification_time = fn->mft_modification_time;
                        si.access_time = fn->access_time;
                        attrs = fn->file_attributes & ~(file_attr::dup_file_name_index_present |
                                                        file_attr::dup_view_index_present | file_attr::directory);
                        break;
                    }
                }
            }
            if (const auto* d = rec.find(AttrType::data); d != nullptr) {
                attrs |= (d->flags & attr_flags::sparse) != 0 ? file_attr::sparse : 0;
                attrs |= (d->flags & attr_flags::compressed) != 0 ? file_attr::compressed : 0;
                attrs |= (d->flags & attr_flags::encrypted) != 0 ? file_attr::encrypted : 0;
            }
            si.file_attributes = attrs != 0 ? attrs : file_attr::archive;
            si.security_id = state.model.default_security_id;
            Attribute a;
            a.type = AttrType::standard_information;
            a.value = si.serialize();
            a.instance = rec.next_instance++;
            rec.attrs.insert(rec.attrs.begin(), std::move(a));
            log(std::format("Inserted a new $STANDARD_INFORMATION attribute in file {:#x}.", n));
        }
        const bool has_root = rec.find(AttrType::index_root, u"$I30") != nullptr;
        if (has_root && !rec.is_directory()) {
            rec.flags |= record_flags::directory;
            log(std::format("Marked file {:#x} as a directory (it has a $I30 index).", n));
        } else if (!has_root && rec.is_directory()) {
            rec.flags &= static_cast<u16>(~record_flags::directory);
            log(std::format("Cleared the directory flag of file {:#x} (it has no $I30 index).", n));
        }
        // Count the names in the extension records too. The checker merged them into files_. A DOS
        // name counts, as Windows counts it.
        const auto links = static_cast<u16>(file_info(n).names.size());
        if (rec.is_base() && links > 0 && rec.link_count != links) {
            log(std::format("Corrected the link count of file {:#x} from {} to {}.", n, rec.link_count, links));
            rec.link_count = links;
        }
        if (rec.has_stored_number && rec.stored_number != static_cast<u32>(n)) {
            log(std::format("Corrected the record number stored in file record segment {}.", n));
        }
        // Each later piece of an attribute that became sparse also gets the sparse flag. Prepare
        // and serialize those records before the first store, so that all pieces change or none.
        std::vector<MftRecord> later;
        for (const auto& pr : sparse_pieces) {
            auto ext = writer_->load(pr.segment.record());
            if (!ext) {
                return std::unexpected(ext.error());
            }
            for (auto& a : ext->attrs) {
                if (a.type == pr.type && a.name == pr.name && a.lowest_vcn > 0) {
                    a.flags |= attr_flags::sparse;
                }
            }
            if (auto trial = serialize_record(*ext, writer_->volume().record_size()); !trial) {
                return failf(Errc::corrupt, "cannot set the sparse flag in file record segment {}: {}",
                             pr.segment.record(), trial.error().message);
            }
            later.push_back(std::move(*ext));
        }
        // Count the loss before the first store, so that the gate sees it also when a later
        // store fails. A failed store stops the repair (see pass()).
        out_.data_loss += loss;
        if (auto s = store_record(rec); !s) {
            return s;
        }
        for (auto& ext : later) {
            if (auto s = writer_->store(ext); !s) {
                return failf(Errc::io, "cannot set the sparse flag in file record segment {}: {}", ext.number,
                             s.error().message);
            }
        }
        refresh(n, rec);
        return {};
    }

    // The attributes that have a later piece (lowest_vcn > 0) in the attribute list of rec.
    // When the list cannot be read, unknown is true: then each attribute can have more pieces.
    struct LaterPieces {
        struct Info {
            u64 first_vcn = ~u64{0};      // the lowest VCN of the later pieces
            std::optional<u64> used;      // the clusters in use in the later pieces
            std::vector<FileRef> records; // the records that hold the later pieces
            bool agrees = true;           // each later piece starts at the VCN that the list gives
        };
        bool unknown = false;
        std::map<std::pair<AttrType, std::u16string>, Info> attrs;
        [[nodiscard]] bool has(const Attribute& a) const { return unknown || attrs.contains({a.type, a.name}); }
        // The later pieces of the attribute, when the list and the pieces agree. When they do not,
        // the start of the next piece is not known.
        [[nodiscard]] const Info* find(const Attribute& a) const {
            const auto it = attrs.find({a.type, a.name});
            return it == attrs.end() || !it->second.agrees ? nullptr : &it->second;
        }
    };
    // The first piece (lowest VCN 0) of the attribute that a is a later piece of, from the base
    // record of rec. None when it cannot be read.
    std::optional<Attribute> first_piece(const MftRecord& rec, const Attribute& a) {
        auto base = rec.is_base() ? Result<MftRecord>(rec) : writer_->load(rec.base.record());
        if (!base) {
            return std::nullopt;
        }
        auto view = writer_->volume().attribute(*base, a.type, a.name);
        if (!view || view->first.lowest_vcn != 0 || view->first.resident) {
            return std::nullopt;
        }
        return view->first;
    }

    // Makes the $ATTRIBUTE_LIST of file n again from the attributes that its records hold, as
    // chkdsk does. An attribute that the list did not name becomes listed; an entry for an
    // attribute that no record holds goes away. When two attributes have the same type, name and
    // first VCN (a file can have only one), the one that the old list named stays.
    Status rebuild_attribute_list(u64 n) {
        auto file = writer_->load_file(n, files_[n].extensions);
        if (!file) {
            return std::unexpected(file.error());
        }
        std::set<std::tuple<u64, AttrType, std::u16string, u16>> listed;
        if (auto bytes = writer_->volume().read_attribute(file->base, AttrType::attribute_list, {}, 1ULL << 20);
            bytes) {
            if (auto list = parse_attribute_list(*bytes); list) {
                for (const auto& e : *list) {
                    listed.emplace(e.ref.record(), e.type, e.name, e.instance);
                }
            }
        }
        std::set<std::tuple<AttrType, std::u16string, u64>> seen;
        u64 dropped = 0;
        auto pass = [&](MftRecord& r, bool want_listed) {
            std::erase_if(r.attrs, [&](const Attribute& a) {
                if (a.type == AttrType::attribute_list || a.type == AttrType::file_name) {
                    return false; // a file can have many names
                }
                const bool is_listed = listed.contains({r.number, a.type, a.name, a.instance});
                if (is_listed != want_listed) {
                    return false;
                }
                if (seen.emplace(a.type, a.name, a.resident ? 0 : a.lowest_vcn).second) {
                    return false;
                }
                log(std::format("Deleting the {} attribute (instance {}) of file record segment {}: the file has "
                                "this attribute already.",
                                attr_type_name(a.type), a.instance, r.number));
                ++dropped;
                return true;
            });
        };
        for (bool want : {true, false}) {
            pass(file->base, want);
            for (auto& e : file->extensions) {
                pass(e, want);
            }
        }
        if (auto s = writer_->store_file(*file); !s) {
            return s;
        }
        out_.data_loss.attributes_deleted += dropped;
        refresh_file(n, *file);
        log(std::format("Rebuilt the attribute list of file {:#x} from the attributes of its {} records.", n,
                        file->extensions.size() + 1));
        return {};
    }

    LaterPieces later_pieces(const MftRecord& rec) {
        LaterPieces p;
        const auto* al = rec.find(AttrType::attribute_list);
        if (al == nullptr) {
            return p;
        }
        auto bytes = al->resident ? Result<Bytes>(al->value)
                                  : writer_->volume().read_attribute(rec, AttrType::attribute_list, u"");
        auto list =
            bytes ? parse_attribute_list(*bytes) : Result<std::vector<AttrListEntry>>(std::unexpected(bytes.error()));
        if (!list) {
            p.unknown = true;
            return p;
        }
        for (const auto& e : *list) {
            if (e.lowest_vcn > 0) {
                auto& info = p.attrs[{e.type, e.name}];
                info.first_vcn = std::min(info.first_vcn, e.lowest_vcn);
                info.records.push_back(e.ref);
                // The reader joins the pieces by the lowest VCN in each piece. It must be the VCN
                // that the list gives.
                auto seg = e.ref.record() == rec.number ? Result<MftRecord>(rec) : writer_->load(e.ref.record());
                const bool same = seg && std::ranges::any_of(seg->attrs, [&](const Attribute& a) {
                                      return a.type == e.type && a.name == e.name && a.instance == e.instance &&
                                             !a.resident && a.lowest_vcn == e.lowest_vcn;
                                  });
                info.agrees = info.agrees && same;
            }
        }
        // The clusters in use in the later pieces. A hole in the first piece changes the
        // compressed size of the whole attribute, so the repair needs this sum.
        for (auto& [key, info] : p.attrs) {
            if (auto view = writer_->volume().attribute(rec, key.first, key.second); view) {
                u64 used = 0;
                for (const auto& r : view->runs) {
                    used += !r.sparse() && r.vcn >= info.first_vcn ? r.length : 0;
                }
                info.used = used;
            }
        }
        return p;
    }

    // Corrects the header of a non-resident attribute, as chkdsk does, instead of deleting it.
    // A run outside the volume becomes a sparse run: those clusters are lost, the rest stays.
    // Gives false when the runs cannot be used at all.
    struct PieceRef {
        FileRef segment;
        AttrType type;
        std::u16string name;
    };
    bool fix_attribute_header(const LaterPieces& pieces, Attribute& a, u64 n, u64 clusters, u64 cs, DataLoss& loss,
                              bool& made_sparse, std::vector<PieceRef>& sparse_pieces) {
        if (a.lowest_vcn != 0) {
            return false;
        }
        // Later pieces exist, but the attribute list does not agree with them. A change to this
        // piece needs the start and the sizes of the next pieces, so leave it as it is. The repair
        // makes the list again, and the next pass corrects the piece.
        if (pieces.has(a) && pieces.find(a) == nullptr) {
            log(std::format("Did not correct attribute {:#x} of file {} in this pass: its attribute list does not "
                            "agree with its later pieces.",
                            static_cast<u32>(a.type), n));
            return true;
        }
        auto outside = [&](const Run& r) {
            return !r.sparse() &&
                   (r.lcn < 0 || static_cast<u64>(r.lcn) >= clusters || r.length > clusters - static_cast<u64>(r.lcn));
        };
        // A first piece that goes on in other records (by a list that can be read). The next piece
        // starts after highest_vcn, so highest_vcn must stay.
        const auto* next = pieces.find(a);
        const bool goes_on = next != nullptr;
        // The next piece starts at the lowest VCN that the attribute list gives, so the first piece
        // ends before it. A highest_vcn that is too high would overlap the next piece.
        if (goes_on && next->first_vcn != ~u64{0} && next->first_vcn > 0 && a.highest_vcn != next->first_vcn - 1) {
            a.highest_vcn = next->first_vcn - 1;
            log(std::format("Set the last VCN of attribute {:#x} of file {} to {}, before its next piece.",
                            static_cast<u32>(a.type), n, a.highest_vcn));
        }
        if (goes_on) {
            // Runs after highest_vcn overlap the next piece. The reader does not use them, so a cut
            // loses nothing.
            RunList cut;
            bool changed = false;
            for (const auto& r : a.runs) {
                if (r.vcn > a.highest_vcn) {
                    changed = true;
                    break;
                }
                Run c = r;
                const u64 room = a.highest_vcn - r.vcn;
                c.length = room < r.length ? room + 1 : r.length;
                changed = changed || c.length != r.length;
                cut.push_back(c);
            }
            if (changed) {
                a.runs = std::move(cut);
                log(std::format("Cut the runs of attribute {:#x} of file {} after VCN {}, where its next piece starts.",
                                static_cast<u32>(a.type), n, a.highest_vcn));
            }
        }
        // Runs that end before highest_vcn leave a gap before the next piece. No run maps it.
        const u64 mapped = runlist_clusters(a.runs);
        const u64 gap = goes_on && a.highest_vcn != std::numeric_limits<u64>::max() && mapped < a.highest_vcn + 1
                            ? a.highest_vcn + 1 - mapped
                            : 0;
        // In a compressed attribute, a new hole inside a compression unit reads as compressed
        // data, not as zeros. So such an attribute cannot get a hole. Only $DATA of a user file can
        // be sparse: a sparse index or bitmap is not valid.
        const bool hole_ok =
            (a.flags & attr_flags::compression_mask) == 0 && a.type == AttrType::data && n >= sysfile::first_user;
        if (!hole_ok && (gap > 0 || std::ranges::any_of(a.runs, outside))) {
            return false;
        }
        u64 lost = 0;
        for (auto& r : a.runs) {
            if (!r.sparse() &&
                (r.lcn < 0 || static_cast<u64>(r.lcn) >= clusters || r.length > clusters - static_cast<u64>(r.lcn))) {
                lost += r.length;
                r.lcn = -1;
                ++loss.ranges_zeroed;
            }
        }
        if (lost > 0) {
            log(std::format("Replaced {} clusters outside the volume with a sparse range in file {}.", lost, n));
        }
        if (gap > 0) {
            a.runs.push_back(Run{mapped, -1, gap});
            ++loss.ranges_zeroed;
            log(std::format("Filled VCN {} to {} of attribute {:#x} of file {} with a sparse range: no run maps them.",
                            mapped, a.highest_vcn, static_cast<u32>(a.type), n));
        }
        if (lost + gap > 0) {
            // A hole needs the sparse flag. Then the header also holds the size of the clusters in use,
            // of all pieces. The later pieces get the sparse flag after the store.
            a.flags |= attr_flags::sparse;
            u64 used = 0;
            for (const auto& r : a.runs) {
                used += r.sparse() ? 0 : r.length;
            }
            if (const auto* info = pieces.find(a); info != nullptr) {
                if (!info->used) {
                    return false; // the later pieces cannot be read, so the size is not known
                }
                used += *info->used;
                for (const FileRef& seg : info->records) {
                    sparse_pieces.push_back({seg, a.type, a.name});
                }
            } else if (pieces.has(a)) {
                // Later pieces exist, but the attribute list does not agree with them. Their sizes
                // are not known, and they cannot get the sparse flag.
                return false;
            }
            a.compressed_size = used * cs;
            made_sparse = made_sparse || (a.type == AttrType::data && a.name.empty());
        }
        const u64 vcns = runlist_clusters(a.runs);
        if ((vcns == 0 && a.data_size > 0) || vcns > std::numeric_limits<u64>::max() / cs) {
            return false;
        }
        // When the attribute list cannot be read, the pieces are not known. The reader then uses all
        // runs of the record, so highest_vcn follows the runs.
        if (!goes_on && vcns > 0 && a.highest_vcn + 1 != vcns) {
            a.highest_vcn = vcns - 1;
            log(std::format("Corrected the last VCN of attribute {:#x} of file {}.", static_cast<u32>(a.type), n));
        }
        // The sizes of a first piece that goes on in other records are the sizes of all pieces.
        // The runs of this piece cannot correct them, so only the initialized size changes.
        if (pieces.has(a)) {
            if (a.initialized_size > a.data_size) {
                a.initialized_size = a.data_size;
                log(std::format("Corrected the initialized size of attribute {:#x} of file {}.",
                                static_cast<u32>(a.type), n));
            }
            return true;
        }
        const u64 allocated = vcns * cs;
        if (a.allocated_size != allocated || a.data_size > allocated || a.initialized_size > a.data_size) {
            if (a.data_size > allocated) {
                ++loss.sizes_cut;
                log(std::format("Cut attribute {:#x} of file {} from {} to {} bytes: its runs end there.",
                                static_cast<u32>(a.type), n, a.data_size, allocated));
            }
            a.allocated_size = allocated;
            a.data_size = std::min(a.data_size, allocated);
            a.initialized_size = std::min(a.initialized_size, a.data_size);
            log(std::format("Corrected the sizes of attribute {:#x} of file {}.", static_cast<u32>(a.type), n));
        }
        return true;
    }

    // Runs one step of a pass. A step that fails after it changed something stops the repair: the
    // repair works on an overlay, so nothing of a stopped repair reaches the volume. A step that
    // fails before it changes anything (for example a layout that the writer does not support) is
    // skipped, and the other steps go on. A later pass can try the step again. If the problem
    // stays, the check after the repair reports it.
    template <typename F>
    Status attempt(std::string_view what, F&& step) {
        const u64 changes = writer_->changes();
        const DataLoss loss = out_.data_loss;
        std::vector<std::string> lines;
        std::vector<std::string>* outer = std::exchange(held_, &lines);
        auto s = step();
        held_ = outer;
        const bool skip = !s && writer_->changes() == changes;
        if (!skip) {
            for (auto& l : lines) {
                log(std::move(l));
            }
        }
        if (s) {
            return s;
        }
        if (!skip) {
            return failf(s.error().code, "cannot {}: {}", what, s.error().message);
        }
        out_.data_loss = loss;
        log(std::format("Did not {} in this pass: {}.", what, s.error().message));
        return {};
    }

    Status free_record(u64 n) {
        if (auto s = writer_->free_record(n); !s) {
            return s;
        }
        files_[n] = FileInfo{};
        out_.records_deleted.insert(n);
        log(std::format("Deleted corrupt file record segment {}.", n));
        return {};
    }

    // The writer can grow the $MFT, so a new record can be past the end of files_.
    FileInfo& file_info(u64 n) {
        if (n >= files_.size()) {
            files_.resize(n + 1);
        }
        return files_[n];
    }

    // Like refresh, for all the records of a file: store_file can move a name to another record.
    void refresh_file(u64 n, const FileRecords& file) {
        auto& f = file_info(n);
        f.names.clear();
        refresh(n, file.base);
        f.extensions.clear();
        for (const auto& e : file.extensions) {
            f.extensions.push_back(e.number);
            for (const auto& a : e.attrs) {
                if (a.type == AttrType::file_name) {
                    if (auto fn = FileNameAttr::parse(a.value); fn) {
                        f.names.push_back({fn->parent, fn->name_space, fn->name, a.value, e.number});
                    }
                }
            }
        }
    }

    void refresh(u64 n, const MftRecord& rec) {
        auto& f = file_info(n);
        // Keep the names that are in extension records. Only the names of rec change.
        std::erase_if(f.names, [&](const NameLink& nl) { return nl.in_record == n; });
        f.sequence = rec.sequence;
        f.flags = rec.flags;
        f.has_i30_root = rec.find(AttrType::index_root, u"$I30") != nullptr;
        for (const auto& a : rec.attrs) {
            if (a.type == AttrType::file_name) {
                if (auto fn = FileNameAttr::parse(a.value); fn) {
                    f.names.push_back({fn->parent, fn->name_space, fn->name, a.value, n});
                }
            }
        }
    }

    // Gives record n its own copy of every run that shares a cluster with another record. The
    // other record keeps the clusters, and both files keep the same data.
    Status unshare_clusters(u64 n, const VolumeModel& m) {
        const u64 clusters = writer_->volume().cluster_count();
        std::vector<u64> others(div_ceil(clusters, 64), 0);
        for (u64 k = 0; k < m.files.size(); ++k) {
            if (k == n || !m.files[k].usable() || m.records_to_free.contains(k)) {
                continue;
            }
            for (const auto& e : m.files[k].extents) {
                for (u64 c = e.lcn; c < e.lcn + e.length && c < clusters; ++c) {
                    others[c / 64] |= u64{1} << (c % 64);
                }
            }
        }
        // A run that is not fully inside the volume is never copied: its source is not known.
        auto inside = [&](const Run& r) { return writer_->volume().map_run(r, r.vcn, 0).has_value(); };
        auto shared = [&](const Run& r) {
            for (u64 c = static_cast<u64>(r.lcn); c < static_cast<u64>(r.lcn) + r.length && c < clusters; ++c) {
                if ((others[c / 64] >> (c % 64)) & 1U) {
                    return true;
                }
            }
            return false;
        };
        auto rec = writer_->load(n);
        if (!rec) {
            return std::unexpected(rec.error());
        }
        const u64 cs = writer_->volume().cluster_size();
        Device& dev = writer_->volume().device();
        // 1. Every shared cluster must be readable. A read error here changes nothing.
        for (const auto& a : rec->attrs) {
            for (const auto& r : a.resident ? RunList{} : a.runs) {
                if (r.sparse() || !inside(r) || !shared(r)) {
                    continue;
                }
                for (u64 i = 0; i < r.length; ++i) {
                    if (auto data = dev.read_bytes((static_cast<u64>(r.lcn) + i) * cs, cs); !data) {
                        return std::unexpected(data.error());
                    }
                }
            }
        }
        // 2. Allocate the new clusters, and make the new runs. On a failure from here to the
        // store, free the new clusters again, so that the step changed nothing and the repair
        // can skip it.
        const auto mark = writer_->cluster_mark();
        RunList taken;
        auto give_back = [&](Error e) -> Status {
            writer_->release_clusters(mark, taken);
            return std::unexpected(std::move(e));
        };
        struct Copy {
            u64 from;
            Run to;
        };
        std::vector<Copy> copies;
        u64 moved = 0;
        for (auto& a : rec->attrs) {
            if (a.resident) {
                continue;
            }
            RunList out;
            for (const auto& r : a.runs) {
                if (r.sparse() || !inside(r) || !shared(r)) {
                    out.push_back(r);
                    continue;
                }
                auto fresh = writer_->allocate_clusters(r.length);
                if (!fresh) {
                    return give_back(fresh.error());
                }
                taken.insert(taken.end(), fresh->begin(), fresh->end());
                u64 done = 0;
                for (auto piece : *fresh) {
                    copies.push_back({static_cast<u64>(r.lcn) + done, piece});
                    piece.vcn = r.vcn + done;
                    done += piece.length;
                    out.push_back(piece);
                }
                moved += r.length;
            }
            runlist_normalize(out);
            a.runs = std::move(out);
        }
        if (moved == 0) {
            return {};
        }
        // 3. The new runs must fit in the record (many fragments can make them too long).
        if (auto raw = serialize_record(*rec, writer_->volume().record_size()); !raw) {
            return give_back(raw.error());
        }
        // 4. Copy the data, then store the record.
        for (const auto& c : copies) {
            for (u64 i = 0; i < c.to.length; ++i) {
                auto data = dev.read_bytes((c.from + i) * cs, cs);
                if (!data) {
                    return give_back(data.error());
                }
                if (auto s = dev.write((static_cast<u64>(c.to.lcn) + i) * cs, *data); !s) {
                    return give_back(s.error());
                }
            }
        }
        if (auto s = writer_->store(*rec); !s) {
            return give_back(s.error());
        }
        auto& f = file_info(n);
        f.extents.clear();
        for (const auto& a : rec->attrs) {
            for (const auto& r : a.runs) {
                if (!a.resident && !r.sparse()) {
                    f.extents.push_back({static_cast<u64>(r.lcn), r.length, ExtentKind::data});
                }
            }
        }
        log(std::format("Cross-linked file {}: copied {} clusters to a new place.", n, moved));
        return {};
    }

    Status fix_security_id(u64 n, u32 id) {
        auto rec = writer_->load(n);
        if (!rec) {
            return std::unexpected(rec.error());
        }
        auto* a = rec->find(AttrType::standard_information);
        if (a == nullptr) {
            return {};
        }
        auto si = StandardInformation::parse(a->value);
        if (!si || !si->extended) {
            return {};
        }
        log(std::format("Replacing invalid security id {} with default security id {} for file {}.", si->security_id,
                        id, n));
        si->security_id = id;
        a->value = si->serialize();
        // The file loses its own permissions, and the default can give more access. Count it, so
        // that the repair needs --allow-data-loss.
        ++out_.data_loss.security_reset;
        return writer_->store(*rec);
    }

    // Gives each name of file n a namespace that Windows accepts. A Win32 and DOS name that is not a
    // valid 8.3 name becomes a Win32 name when the file has a DOS name in the same directory, and
    // else a POSIX name. A Win32 name without a DOS name becomes a POSIX name. The rebuild of the
    // index of the directory then uses the new names.
    Status fix_name_namespaces(u64 n) {
        std::set<u64> holders;
        for (const auto& nl : file_info(n).names) {
            if (correct_namespace(file_info(n), nl.parent, nl.name_space, nl.name) != nl.name_space) {
                holders.insert(nl.in_record);
            }
        }
        for (u64 r : holders) {
            auto rec = writer_->load(r);
            if (!rec) {
                return std::unexpected(rec.error());
            }
            for (auto& a : rec->attrs) {
                auto fn = a.type == AttrType::file_name ? FileNameAttr::parse(a.value) : Result<FileNameAttr>();
                if (!fn) {
                    continue;
                }
                const auto ns = correct_namespace(file_info(n), fn->parent, fn->name_space, fn->name);
                if (ns == fn->name_space) {
                    continue;
                }
                fn->name_space = ns;
                Bytes value = fn->serialize();
                for (auto& nl : file_info(n).names) {
                    if (nl.in_record == r && nl.value == a.value) {
                        nl.name_space = ns;
                        nl.value = value;
                    }
                }
                a.value = std::move(value);
                log(std::format("Correcting the namespace of the file name {} of file {:X}.", to_utf8(fn->name), n));
            }
            if (auto s = writer_->store(*rec); !s) {
                return s;
            }
        }
        return {};
    }

    // The upper-case names in directory dir. NTFS compares names without case.
    std::set<std::u16string> names_in(u64 dir) const {
        std::set<std::u16string> out;
        const auto& upcase = writer_->upcase();
        for (const auto& f : files_) {
            if (!f.usable()) {
                continue;
            }
            for (const auto& nl : f.names) {
                if (nl.parent.record() == dir && nl.name_space != FileNameSpace::dos) {
                    out.insert(upper(upcase, nl.name));
                }
            }
        }
        return out;
    }

    static std::u16string upper(const Upcase& upcase, std::u16string_view s) {
        std::u16string u(s);
        for (auto& c : u) {
            c = upcase.up(c);
        }
        return u;
    }

    // Gives a name that is not in taken: the name itself, or the name with ".n" or ".n.k" added.
    // The result has at most 255 UTF-16 code units, the NTFS limit.
    static std::u16string unique_name(const Upcase& upcase, std::u16string_view name, u64 n,
                                      std::set<std::u16string>& taken) {
        constexpr std::size_t max_len = 255;
        auto fit = [&](std::u16string_view suffix) {
            std::u16string s(name.substr(0, max_len - suffix.size()));
            // Do not keep the first half of a surrogate pair without its second half.
            if (s.size() < name.size() && !s.empty() && s.back() >= 0xD800 && s.back() <= 0xDBFF) {
                s.pop_back();
            }
            return s + std::u16string(suffix);
        };
        std::u16string candidate = fit(u"");
        for (u64 k = 0; !taken.insert(upper(upcase, candidate)).second; ++k) {
            candidate = fit(from_utf8(k == 0 ? std::format(".{}", n) : std::format(".{}.{}", n, k)));
        }
        return candidate;
    }

    Result<FileRef> lost_and_found() {
        const auto& upcase = writer_->upcase();
        auto root_names = names_in(sysfile::root);
        // Use found.000, or the first free found.NNN when a file has that name.
        for (unsigned i = 0; i < 1000; ++i) {
            const auto name = from_utf8(std::format("found.{:03}", i));
            for (u64 n = 0; n < files_.size(); ++n) {
                const auto& f = files_[n];
                if (!f.usable() || !f.has_i30_root) {
                    continue;
                }
                for (const auto& nl : f.names) {
                    if (nl.parent.record() == sysfile::root && upcase.names_equal_ignore_case(nl.name, name)) {
                        return FileRef(n, f.sequence);
                    }
                }
            }
            if (root_names.contains(upper(upcase, name))) {
                continue;
            }
            NewFileSpec spec;
            spec.parent = FileRef(sysfile::root, files_[sysfile::root].sequence);
            spec.name = name;
            spec.directory = true;
            spec.file_attributes = file_attr::directory | file_attr::hidden | file_attr::system;
            spec.security_id = files_[sysfile::root].security_id;
            auto created = writer_->create_file(spec);
            if (!created) {
                return std::unexpected(created.error());
            }
            auto rec = writer_->load(created->ref.record());
            if (!rec) {
                return std::unexpected(rec.error());
            }
            file_info(created->ref.record()).state = RecordState::in_use;
            refresh(created->ref.record(), *rec);
            extra_dirs_.insert(sysfile::root);
            log(std::format("Created the folder {} in the root directory for lost files.", to_utf8(name)));
            return created->ref;
        }
        return fail(Errc::no_space, "the names found.000 to found.999 are all in use");
    }

    Status recover_orphans(const std::set<u64>& orphans) {
        // An orphan whose names all have a valid parent goes back to that parent. Make found.000
        // only when an orphan must go there.
        auto parent_ok = [&](const NameLink& nl) {
            const u64 p = nl.parent.record();
            return p < files_.size() && files_[p].usable() && files_[p].has_i30_root &&
                   files_[p].sequence == nl.parent.sequence();
        };
        const bool needed = std::ranges::any_of(orphans, [&](u64 n) {
            if (n >= files_.size() || !files_[n].usable()) {
                return false;
            }
            const auto& names = files_[n].names;
            return names.empty() || std::ranges::any_of(names, [&](const NameLink& nl) {
                       return !parent_ok(nl) && nl.name_space != FileNameSpace::dos;
                   });
        });
        if (!needed) {
            for (u64 n : orphans) {
                if (n < files_.size() && files_[n].usable()) {
                    if (auto s = attempt(std::format("recover the orphan file {}", n),
                                         [&] { return recover_orphan(n, FileRef(), writer_->upcase(), no_names_); });
                        !s) {
                        return s;
                    }
                }
            }
            return {};
        }
        auto found = lost_and_found();
        if (!found) {
            return std::unexpected(found.error());
        }
        const auto& upcase = writer_->upcase();
        std::set<std::u16string> taken = names_in(found->record());
        for (u64 n : orphans) {
            if (n >= files_.size() || !files_[n].usable() || n == found->record()) {
                continue;
            }
            // A step that fails before it writes is skipped. A step that fails after a write stops
            // the repair (see attempt).
            if (auto s = attempt(std::format("recover the orphan file {}", n),
                                 [&] { return recover_orphan(n, *found, upcase, taken); });
                !s) {
                return s;
            }
        }
        extra_dirs_.insert(found->record());
        return {};
    }

    Status recover_orphan(u64 n, const FileRef& found, const Upcase& upcase, std::set<std::u16string>& taken) {
        // The names can be in extension records, and a longer name can need more space than the
        // record has: load all the records of the file and write them with store_file.
        auto file = writer_->load_file(n, files_[n].extensions);
        if (!file) {
            return std::unexpected(file.error());
        }
        MftRecord* rec = &file->base;
        bool changed = false;
        bool any_name = false;
        auto fix_names = [&](MftRecord& r) {
            std::vector<Attribute> keep;
            for (auto& a : r.attrs) {
                auto fn = a.type == AttrType::file_name ? FileNameAttr::parse(a.value) : Result<FileNameAttr>();
                if (a.type != AttrType::file_name || !fn) {
                    keep.push_back(std::move(a));
                    continue;
                }
                any_name = true;
                const u64 p = fn->parent.record();
                const bool parent_ok = p < files_.size() && files_[p].usable() && files_[p].has_i30_root &&
                                       files_[p].sequence == fn->parent.sequence();
                if (parent_ok) {
                    keep.push_back(std::move(a));
                    continue;
                }
                // A DOS name in found.000 can collide with other short names. The Win32 name stays.
                if (fn->name_space == FileNameSpace::dos) {
                    changed = true;
                    continue;
                }
                fn->parent = found;
                const auto name = unique_name(upcase, fn->name, n, taken);
                // The DOS name stays behind, so a Win32 name becomes a POSIX name.
                if (fn->name_space == FileNameSpace::win32_and_dos) {
                    fn->name_space = namespace_for(name);
                } else if (fn->name_space == FileNameSpace::win32) {
                    fn->name_space = FileNameSpace::posix;
                }
                fn->name = name;
                a.value = fn->serialize();
                keep.push_back(std::move(a));
                changed = true;
                log(std::format("Recovering orphaned file {} ({:X}) into directory file {:X}.", to_utf8(name), n,
                                found.record()));
            }
            r.attrs = std::move(keep);
        };
        fix_names(file->base);
        for (auto& e : file->extensions) {
            fix_names(e);
        }
        if (!any_name) {
            FileNameAttr fn;
            fn.parent = found;
            fn.name = unique_name(upcase, from_utf8(std::format("FILE{:04}.CHK", n)), n, taken);
            fn.name_space = namespace_for(fn.name);
            fn.file_attributes = rec->is_directory() ? file_attr::dup_file_name_index_present : 0;
            Attribute a;
            a.type = AttrType::file_name;
            a.value = fn.serialize();
            a.resident_flags = 1;
            a.instance = rec->next_instance++;
            rec->attrs.push_back(std::move(a));
            std::ranges::stable_sort(rec->attrs, [](const Attribute& x, const Attribute& y) {
                return x.type != y.type ? x.type < y.type : x.name < y.name;
            });
            rec->link_count = 1;
            changed = true;
            log(std::format("Recovering orphaned file {} ({:X}) into directory file {:X}.", to_utf8(fn.name), n,
                            found.record()));
        }
        if (changed) {
            if (auto s = writer_->store_file(*file); !s) {
                return s;
            }
            refresh_file(n, *file);
        }
        return {};
    }

    Status rebuild_directories(const std::set<u64>& dirs, const std::map<u64, std::vector<IndexEntry>>& keep) {
        std::map<u64, std::vector<IndexEntry>> entries;
        for (u64 d : dirs) {
            entries[d];
        }
        for (u64 n = 0; n < files_.size(); ++n) {
            const auto& f = files_[n];
            if (!f.usable() || !f.is_base()) {
                continue;
            }
            for (const auto& nl : f.names) {
                const u64 p = nl.parent.record();
                auto it = entries.find(p);
                if (it == entries.end()) {
                    continue;
                }
                if (files_[p].sequence != nl.parent.sequence()) {
                    continue;
                }
                it->second.push_back(make_file_name_entry(FileRef(n, f.sequence), nl.value));
            }
        }
        // The entries of records that cannot be read stay. Their names are not known. They come
        // after the entries of readable files, so that a readable file keeps its name.
        for (auto& [d, list] : entries) {
            if (auto k = keep.find(d); k != keep.end()) {
                list.insert(list.end(), k->second.begin(), k->second.end());
            }
        }
        const Collator coll(Collation::file_name, &writer_->upcase());
        const auto& boot = writer_->volume().boot();
        for (auto& [d, list] : entries) {
            if (!files_[d].usable() || !files_[d].has_i30_root) {
                continue;
            }
            std::ranges::stable_sort(
                list, [&](const IndexEntry& a, const IndexEntry& b) { return coll.compare(a.key, b.key) < 0; });
            std::vector<IndexEntry> unique;
            u64 dropped = 0;
            // The files of the entries with the name of the last kept entry. A dropped entry of a
            // file in this group loses nothing: the file keeps an entry with this name.
            std::vector<FileRef> group;
            for (auto& e : list) {
                if (!unique.empty() && coll.compare(unique.back().key, e.key) == 0) {
                    if (std::ranges::find(group, e.file_ref()) == group.end()) {
                        ++dropped;
                        group.push_back(e.file_ref());
                    }
                    continue;
                }
                group.assign(1, e.file_ref());
                unique.push_back(std::move(e));
            }
            IndexRootHeader h;
            h.block_size = boot.index_block_size;
            h.clusters_per_block = static_cast<u8>(h.block_size >= boot.cluster_size ? h.block_size / boot.cluster_size
                                                                                     : h.block_size / 512);
            bool rebuilt = false;
            if (auto s = attempt(std::format("rebuild index $I30 of file {:#x}", d),
                                 [&]() -> Status {
                                     if (auto r = writer_->rebuild_index(d, u"$I30", h, unique); !r) {
                                         return r;
                                     }
                                     rebuilt = true;
                                     return {};
                                 });
                !s) {
                return s;
            }
            if (!rebuilt) {
                continue;
            }
            // A later pass can rebuild the same directory again. Give only the drops that an earlier
            // pass did not give.
            auto& logged = drops_logged_[d];
            for (; logged < dropped; ++logged) {
                log(std::format("Directory {:#x} has two entries with the same name; only the first one was kept.", d));
            }
            log(std::format("Rebuilt index $I30 of file {:#x} with {} entries.", d, unique.size()));
        }
        return {};
    }

    // Makes the $R index of $Reparse again from the files that have a reparse point. Each entry has
    // the key (reparse tag, file reference) and no data.
    Status rebuild_reparse_index() {
        auto& vol = writer_->volume();
        std::optional<u64> reparse;
        for (u64 n = sysfile::first_user; n < files_.size() && !reparse; ++n) {
            const auto& f = files_[n];
            if (f.usable() && f.is_base() && std::ranges::any_of(f.names, [](const NameLink& nl) {
                    return nl.parent.record() == sysfile::extend && nl.name == u"$Reparse";
                })) {
                reparse = n;
            }
        }
        if (!reparse) {
            return fail(Errc::corrupt, "the volume has no $Extend\\$Reparse");
        }
        auto rec = writer_->load(*reparse);
        if (!rec) {
            return std::unexpected(rec.error());
        }
        const auto old = walk_index(vol, *rec, u"$R");
        IndexRootHeader h = old.header;
        h.collation = Collation::ntofs_ulongs;
        std::vector<IndexEntry> entries;
        for (u64 n = sysfile::first_user; n < files_.size(); ++n) {
            const auto& f = files_[n];
            if (!f.usable() || !f.is_base() || !f.has_reparse) {
                continue;
            }
            auto base = writer_->load(n);
            if (!base) {
                continue;
            }
            auto value = vol.read_attribute(*base, AttrType::reparse_point, {}, 1 << 16);
            if (!value || value->size() < 4) {
                continue;
            }
            Bytes key(12);
            put<u32>(key, 0, get<u32>(*value, 0));
            put<u64>(key, 4, FileRef(n, f.sequence).raw);
            entries.push_back(make_view_entry(std::move(key), {}));
        }
        const Collator c(Collation::ntofs_ulongs, nullptr);
        std::ranges::sort(entries,
                          [&](const IndexEntry& a, const IndexEntry& b) { return c.compare(a.key, b.key) < 0; });
        if (auto s = writer_->rebuild_index(*reparse, u"$R", h, entries); !s) {
            return s;
        }
        log(std::format("Rebuilt the $R index of $Reparse ({} files with a reparse point).", entries.size()));
        return {};
    }

    Status rebuild_security(const VolumeModel& m) {
        auto& vol = writer_->volume();
        auto rec = writer_->load(sysfile::secure);
        if (!rec) {
            return std::unexpected(rec.error());
        }
        auto view = vol.attribute(*rec, AttrType::data, u"$SDS");
        if (!view) {
            return std::unexpected(view.error());
        }
        auto sds = vol.read_attribute(*rec, AttrType::data, u"$SDS", 1ULL << 30);
        if (!sds) {
            return std::unexpected(sds.error());
        }
        auto scan = scan_sds(*sds);
        std::vector<SdsEntry> good;
        for (auto& e : scan.entries) {
            if (!validate_security_descriptor(e.descriptor)) {
                continue;
            }
            // An id that $SDS holds more than once gets only the entry that the checker chose.
            if (auto want = m.security_entry_offsets.find(e.security_id);
                want != m.security_entry_offsets.end() && want->second != e.offset) {
                continue;
            }
            const u32 h = security_hash(e.descriptor);
            if (h != e.hash) {
                e.hash = h;
                const auto hdr = sds_header_bytes(e);
                if (auto s = writer_->write_stream(view->runs, e.offset, hdr); !s) {
                    return s;
                }
                if (e.offset + sds_block_size + hdr.size() <= view->first.data_size) {
                    if (auto s = writer_->write_stream(view->runs, e.offset + sds_block_size, hdr); !s) {
                        return s;
                    }
                }
                log(std::format("Corrected the hash of security descriptor {}.", e.security_id));
            }
            good.push_back(std::move(e));
        }
        IndexRootHeader h;
        h.indexed_type = 0;
        h.block_size = vol.boot().index_block_size;
        h.clusters_per_block = static_cast<u8>(h.block_size >= vol.cluster_size() ? h.block_size / vol.cluster_size()
                                                                                  : h.block_size / 512);
        std::vector<IndexEntry> sii;
        std::vector<IndexEntry> sdh;
        for (const auto& e : good) {
            Bytes k1(4);
            put<u32>(k1, 0, e.security_id);
            sii.push_back(make_view_entry(k1, sds_header_bytes(e)));
            Bytes k2(8);
            put<u32>(k2, 0, e.hash);
            put<u32>(k2, 4, e.security_id);
            sdh.push_back(make_view_entry(k2, sds_header_bytes(e)));
        }
        const Collator c1(Collation::ntofs_ulong, nullptr);
        const Collator c2(Collation::ntofs_security_hash, nullptr);
        std::ranges::sort(sii, [&](const IndexEntry& a, const IndexEntry& b) { return c1.compare(a.key, b.key) < 0; });
        std::ranges::sort(sdh, [&](const IndexEntry& a, const IndexEntry& b) { return c2.compare(a.key, b.key) < 0; });
        h.collation = Collation::ntofs_ulong;
        if (auto s = writer_->rebuild_index(sysfile::secure, u"$SII", h, sii); !s) {
            return s;
        }
        h.collation = Collation::ntofs_security_hash;
        if (auto s = writer_->rebuild_index(sysfile::secure, u"$SDH", h, sdh); !s) {
            return s;
        }
        log(std::format("Rebuilt the $SII and $SDH indexes of $Secure ({} descriptors).", good.size()));
        return {};
    }

    Device& dev_;
    const RepairOptions& opts_;
    RepairResult& out_;
    std::set<std::u16string> no_names_;        // the names in found.000 when it is not made
    std::vector<std::string>* held_ = nullptr; // the log lines of the step that attempt() runs
    std::unique_ptr<VolumeWriter> writer_;
    std::vector<FileInfo> files_;
    std::map<u64, u64> drops_logged_; // the directory, and the drops of same names given in the log
    std::set<u64> extra_dirs_;
};

} // namespace

std::vector<std::string> new_problems(const CheckResult& before, const CheckResult& after) {
    // A problem is its code and its record. A repair that fixes a problem in one place and makes
    // the same kind of problem in another place has the same count, but a new key.
    using Key = std::pair<Code, u64>;
    // The check keeps only some findings of each code. When it left some out (in either result),
    // the kept ones are not the same set, so compare only the counts of that code.
    std::set<Code> capped;
    for (const auto* c : {&before, &after}) {
        for (const auto& [code, n] : c->suppressed) {
            if (n > 0) {
                capped.insert(code);
            }
        }
    }
    auto keys = [&](const CheckResult& c) {
        std::set<Key> s;
        for (const auto& f : c.findings) {
            if (f.severity >= Severity::cleanup) {
                s.emplace(f.code, f.record.value_or(~u64{0}));
            }
        }
        return s;
    };
    const auto old = keys(before);
    std::vector<std::string> out;
    for (const auto& f : after.findings) {
        if (f.severity >= Severity::cleanup && !capped.contains(f.code) &&
            !old.contains({f.code, f.record.value_or(~u64{0})})) {
            out.push_back(std::format("new {}{}: {}", code_name(f.code),
                                      f.record ? std::format(" in record {}", *f.record) : std::string(), f.message));
        }
    }
    return out;
}

std::vector<std::string> repair_regressions(const RepairResult& r) {
    std::vector<std::string> out;
    if (!r.after.completed) {
        out.emplace_back("the check after the repair did not complete");
        return out;
    }
    out = new_problems(r.before, r.after);
    auto counts = [](const CheckResult& c) {
        std::map<Code, u64> m;
        for (const auto& f : c.findings) {
            if (f.severity >= Severity::minor) {
                ++m[f.code];
            }
        }
        for (const auto& [code, n] : c.suppressed) {
            if (default_severity(code) >= Severity::minor) {
                m[code] += n;
            }
        }
        return m;
    };
    const auto before = counts(r.before);
    for (const auto& [code, n] : counts(r.after)) {
        const auto it = before.find(code);
        const u64 old = it == before.end() ? 0 : it->second;
        if (n > old) {
            out.push_back(std::format("{} {} after the repair, {} before", n, code_name(code), old));
        }
    }
    // Some codes give one finding with an amount in arg0. A larger amount is a regression too.
    auto amount = [](const CheckResult& c, Code code) {
        u64 sum = 0;
        for (const auto& f : c.findings) {
            sum += f.code == code ? f.arg0 : 0;
        }
        return sum;
    };
    for (Code code : {Code::bitmap_used_marked_free}) {
        const u64 a = amount(r.after, code);
        const u64 b = amount(r.before, code);
        if (a > b) {
            out.push_back(std::format("{} reports {} clusters after the repair, {} before", code_name(code), a, b));
        }
    }
    if (r.after.worst() > r.before.worst()) {
        out.push_back(std::format("the worst problem is {} after the repair, {} before", severity_name(r.after.worst()),
                                  severity_name(r.before.worst())));
    }
    return out;
}

void count_lost_names_and_records(const CheckResult& before, const CheckResult& after, const std::set<u64>& deleted,
                                  DataLoss& loss) {
    // A name is lost when no entry with the same directory, name and record is left, and no
    // other name leads to the file. A file that the repair moves to found.000 loses no data. A name
    // that leads to a deleted record leads to a new file, not to the file from before the repair.
    const auto& b = after.model.names;
    std::set<u64> hashes_after;
    std::set<u64> records_after;
    for (const auto& [h, t] : b) {
        if (deleted.contains(t)) {
            continue;
        }
        hashes_after.insert(h);
        records_after.insert(t);
    }
    std::set<u64> gone;
    for (const auto& [h, t] : before.model.names) {
        if (!hashes_after.contains(h) && !records_after.contains(t)) {
            gone.insert(h);
        }
    }
    loss.names_lost = gone.size();
    loss.records_lost = 0;
    const auto& fa = before.model.files;
    const auto& fb = after.model.files;
    for (u64 n = 0; n < fa.size(); ++n) {
        const FileInfo& f = fa[n];
        // A record of zeros held a file when an index entry names it. When the check cannot
        // know all names, any record of zeros can have held one.
        const bool zeros_held =
            f.zeros_marked_used && (before.model.zero_records_named.contains(n) || !before.model.names_complete);
        const bool held = (f.usable() && f.is_base()) || zeros_held || f.state == RecordState::corrupt ||
                          f.state == RecordState::unreadable;
        const bool free_after = n < fb.size() && fb[n].state == RecordState::unused && !fb[n].zeros_marked_used;
        if (deleted.contains(n) || (held && free_after)) {
            ++loss.records_lost;
        }
    }
}

std::string describe(const DataLoss& loss) {
    std::vector<std::string> parts;
    if (loss.names_lost > 0) {
        parts.push_back(loss.names_lost == 1
                            ? std::string("removes 1 name of a file from its directory")
                            : std::format("removes {} names of files from their directories", loss.names_lost));
    }
    if (loss.records_lost > 0) {
        parts.push_back(std::format("deletes {} file record{} (corrupt, zeros or without a base record)",
                                    loss.records_lost, loss.records_lost == 1 ? "" : "s"));
    }
    if (loss.attributes_deleted > 0) {
        parts.push_back(std::format("deletes {} attributes", loss.attributes_deleted));
    }
    if (loss.attribute_tails_cut > 0) {
        parts.push_back(
            std::format("removes the attributes after a corrupt attribute in {} records", loss.attribute_tails_cut));
    }
    if (loss.ranges_zeroed > 0) {
        parts.push_back(std::format("replaces {} runs outside the volume with zeros", loss.ranges_zeroed));
    }
    if (loss.security_reset > 0) {
        parts.push_back(std::format("gives {} files the default security, because their security descriptor is lost",
                                    loss.security_reset));
    }
    if (loss.sizes_cut > 0) {
        parts.push_back(std::format("makes {} attributes smaller than their recorded size", loss.sizes_cut));
    }
    std::string s;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        s += (i == 0 ? "" : (i + 1 == parts.size() ? " and " : ", ")) + parts[i];
    }
    return s;
}

Result<RepairResult> repair_volume(Device& dev, const RepairOptions& opts) {
    if (!dev.writable()) {
        return fail(Errc::permission, "the device is not writable");
    }
    RepairResult out;
    auto first = check_volume(dev, opts.check);
    if (!first) {
        return std::unexpected(first.error());
    }
    out.before = std::move(*first);
    if (!out.before.completed) {
        return fail(Errc::unsupported, "the check could not complete, so a repair is not safe");
    }
    const auto& model = out.before.model;
    if (model.hibernated && (model.hiberfil_found || !opts.assume_not_hibernated)) {
        return fail(
            Errc::unsupported,
            std::string("Windows is hibernated (or shut down with Fast Startup), and it will write its cached data "
                        "back over a repair. Start Windows and shut it down fully (hold Shift when you click Shut "
                        "down), or turn off Fast Startup, then repair. If hiberfil.sys cannot be read, delete it in "
                        "Windows with 'powercfg /h off'") +
                (model.hiberfil_found ? ""
                                      : ". If you know that this volume is not the system volume of a Windows "
                                        "that can hibernate, use --not-hibernated"));
    }
    if (model.hibernated) {
        const std::string note = "The check cannot tell if Windows is hibernated; the repair goes on because of "
                                 "--not-hibernated.";
        out.notes.push_back(note);
        if (opts.on_action) {
            opts.on_action(note);
        }
    }
    if (out.before.count(Code::logfile_unclean) > 0 && !opts.discard_log) {
        return fail(Errc::unsupported,
                    "$LogFile holds transactions that Windows did not apply. Mount the volume once in Windows to apply "
                    "them, or use --discard-log to throw them away");
    }
    // The writer cannot write a resident $MFT bitmap when the volume uses the $MFTMirr copy of record 0
    // and a run of $MFT is bad (see VolumeWriter::flush). Refuse before the first write, so that the
    // repair does not stop in the middle of a pass.
    if (auto vol = Volume::open(dev); vol && (*vol)->used_mft_mirror() && !(*vol)->bad_mft_record_ranges().empty()) {
        if (auto rec0 = (*vol)->mft_record_in_use(); rec0) {
            if (auto bm = (*vol)->attribute(rec0->record, AttrType::bitmap); bm && bm->first.resident) {
                return fail(Errc::unsupported,
                            "the volume uses the $MFTMirr copy of record 0, a run of $MFT does not hold $MFT records, "
                            "and record 0 has a resident $MFT bitmap. The repair cannot write that bitmap, so it "
                            "writes nothing");
            }
        }
    }
    const CheckOptions& copts = opts.check;
    auto recheck = [&]() { return check_volume(dev, copts); };
    Repairer r(dev, opts, out);
    CheckResult state = out.before;
    auto discard_log = [&]() -> Status {
        if (auto s = r.reset_logfile(state.model); !s) {
            return s;
        }
        auto fresh = recheck();
        if (!fresh) {
            return std::unexpected(fresh.error());
        }
        state = std::move(*fresh);
        return {};
    };
    // When $LogFile shares clusters with a file, reset it after the passes separate the clusters.
    bool discard_later = false;
    if (state.count(Code::logfile_unclean) > 0) {
        auto shared = r.logfile_shared(state.model);
        if (!shared) {
            return std::unexpected(shared.error());
        }
        discard_later = *shared;
        if (!discard_later) {
            if (auto s = discard_log(); !s) {
                return std::unexpected(s.error());
            }
        }
    }
    u64 last = ~0ULL;
    for (unsigned pass = 0; pass < opts.max_passes && needs_repair(state); ++pass) {
        const u64 now = repairable_count(state);
        if (pass > 0 && now >= last && !state.model.mft_bitmap_wrong && !state.model.cluster_bitmap_wrong) {
            break; // no progress
        }
        last = now;
        ++out.passes;
        if (auto s = r.pass(state); !s) {
            return std::unexpected(s.error());
        }
        auto mid = recheck();
        if (!mid) {
            return std::unexpected(mid.error());
        }
        if (auto s = r.fix_bitmaps(*mid); !s) {
            return std::unexpected(s.error());
        }
        auto again = recheck();
        if (!again) {
            return std::unexpected(again.error());
        }
        state = std::move(*again);
    }
    if (discard_later) {
        if (auto s = discard_log(); !s) {
            return std::unexpected(s.error());
        }
    }
    out.clean = state.completed && state.count_at_least(Severity::minor) == 0;
    // The repair never clears the dirty flag. This tool does not check all of the volume (for
    // example file contents, $UsnJrnl or $ObjId), and the flag makes Windows check it at the next
    // start. After --discard-log, the repair sets the flag for this reason.
    const bool log_discarded = out.before.count(Code::logfile_unclean) > 0;
    if (log_discarded) {
        if (auto s = r.set_dirty(true); !s) {
            return std::unexpected(s.error());
        }
    } else if (!out.clean && out.passes > 0) {
        if (auto s = r.set_dirty(true); !s) {
            return std::unexpected(s.error());
        }
    }
    auto final_check = recheck();
    if (!final_check) {
        return std::unexpected(final_check.error());
    }
    out.after = std::move(*final_check);
    out.clean = out.after.completed && out.after.count_at_least(Severity::minor) == 0;
    count_lost_names_and_records(out.before, out.after, out.records_deleted, out.data_loss);
    return out;
}

} // namespace ntfs
