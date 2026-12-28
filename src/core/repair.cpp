// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/repair.hpp"

#include "ntfs/fixup.hpp"
#include "ntfs/index.hpp"
#include "ntfs/security.hpp"

#include <algorithm>
#include <map>

namespace ntfs {

namespace {

bool needs_repair(const CheckResult& r) {
    return std::ranges::any_of(r.findings, [](const Finding& f) { return f.repairable; }) || r.model.mft_bitmap_wrong ||
           r.model.cluster_bitmap_wrong;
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
        mft_grows_seen_ = 0;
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
        // A file whose entry an earlier rebuild dropped for a same name: the check sees a missing
        // entry, and a rebuild would drop it again. Move it to found.000 before the rebuilds.
        if (!lost_to_duplicate_.empty()) {
            std::set<u64> clash;
            for (const auto& [n, _] : lost_to_duplicate_) {
                if (n < files_.size() && files_[n].usable() && files_[n].is_base() &&
                    !m.orphans_to_lost_found.contains(n)) {
                    clash.insert(n);
                }
            }
            if (!clash.empty()) {
                if (auto s = attempt("move the files that lost a name to another file with the same name",
                                     [&] { return recover_orphans(clash); });
                    !s) {
                    return s;
                }
            }
            lost_to_duplicate_.clear();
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
        // The records that a step outside attempt wrote.
        if (auto s = verify_model("the pass"); !s) {
            return s;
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
                } else if (m.files[n].state == RecordState::unused) {
                    // A free record of the records 16 to 23, a FILE record or zeros (Windows leaves
                    // them as zeros): Windows chkdsk wants its bit clear.
                    (*w)->set_mft_bit(n, false);
                }
            }
            log("Corrected the $MFT bitmap.");
        }
        return (*w)->flush();
    }

    // One flipped bit in the header of a record that is good otherwise. When the record parses
    // with the field put right and nothing else is wrong, write the field back. Returns the number
    // of records that it corrected.
    // - The allocated size is not the record size: the record is corrupt. For a system record the
    //   repair then takes the file as missing (for $Extend: it moved $Quota, $ObjId and $Reparse
    //   to found.000).
    // - The base reference names a record that does not list this one, and the record holds
    //   $STANDARD_INFORMATION, which an extension record never holds: the repair deleted it as a
    //   stray extension record (for $Secure: the whole security index).
    // - The compression unit of a non-resident attribute is not 0 or 4. A system record is not
    //   rewritten (see rewrite_record), so this one byte is the only repair for it ($AttrDef).
    // - The initialized size of the $DATA of $AttrDef is smaller than its data size, so the table
    //   reads short. Written only when the whole table then reads as a valid table.
    // - The value length of a resident $STANDARD_INFORMATION does not fit in its attribute. The
    //   value has one of two fixed lengths, and the attribute length gives which one.
    // - The length of a resident attribute is wrong, so the walk of the attributes breaks after
    //   it. The length is set from the name and the value when the record is then clean.
    // These fixes run on every record, not only on system records: for a user record, one field
    // put right keeps the whole record, where the later steps would rebuild or free it. A
    // base-reference fix makes a stray extension record a base record again; when no directory
    // lists it, it then goes to found.000. Each candidate changes one field. When two fields of a
    // record are flipped, one fix can be clean only when the check of the record does not see the
    // other field (as for the initialized size of $AttrDef); repair_volume then runs the fixes
    // again after a new check. Else the record stays as it is for the later steps.
    Result<u64> fix_record_headers(const CheckResult& state) {
        enum class Field { size, base, unit, init, si, len };
        std::vector<std::pair<u64, Field>> todo;
        const auto& files = state.model.files;
        for (u64 n = 0; n < files.size(); ++n) {
            if (files[n].state == RecordState::corrupt) {
                todo.emplace_back(n, Field::size);
            }
        }
        for (const auto& f : state.findings) {
            if (f.code == Code::extension_record_orphan && f.record && *f.record < files.size() &&
                files[*f.record].has_std_info) {
                todo.emplace_back(*f.record, Field::base);
            }
            if (f.code == Code::attrdef_invalid) {
                todo.emplace_back(sysfile::attrdef, Field::init);
            }
            if (f.code == Code::attr_header_invalid && f.record && *f.record < files.size() &&
                f.message.find("the compression unit") != std::string::npos) {
                todo.emplace_back(*f.record, Field::unit);
            }
            if (f.code == Code::attr_header_invalid && f.record && *f.record < files.size() &&
                !files[*f.record].has_std_info && f.message.find("resident value") != std::string::npos) {
                todo.emplace_back(*f.record, Field::si);
            }
            if (f.code == Code::attr_header_invalid && f.record && *f.record < files.size() &&
                f.message.find("is invalid") != std::string::npos && f.message.find(": length ") != std::string::npos) {
                todo.emplace_back(*f.record, Field::len);
            }
        }
        if (todo.empty()) {
            return 0;
        }
        auto w = VolumeWriter::open(dev_);
        if (!w) {
            return std::unexpected(w.error());
        }
        auto& vol = (*w)->volume();
        const u32 rs = vol.record_size();
        const u64 clusters = vol.cluster_count();
        // A changed record is written only if it then parses with no findings at all.
        auto clean = [&](const Bytes& candidate, u64 n, Field field) {
            Bytes copy = candidate;
            if (!apply_fixups(copy)) {
                return false;
            }
            auto p = parse_record(copy, n, clusters);
            if (!p || !p->record.in_use() || !p->record.attrs_complete || !p->findings.empty()) {
                return false;
            }
            std::vector<Finding> found;
            const FileInfo fi = file_info_of(*p, n, &found);
            return !fi.has_bad_attrs && found.empty() &&
                   ((field != Field::base && field != Field::si) || fi.has_std_info);
        };
        u64 fixed = 0;
        for (const auto& [n, field] : todo) {
            auto raw = vol.read_record_raw(n);
            if (!raw || raw->size() != rs || get<u32>(*raw, 0) != magic_file) {
                continue;
            }
            Bytes candidate = *raw;
            std::string what;
            if (field == Field::size) {
                if (get<u32>(*raw, 0x1C) == rs) {
                    continue;
                }
                put<u32>(candidate, 0x1C, rs);
                what = std::format("the allocated size in the header of file record segment {} ({} to {})", n,
                                   get<u32>(*raw, 0x1C), rs);
            } else if (field == Field::init) {
                Bytes plain = *raw;
                if (!apply_fixups(plain)) {
                    continue;
                }
                auto p = parse_record(plain, n, clusters);
                if (!p) {
                    continue;
                }
                const auto* d = p->record.find(AttrType::data);
                if (d == nullptr || d->resident || d->initialized_size >= d->data_size || d->data_size > (1U << 20) ||
                    d->data_size % 0xA0 != 0) {
                    continue;
                }
                // The offset of the attribute in the record: walk the attributes to the $DATA.
                u64 at = get<u16>(plain, 0x14);
                while (at + 0x40 <= rs && get<u32>(plain, at) != static_cast<u32>(AttrType::data) &&
                       get<u32>(plain, at) != 0xFFFF'FFFF && get<u32>(plain, at + 4) >= 0x18) {
                    at += get<u32>(plain, at + 4);
                }
                if (at + 0x40 > rs || get<u32>(plain, at) != static_cast<u32>(AttrType::data) ||
                    (at + 0x38) % 512 >= 503) {
                    continue;
                }
                auto table = vol.read_runs(d->runs, 0, static_cast<std::size_t>(d->data_size));
                if (!table) {
                    continue;
                }
                bool has_data = false;
                for (std::size_t off = 0; off + 0xA0 <= table->size(); off += 0xA0) {
                    has_data = has_data || get<u32>(*table, off + 0x80) == static_cast<u32>(AttrType::data);
                }
                if (!has_data) {
                    continue;
                }
                put<u64>(candidate, at + 0x38, d->data_size);
                what = std::format("the initialized size of the $DATA of $AttrDef ({} to {})", d->initialized_size,
                                   d->data_size);
            } else if (field == Field::len) {
                // A resident attribute is its header, name and value, rounded up to 8 bytes. Try
                // that length for each resident attribute before the walk stops, and keep the
                // first one that makes the whole record clean.
                Bytes plain = *raw;
                if (!apply_fixups(plain)) {
                    continue;
                }
                u64 at = get<u16>(plain, 0x14);
                while (what.empty() && at + 0x18 <= rs && get<u32>(plain, at) != 0xFFFF'FFFF) {
                    const u32 len = get<u32>(plain, at + 4);
                    if (len < 0x18 || len % 8 != 0 || at + len > rs) {
                        break;
                    }
                    if (static_cast<u8>(plain[at + 8]) == 0 && (at + 4) % 512 <= 506) {
                        const u64 name_end = get<u16>(plain, at + 0xA) + u64{static_cast<u8>(plain[at + 9])} * 2;
                        const u64 value_end = get<u16>(plain, at + 0x14) + u64{get<u32>(plain, at + 0x10)};
                        const u64 right = align_up(std::max<u64>({0x18, name_end, value_end}), 8);
                        if (right != len && at + right + 4 <= rs) {
                            Bytes trial = *raw;
                            put<u32>(trial, at + 4, static_cast<u32>(right));
                            if (clean(trial, n, field)) {
                                candidate = std::move(trial);
                                what = std::format("the length of an attribute of file record segment {} ({} to {})", n,
                                                   len, right);
                            }
                        }
                    }
                    at += len;
                }
                if (what.empty()) {
                    continue;
                }
            } else if (field == Field::si) {
                // A $STANDARD_INFORMATION value is 0x30 bytes (NTFS 1.2) or 0x48 bytes (NTFS 3), and
                // the attribute is that value rounded up to 8 bytes. Take the length that fits.
                Bytes plain = *raw;
                if (!apply_fixups(plain)) {
                    continue;
                }
                u64 at = get<u16>(plain, 0x14);
                if (at + 0x18 > rs || get<u32>(plain, at) != static_cast<u32>(AttrType::standard_information) ||
                    static_cast<u8>(plain[at + 8]) != 0 || (at + 0x10) % 512 > 506) {
                    continue;
                }
                const u32 len = get<u32>(plain, at + 4);
                const u32 vlen = get<u32>(plain, at + 0x10);
                const u16 voff = get<u16>(plain, at + 0x14);
                u32 right = 0;
                for (const u32 want : {0x48U, 0x30U}) {
                    if (voff >= 0x18 && align_up(u64{voff} + want, 8) == len) {
                        right = want;
                    }
                }
                if (right == 0 || right == vlen) {
                    continue;
                }
                put<u32>(candidate, at + 0x10, right);
                what = std::format("the value length of the $STANDARD_INFORMATION of file record segment {} ({} to {})",
                                   n, vlen, right);
            } else if (field == Field::unit) {
                // Find the attributes in a copy with the fixups, and change the same byte on the disk.
                Bytes plain = *raw;
                if (!apply_fixups(plain)) {
                    continue;
                }
                std::vector<std::string> units;
                u64 at = get<u16>(plain, 0x14);
                while (at + 0x24 <= rs && get<u32>(plain, at) != 0xFFFF'FFFF) {
                    const u32 len = get<u32>(plain, at + 4);
                    if (len < 0x18 || at + len > rs) {
                        break;
                    }
                    const u8 unit = static_cast<u8>(plain[at + 0x22]);
                    if (static_cast<u8>(plain[at + 8]) != 0 && unit != 0 && unit != 4 && (at + 0x22) % 512 < 510) {
                        const bool compressed = (get<u16>(plain, at + 0xC) & attr_flags::compression_mask) != 0;
                        const u8 right = compressed ? 4 : 0;
                        candidate[at + 0x22] = static_cast<std::byte>(right);
                        units.push_back(std::format("{} to {}", unit, right));
                    }
                    at += len;
                }
                if (units.empty()) {
                    continue;
                }
                what = std::format("the compression unit of an attribute of file record segment {} ({})", n,
                                   units.front());
            } else {
                put<u64>(candidate, 0x20, 0);
                what = std::format("the base record reference of file record segment {} ({:X} to 0): it is a base "
                                   "record",
                                   n, FileRef(get<u64>(*raw, 0x20)).record());
            }
            if (!clean(candidate, n, field)) {
                continue;
            }
            if (auto s = (*w)->write_raw_record(n, candidate); !s) {
                return std::unexpected(s.error());
            }
            ++fixed;
            log(std::format("Corrected {}.", what));
        }
        if (auto s = (*w)->flush(); !s) {
            return std::unexpected(s.error());
        }
        return fixed;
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
    // that passes the fixups and parses, and prefer the $MFT copy when both are good. A copy can
    // parse and still have a bad attribute value (a bit flip in a name). When only the mirror copy
    // is clean, restore the record from it. Not record 0: its mirror copy can hold old runs.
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
        // A good copy with no bad attribute and no finding of the parse.
        auto clean = [&](const Bytes& raw, u64 i) {
            Bytes copy = raw;
            if (!apply_fixups(copy)) {
                return false;
            }
            auto p = parse_record(copy, i, clusters);
            if (!p || !p->record.in_use() || !p->record.attrs_complete || !p->findings.empty()) {
                return false;
            }
            std::vector<Finding> found;
            const FileInfo fi = file_info_of(*p, i, &found);
            return !fi.has_bad_attrs && found.empty();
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
            // The mirror copy replaces a primary that is not clean only when it is the same version
            // of the record: an older copy (another LSN or sequence number) would undo later changes.
            const bool same_version = p_ok && m_ok && get<u64>(*primary, 0x08) == get<u64>(*mirror, 0x08) &&
                                      get<u16>(*primary, 0x10) == get<u16>(*mirror, 0x10);
            const bool use_mirror = same_version && i != sysfile::mft && !clean(*primary, i) && clean(*mirror, i);
            if (p_ok && !use_mirror) {
                if (auto s = writer_->write_stream(d->runs, i * rs, *primary); !s) {
                    return s;
                }
                log(std::format("Copied $MFT record {} to $MFTMirr.", i));
            } else if (m_ok) {
                if (auto s = writer_->write_stream(vol.mft_runs(), i * rs, *mirror); !s) {
                    return s;
                }
                log(std::format("Restored $MFT record {} from $MFTMirr.", i));
                // The later steps (an index rebuild) must see the restored record.
                reload(i);
            } else {
                log(std::format("Both copies of $MFT record {} are corrupt; neither copy was written.", i));
            }
        }
        return {};
    }

    // Stores rec. When rec is part of a file with an $ATTRIBUTE_LIST, write all the records of the
    // file with store_file, so that the list follows a change to the attributes of rec. edit can
    // change the other records of the file in the same store.
    Status store_record(const MftRecord& rec, const std::function<Status(FileRecords&)>& edit = {}) {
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
        if (edit) {
            if (auto s = edit(*file); !s) {
                return s;
            }
        }
        if (auto s = writer_->store_file(*file); !s) {
            return s;
        }
        reload(b);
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
        // The checker does not repair the attributes of a system record (records 0 to 23). It
        // rewrites such a record only for its instance tags, its order or its record number. So
        // for a system record do only that: no attribute is dropped, cut or changed. A system
        // file cannot get a hole, so a dropped attribute would be, for example, $SDS of $Secure
        // or $DATA of $MFT.
        const bool system = n < sysfile::first_normal;
        if (system) {
            bad_offsets.clear();
            size_offsets.clear();
            // The parse stopped at a bad attribute header. A store would cut the attributes
            // after it, so leave the record as it is.
            if (!rec.attrs_complete) {
                note(std::format("System file record segment {} has a corrupt attribute header, so it was not "
                                 "rewritten. Use Windows chkdsk to repair it.",
                                 n));
                return {};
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
        bool dropped_i30_blocks = false;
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
            if (!drop && !system && a.type == AttrType::standard_information) {
                drop = !a.resident || !StandardInformation::parse(a.value);
            }
            // The check accepts a compression unit of 0 or 4 (16 clusters), and 4 for a compressed
            // attribute. A later piece takes the flags and the unit of the first piece, which tells
            // whether the attribute is compressed. Else write 4 for a compressed attribute and 0 for
            // any other. A system record is not changed (see above).
            if (!drop && !system && !a.resident) {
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
            if (!drop && !system && a.type == AttrType::file_name) {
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
                    // The blocks can be in an extension record. The index is in the base record.
                    extra_dirs_.insert(rec.is_base() ? n : rec.base.record());
                    dropped_i30_blocks = true;
                    continue;
                }
                ++loss.attributes_deleted;
                continue;
            }
            keep.push_back(std::move(a));
        }
        // The root of a directory whose blocks were dropped still points to them, and its $BITMAP
        // still marks them. The rebuild later in this pass can be skipped (for example when the
        // record has no space). So make the index valid now: an empty small index. The rebuild
        // gives the names back from the files. A name that it cannot give back is in
        // DataLoss::names_lost.
        if (dropped_i30_blocks) {
            if (auto s = empty_i30_root(n, keep); !s) {
                return s;
            }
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
            rec.is_base() && !system) {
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
        if (system) {
            // The directory flag and the link count of a system file are not changed.
        } else if (has_root && !rec.is_directory()) {
            rec.flags |= record_flags::directory;
            log(std::format("Marked file {:#x} as a directory (it has a $I30 index).", n));
        } else if (!has_root && rec.is_directory()) {
            rec.flags &= static_cast<u16>(~record_flags::directory);
            log(std::format("Cleared the directory flag of file {:#x} (it has no $I30 index).", n));
        }
        // Count the names in the extension records too. The checker merged them into files_. A DOS
        // name counts, as Windows counts it.
        const auto links = static_cast<u16>(file_info(n).names.size());
        if (!system && rec.is_base() && links > 0 && rec.link_count != links) {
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
        // Blocks of $I30 that were in an extension record: the root is in the base record. Empty it
        // in the same store, and drop the $I30 $BITMAP wherever it is (see empty_i30_root).
        // The later pieces get the sparse flag in the same store_file, in the copies that it
        // writes: store_file can move an attribute into one of those records (review AC8).
        std::set<u64> flagged;
        auto set_sparse = [&](MftRecord& r) {
            for (const auto& pr : sparse_pieces) {
                if (pr.segment.record() != r.number) {
                    continue;
                }
                for (auto& a : r.attrs) {
                    if (a.type == pr.type && a.name == pr.name && a.lowest_vcn > 0) {
                        a.flags |= attr_flags::sparse;
                    }
                }
                flagged.insert(r.number);
            }
        };
        const bool i30_edit = dropped_i30_blocks && !rec.is_base();
        std::function<Status(FileRecords&)> edit;
        if (i30_edit || !later.empty()) {
            edit = [&](FileRecords& file) -> Status {
                set_sparse(file.base);
                for (auto& e : file.extensions) {
                    set_sparse(e);
                }
                if (!i30_edit) {
                    return {};
                }
                for (auto& e : file.extensions) {
                    std::erase_if(e.attrs,
                                  [](const Attribute& a) { return a.name == u"$I30" && a.type == AttrType::bitmap; });
                }
                return empty_i30_root(file.base.number, file.base.attrs);
            };
        }
        if (auto s = store_record(rec, edit); !s) {
            return s;
        }
        // A later piece that the store did not write (store_record wrote only rec): load it again
        // after the store, so that the store writes no old copy.
        for (const auto& old : later) {
            if (flagged.contains(old.number)) {
                continue;
            }
            auto ext = writer_->load(old.number);
            if (!ext) {
                return std::unexpected(ext.error());
            }
            set_sparse(*ext);
            if (auto s = writer_->store(*ext); !s) {
                return failf(Errc::io, "cannot set the sparse flag in file record segment {}: {}", ext->number,
                             s.error().message);
            }
        }
        reload(n);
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
    // Replaces the $I30 index of a directory with an empty small index: an $INDEX_ROOT with no
    // entries, and no $INDEX_ALLOCATION or $BITMAP.
    Status empty_i30_root(u64 n, std::vector<Attribute>& attrs) {
        std::erase_if(attrs, [](const Attribute& a) {
            return a.name == u"$I30" && (a.type == AttrType::index_allocation || a.type == AttrType::bitmap);
        });
        auto root = std::ranges::find_if(
            attrs, [](const Attribute& a) { return a.type == AttrType::index_root && a.name == u"$I30"; });
        if (root == attrs.end()) {
            return {};
        }
        const auto& boot = writer_->volume().boot();
        IndexBuildParams p;
        p.header.block_size = boot.index_block_size;
        p.header.clusters_per_block =
            static_cast<u8>(boot.index_block_size >= boot.cluster_size ? boot.index_block_size / boot.cluster_size
                                                                       : boot.index_block_size / 512);
        std::vector<std::string> problems;
        if (root->resident) {
            // The block size comes from the boot sector: a damaged root can give 0.
            if (auto old = parse_index_root(root->value, problems); old) {
                p.header.indexed_type = old->header.indexed_type;
                p.header.collation = old->header.collation;
            }
        }
        p.vcn_per_block = p.header.block_size >= boot.cluster_size ? p.header.block_size / boot.cluster_size
                                                                   : p.header.block_size / 512;
        p.max_root_value_size = writer_->volume().record_size();
        auto built = build_index(p, {});
        if (!built) {
            return std::unexpected(built.error());
        }
        root->resident = true;
        root->runs.clear();
        root->value = std::move(built->root_value);
        log(std::format("Emptied index $I30 of file {:#x}; it is rebuilt from the names of the files.", n));
        return {};
    }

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
        // The VCNs of the kept pieces of each non-resident attribute. A piece that overlaps a kept
        // piece goes: the reader could read those VCNs through either piece (review AC6). The
        // listed pieces come first, so they are the ones that stay.
        std::map<std::pair<AttrType, std::u16string>, std::vector<std::pair<u64, u64>>> vcns;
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
                const bool piece = !a.resident && a.highest_vcn >= a.lowest_vcn;
                if (!seen.contains({a.type, a.name, a.resident ? 0 : a.lowest_vcn})) {
                    auto& kept = vcns[{a.type, a.name}];
                    const bool overlaps = piece && std::ranges::any_of(kept, [&](const auto& v) {
                                              return a.lowest_vcn <= v.second && v.first <= a.highest_vcn;
                                          });
                    if (!overlaps) {
                        seen.emplace(a.type, a.name, a.resident ? 0 : a.lowest_vcn);
                        if (piece) {
                            kept.emplace_back(a.lowest_vcn, a.highest_vcn);
                        }
                        return false;
                    }
                    log(std::format("Deleting the {} attribute (instance {}) of file record segment {}: another "
                                    "piece of the attribute holds VCNs {} to {}.",
                                    attr_type_name(a.type), a.instance, r.number, a.lowest_vcn, a.highest_vcn));
                    ++dropped;
                    return true;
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
        reload(n);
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
        if (s) {
            if (auto v = verify_model(std::format("the step to {}", what)); !v) {
                return v;
            }
        }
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
        reload(n);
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

    // The model of the file that record n belongs to, made from its records on the disk as the
    // checker makes it: the base record, and each extension record that the model lists for it.
    // Gives each record and its new FileInfo. The fields that need the $MFT bitmap
    // (zeros_marked_used) or the other records (extensions) come from the old model.
    std::vector<std::pair<u64, FileInfo>> model_of_file(u64 n) {
        std::vector<std::pair<u64, FileInfo>> out;
        auto read = [&](u64 k) -> std::optional<FileInfo> {
            auto parsed = writer_->volume().read_record(k);
            if (!parsed) {
                return std::nullopt;
            }
            FileInfo fresh = file_info_of(*parsed, k, nullptr);
            const FileInfo& old = file_info(k);
            // A record that is in use now does not read as zeros. A record used again for a new
            // file has none of the extensions of the old file.
            fresh.zeros_marked_used = fresh.usable() ? false : old.zeros_marked_used;
            if (fresh.usable() && old.usable() && fresh.sequence == old.sequence && fresh.is_base()) {
                fresh.extensions = old.extensions;
            }
            return fresh;
        };
        auto fresh = read(n);
        if (!fresh) {
            return out;
        }
        u64 b = n;
        if (fresh->usable() && !fresh->is_base()) {
            // An extension record: its names are in the model of its base record.
            b = fresh->base.record();
            const bool listed = b < files_.size() && std::ranges::contains(files_[b].extensions, n);
            if (!listed) {
                out.emplace_back(n, std::move(*fresh));
                return out;
            }
            fresh = read(b);
            if (!fresh) {
                return out;
            }
        }
        // store_file can move an attribute to a new extension record. The list of the base record
        // names each record that holds a piece of the file.
        if (fresh->usable() && fresh->has_attr_list) {
            if (auto base = writer_->volume().read_record(b); base) {
                if (auto bytes =
                        writer_->volume().read_attribute(base->record, AttrType::attribute_list, {}, 16ULL << 20);
                    bytes) {
                    if (auto list = parse_attribute_list(*bytes); list) {
                        for (const auto& e : *list) {
                            const u64 t = e.ref.record();
                            if (t != b && !std::ranges::contains(fresh->extensions, t)) {
                                fresh->extensions.push_back(t);
                            }
                        }
                    }
                }
            }
        }
        std::vector<u64> still;
        for (u64 t : fresh->extensions) {
            auto ext = read(t);
            if (!ext) {
                still.push_back(t); // not known: keep it, as the checker keeps an unreadable one
                continue;
            }
            // A record that the repair freed, or that is now part of another file, is no longer
            // an extension of this file.
            // The record number and the sequence number, as the checker compares them.
            if (ext->usable() && ext->base.record() == b && ext->base.sequence() == fresh->sequence) {
                merge_extension_info(*fresh, *ext);
                still.push_back(t);
            }
            out.emplace_back(t, std::move(*ext));
        }
        fresh->extensions = std::move(still);
        out.emplace_back(b, std::move(*fresh));
        return out;
    }

    // Makes the model of the file that record n belongs to again from the disk. Call it after each
    // store, and do not change the fields of files_ one at a time.
    void reload(u64 n) {
        const FileInfo old = file_info(n);
        for (auto& [k, f] : model_of_file(n)) {
            file_info(k) = std::move(f);
        }
        // A record that was an extension record and is not one now (for example, it was freed)
        // no longer gives its names to its old base record.
        if (old.usable() && !old.is_base() && old.base.record() != n) {
            const auto& now = file_info(n);
            if (!now.usable() || now.base.raw != old.base.raw) {
                for (auto& [k, f] : model_of_file(old.base.record())) {
                    file_info(k) = std::move(f);
                }
            }
        }
    }

    // With RepairOptions::verify_model, compares the model of each record written since the last
    // call with the model from the disk, and fails on a difference.
    Status verify_model(std::string_view after) {
        // A step that makes a record can need a larger $MFT, and grow_mft stores record 0. Make
        // the model of $MFT again here, after each step, so that no step needs to know.
        if (writer_->mft_grows() != mft_grows_seen_) {
            mft_grows_seen_ = writer_->mft_grows();
            reload(sysfile::mft);
        }
        auto written = writer_->take_written_records();
        if (!opts_.verify_model) {
            return {};
        }
        if (auto d = model_difference(written)) {
            return failf(Errc::verification_failed, "after {}, {}", after, *d);
        }
        return {};
    }

    // Compares the model of each record that the step wrote with the model from the disk. Gives
    // the first difference, or nothing.
    std::optional<std::string> model_difference(const std::set<u64>& written) {
        auto names = [](const FileInfo& f) {
            std::vector<std::tuple<u64, FileNameSpace, std::u16string, u64>> v;
            for (const auto& nl : f.names) {
                v.emplace_back(nl.parent.raw, nl.name_space, nl.name, nl.in_record);
            }
            std::ranges::sort(v);
            return v;
        };
        auto extents = [](const FileInfo& f) {
            std::vector<std::tuple<u64, u64, ExtentKind>> v;
            for (const auto& e : f.extents) {
                v.emplace_back(e.lcn, e.length, e.kind);
            }
            std::ranges::sort(v);
            return v;
        };
        for (u64 w : written) {
            for (const auto& [k, d] : model_of_file(w)) {
                const FileInfo& m = file_info(k);
                const char* field = nullptr;
                if (m.state != d.state) {
                    field = "state";
                } else if (m.flags != d.flags) {
                    field = "flags";
                } else if (m.sequence != d.sequence) {
                    field = "sequence";
                } else if (m.link_count != d.link_count) {
                    field = "link_count";
                } else if (m.base.raw != d.base.raw) {
                    field = "base";
                } else if (!d.usable()) {
                    continue; // the other fields of a free record are not used
                } else if (m.has_std_info != d.has_std_info || m.has_i30_root != d.has_i30_root ||
                           m.has_attr_list != d.has_attr_list || m.attrs_complete != d.attrs_complete ||
                           m.has_reparse != d.has_reparse || m.has_object_id != d.has_object_id ||
                           m.has_bad_attrs != d.has_bad_attrs) {
                    field = "attribute flags";
                } else if (m.security_id != d.security_id || m.file_attributes != d.file_attributes) {
                    field = "$STANDARD_INFORMATION";
                } else if (m.data_size != d.data_size) {
                    field = "data_size";
                } else if (names(m) != names(d)) {
                    field = "names";
                } else if (extents(m) != extents(d)) {
                    field = "extents";
                }
                if (field != nullptr) {
                    return std::format("the model of record {} has other {} than the disk", k, field);
                }
            }
        }
        return std::nullopt;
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
        // The runs of this record can also share clusters with each other (two attributes, or two
        // runs of one attribute). The first run that uses a cluster keeps it, and a later run that
        // uses it too moves. Decide once, so that steps 1 and 2 use the same runs.
        std::vector<u64> seen(others.size(), 0);
        auto overlaps_seen = [&](const Run& r) {
            for (u64 c = static_cast<u64>(r.lcn); c < static_cast<u64>(r.lcn) + r.length && c < clusters; ++c) {
                if ((seen[c / 64] >> (c % 64)) & 1U) {
                    return true;
                }
            }
            return false;
        };
        std::vector<std::vector<bool>> to_move(rec->attrs.size());
        for (std::size_t ai = 0; ai < rec->attrs.size(); ++ai) {
            const auto& a = rec->attrs[ai];
            for (const auto& r : a.resident ? RunList{} : a.runs) {
                const bool move = !r.sparse() && inside(r) && (shared(r) || overlaps_seen(r));
                to_move[ai].push_back(move);
                if (!move && !r.sparse() && inside(r)) {
                    for (u64 c = static_cast<u64>(r.lcn); c < static_cast<u64>(r.lcn) + r.length && c < clusters; ++c) {
                        seen[c / 64] |= u64{1} << (c % 64);
                    }
                }
            }
        }
        const u64 cs = writer_->volume().cluster_size();
        Device& dev = writer_->volume().device();
        // 1. Every shared cluster must be readable. A read error here changes nothing.
        for (std::size_t ai = 0; ai < rec->attrs.size(); ++ai) {
            const auto& a = rec->attrs[ai];
            for (std::size_t ri = 0; ri < to_move[ai].size(); ++ri) {
                const auto& r = a.runs[ri];
                if (!to_move[ai][ri]) {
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
        for (std::size_t ai = 0; ai < rec->attrs.size(); ++ai) {
            auto& a = rec->attrs[ai];
            if (a.resident) {
                continue;
            }
            RunList out;
            for (std::size_t ri = 0; ri < a.runs.size(); ++ri) {
                const auto& r = a.runs[ri];
                if (!to_move[ai][ri]) {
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
        reload(n);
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
        if (auto s = writer_->store(*rec); !s) {
            return s;
        }
        reload(n);
        return {};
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
                a.value = fn->serialize();
                log(std::format("Correcting the namespace of the file name {} of file {:X}.", to_utf8(fn->name), n));
            }
            if (auto s = writer_->store(*rec); !s) {
                return s;
            }
            // The next record of the file uses the new names to choose its namespaces.
            reload(n);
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
            // The new record can be a free record that the checker read with old values, for
            // example the base reference of a deleted extension record. reload makes its model
            // from the disk only.
            reload(created->ref.record());
            extra_dirs_.insert(sysfile::root);
            log(std::format("Created the folder {} in the root directory for lost files.", to_utf8(name)));
            return created->ref;
        }
        return fail(Errc::no_space, "the names found.000 to found.999 are all in use");
    }

    Status recover_orphans(const std::set<u64>& all) {
        // An orphan whose names all have a valid parent goes back to that parent. Make found.000
        // only when an orphan must go there.
        auto parent_ok = [&](const NameLink& nl) {
            const u64 p = nl.parent.record();
            return p < files_.size() && files_[p].usable() && files_[p].has_i30_root &&
                   files_[p].sequence == nl.parent.sequence();
        };
        // The files in $Extend ($Quota, $ObjId, $Reparse, $UsnJrnl) are system files. When the
        // repair cannot use $Extend, keep them where they are: in found.000 Windows cannot find them.
        std::set<u64> orphans;
        for (u64 n : all) {
            if (n < files_.size() &&
                std::ranges::any_of(
                    files_[n].names,
                    [&](const NameLink& nl) { return nl.parent.record() == sysfile::extend && !parent_ok(nl); })) {
                note(std::format("File {:X} is in $Extend, which the repair cannot use, so it was not moved to "
                                 "found.000.",
                                 n));
                continue;
            }
            orphans.insert(n);
        }
        if (orphans.empty()) {
            return {};
        }
        // A directory whose names all have a valid parent is an orphan because the root cannot
        // reach it: it is in a cycle (A is in B, and B is in A), or under a directory that is in a
        // cycle. Walk up its parents. When the walk comes back to a directory, that directory is
        // on the cycle, and it goes to found.000. Then the cycle and the directories under it
        // are reachable again, and they keep their names.
        auto cycle_to_break = [&](u64 n) -> std::optional<u64> {
            if (!files_[n].is_directory() || files_[n].names.empty() ||
                !std::ranges::all_of(files_[n].names, parent_ok)) {
                return std::nullopt;
            }
            std::set<u64> seen;
            for (u64 cur = n; cur != sysfile::root;) {
                if (cur >= files_.size() || !files_[cur].usable()) {
                    return std::nullopt;
                }
                if (!seen.insert(cur).second) {
                    return cur;
                }
                auto it = std::ranges::find_if(files_[cur].names, [&](const NameLink& nl) {
                    return nl.name_space != FileNameSpace::dos && parent_ok(nl);
                });
                if (it == files_[cur].names.end()) {
                    return std::nullopt; // a parent with no valid parent: its own orphan recovery moves it
                }
                cur = it->parent.record();
            }
            return std::nullopt;
        };
        const bool needed = std::ranges::any_of(orphans, [&](u64 n) {
            if (n >= files_.size() || !files_[n].usable()) {
                return false;
            }
            const auto& names = files_[n].names;
            return names.empty() || cycle_to_break(n) || lost_to_duplicate_.contains(n) ||
                   std::ranges::any_of(names, [&](const NameLink& nl) {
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
            // Decide here, after the moves before this one: they can break the cycle.
            if (auto x = cycle_to_break(n)) {
                if (*x == found->record()) {
                    continue;
                }
                if (auto s = attempt(std::format("move directory {} out of a cycle of directories", *x),
                                     [&] { return recover_orphan(*x, *found, upcase, taken, true); });
                    !s) {
                    return s;
                }
                continue;
            }
            // A file that lost its entry to another file with the same name: its names in the
            // directories where that happened move too. Its names in other directories stay.
            const auto clash = lost_to_duplicate_.find(n);
            const std::set<u64> no_dirs;
            const std::set<u64>& clash_dirs = clash != lost_to_duplicate_.end() ? clash->second : no_dirs;
            if (auto s = attempt(std::format("recover the orphan file {}", n),
                                 [&] { return recover_orphan(n, *found, upcase, taken, false, clash_dirs); });
                !s) {
                return s;
            }
        }
        extra_dirs_.insert(found->record());
        return {};
    }

    // Moves the names of n whose parent is not valid to found. With move_all (a directory on a cycle
    // of directories), it moves all its names, and the directories that held them get a new index.
    // The names in move_from (directories where the name clashed with another file) move too.
    Status recover_orphan(u64 n, const FileRef& found, const Upcase& upcase, std::set<std::u16string>& taken,
                          bool move_all = false, const std::set<u64>& move_from = {}) {
        // The names can be in extension records, and a longer name can need more space than the
        // record has: load all the records of the file and write them with store_file. It makes
        // the attribute list again, so a name in an extension record can also be dropped.
        auto file = writer_->load_file(n, files_[n].extensions);
        if (!file) {
            return std::unexpected(file.error());
        }
        MftRecord* rec = &file->base;
        bool changed = false;
        bool any_name = false;
        std::set<u64> old_parents;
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
                if (parent_ok && !move_all && !move_from.contains(p)) {
                    keep.push_back(std::move(a));
                    continue;
                }
                if (parent_ok) {
                    old_parents.insert(p); // its index still lists the name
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
            changed = true;
            log(std::format("Recovering orphaned file {} ({:X}) into directory file {:X}.", to_utf8(fn.name), n,
                            found.record()));
        }
        if (changed) {
            // A dropped DOS name is one link less. Count the names that are left in all the records
            // of the file, as rewrite_record does. Otherwise the next check finds a link count
            // mismatch for each dropped name, and the pass seems to make no progress.
            auto names_in = [](const MftRecord& r) {
                return std::ranges::count_if(r.attrs, [](const Attribute& a) { return a.type == AttrType::file_name; });
            };
            auto links = names_in(file->base);
            for (const auto& e : file->extensions) {
                links += names_in(e);
            }
            rec->link_count = static_cast<u16>(links);
            // store_file checks that every record fits before it writes one.
            if (auto s = writer_->store_file(*file); !s) {
                return s;
            }
            reload(n);
            extra_dirs_.insert(old_parents.begin(), old_parents.end());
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
            // The names that the old index gives each file. When two files have the same name, the
            // file that the old index lists with that name keeps it: a bit flip in the name of the
            // other file made the clash.
            std::set<std::pair<u64, std::u16string>> listed;
            if (auto rec = writer_->load(d)) {
                for (const auto& e : walk_index(writer_->volume(), *rec, u"$I30").entries) {
                    if (auto fn = FileNameAttr::parse(e.key)) {
                        listed.emplace(e.file_ref().record(), fn->name);
                    }
                }
            }
            auto was_listed = [&](const IndexEntry& e) {
                auto fn = FileNameAttr::parse(e.key);
                return fn && listed.contains({e.file_ref().record(), fn->name});
            };
            std::vector<IndexEntry> unique;
            u64 dropped = 0;
            // The files of the entries with the name of the last kept entry. A dropped entry of a
            // file in this group loses nothing: the file keeps an entry with this name.
            std::vector<FileRef> group;
            std::vector<u64> clashed;
            for (auto& e : list) {
                if (!unique.empty() && coll.compare(unique.back().key, e.key) == 0) {
                    if (std::ranges::find(group, e.file_ref()) == group.end()) {
                        ++dropped;
                        group.push_back(e.file_ref());
                        if (!was_listed(unique.back()) && was_listed(e)) {
                            std::swap(unique.back(), e);
                        }
                        clashed.push_back(e.file_ref().record());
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
                                     reload(d);
                                     rebuilt = true;
                                     return {};
                                 });
                !s) {
                return s;
            }
            if (!rebuilt) {
                continue;
            }
            // Another file has the name of these files. Back in this directory the name would
            // clash again, so the next pass moves them to found.000 (see pass()).
            for (u64 c : clashed) {
                lost_to_duplicate_[c].insert(d);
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
        // A new header, as in rebuild_security: the old one can be missing (then the walk gives the
        // header of a $FILE_NAME index) or have a flipped block size.
        IndexRootHeader h;
        h.indexed_type = 0;
        h.collation = Collation::ntofs_ulongs;
        h.block_size = vol.boot().index_block_size;
        h.clusters_per_block = static_cast<u8>(h.block_size >= vol.cluster_size() ? h.block_size / vol.cluster_size()
                                                                                  : h.block_size / 512);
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
        reload(*reparse);
        log(std::format("Rebuilt the $R index of $Reparse ({} files with a reparse point).", entries.size()));
        return {};
    }

    Status rebuild_security(const VolumeModel& m) {
        auto& vol = writer_->volume();
        auto rec = writer_->load(sysfile::secure);
        if (!rec) {
            return std::unexpected(rec.error());
        }
        // The store of the new indexes would delete the attributes after a bad header. The
        // writer refuses it, so stop here, before the hashes in $SDS change.
        if (!rec->attrs_complete) {
            return fail(Errc::unsupported, "$Secure has a corrupt attribute header");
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
        reload(sysfile::secure);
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
    // The files whose entry an index rebuild dropped for a same name, with the directories where
    // that happened.
    std::map<u64, std::set<u64>> lost_to_duplicate_;
    std::set<u64> extra_dirs_;
    u64 mft_grows_seen_ = 0; // writer_->mft_grows() at the last verify_model
};

} // namespace

// The pass loop compares this count before and after a pass. The check keeps only some findings
// of each code, so count the findings over the limit too. Otherwise a pass that fixes many
// findings of a code that is over the limit seems to make no progress. A suppressed finding counts
// when a kept finding of its code is repairable: the kept ones are the only ones that say so.
u64 repairable_count(const CheckResult& r) {
    std::set<Code> repairable_codes;
    u64 n = 0;
    for (const auto& f : r.findings) {
        if (f.repairable) {
            ++n;
            repairable_codes.insert(f.code);
        }
    }
    for (const auto& [code, k] : r.suppressed) {
        n += repairable_codes.contains(code) ? k : 0;
    }
    return n;
}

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
    // A header fix makes a record usable again, so the passes must plan from a new check. A fix
    // can show the next flipped field of the same record (one candidate changes one field), so
    // run the fixes again after each check that follows a fix, a few times at most.
    for (int round = 0; round < 4; ++round) {
        auto fixed = r.fix_record_headers(state);
        if (!fixed) {
            return std::unexpected(fixed.error());
        }
        if (*fixed == 0) {
            break;
        }
        auto fresh = recheck();
        if (!fresh) {
            return std::unexpected(fresh.error());
        }
        state = std::move(*fresh);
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
