// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "ntfs/checker.hpp"

#include "ntfs/fixup.hpp"
#include "ntfs/security.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <deque>
#include <mutex>
#include <queue>
#include <thread>
#include <unordered_set>

namespace ntfs {

Severity CheckResult::worst() const noexcept {
    Severity w = Severity::info;
    for (const auto& f : findings) {
        w = std::max(w, f.severity);
    }
    for (const auto& [c, n] : suppressed) {
        if (n > 0) {
            w = std::max(w, default_severity(c));
        }
    }
    return w;
}

u64 CheckResult::count(Code c) const noexcept {
    u64 n = 0;
    for (const auto& f : findings) {
        n += f.code == c ? 1 : 0;
    }
    if (auto it = suppressed.find(c); it != suppressed.end()) {
        n += it->second;
    }
    return n;
}

u64 CheckResult::count_at_least(Severity s) const noexcept {
    u64 n = 0;
    for (const auto& f : findings) {
        n += f.severity >= s ? 1 : 0;
    }
    for (const auto& [c, k] : suppressed) {
        n += default_severity(c) >= s ? k : 0;
    }
    return n;
}

namespace {

// FNV-1a over a directory, a name and a record. A collision can hide one lost name; with 64 bits
// that is very rare, and a hash keeps the list small on a volume with millions of names.
u64 name_hash(u64 dir, std::u16string_view name, u64 record) {
    u64 h = 0xcbf29ce484222325ULL;
    auto mix = [&](u64 v, int bytes) {
        for (int i = 0; i < bytes; ++i) {
            h = (h ^ ((v >> (8 * i)) & 0xFF)) * 0x100000001b3ULL;
        }
    };
    mix(dir, 8);
    for (const char16_t c : name) {
        mix(c, 2);
    }
    mix(record, 8);
    return h;
}

class Sink {
public:
    Sink(CheckResult& res, std::size_t cap) : res_(res), cap_(cap) {}

    // Over the limit, keep the findings with the lowest record numbers (then messages). Threads
    // add findings in any order, so this keeps the output the same for each -j value.
    void add(Finding f) {
        std::scoped_lock lock(mutex_);
        auto& kept = kept_[f.code];
        Key key{f.record.value_or(0), f.message};
        if (kept.size() < cap_) {
            kept.emplace(std::move(key), res_.findings.size());
            res_.findings.push_back(std::move(f));
            return;
        }
        ++res_.suppressed[f.code];
        if (cap_ == 0 || !(key < kept.top().first)) {
            return;
        }
        const std::size_t slot = kept.top().second;
        kept.pop();
        res_.findings[slot] = std::move(f);
        kept.emplace(std::move(key), slot);
    }
    void add_all(std::vector<Finding>& fs) {
        for (auto& f : fs) {
            add(std::move(f));
        }
        fs.clear();
    }

private:
    using Key = std::pair<u64, std::string>;
    CheckResult& res_;
    std::size_t cap_;
    std::mutex mutex_;
    std::map<Code, std::priority_queue<std::pair<Key, std::size_t>>> kept_;
};

template <typename F>
void parallel_for(u64 n, unsigned threads, F&& fn) {
    if (n == 0) {
        return;
    }
    threads = static_cast<unsigned>(std::min<u64>(threads, n));
    if (threads <= 1) {
        for (u64 i = 0; i < n; ++i) {
            fn(i);
        }
        return;
    }
    std::atomic<u64> next{0};
    std::vector<std::jthread> pool;
    pool.reserve(threads);
    for (unsigned t = 0; t < threads; ++t) {
        pool.emplace_back([&] {
            for (u64 i = next.fetch_add(1); i < n; i = next.fetch_add(1)) {
                fn(i);
            }
        });
    }
}

bool test_bit(ByteSpan bits, u64 i) noexcept {
    return i / 8 < bits.size() && (static_cast<u8>(bits[i / 8]) & (1U << (i % 8))) != 0;
}

// True when the bytes hold the name hiberfil.sys in UTF-16LE, in any case.
bool holds_name(ByteSpan raw) noexcept {
    constexpr std::string_view name = "hiberfil.sys";
    for (std::size_t i = 0; i + 2 * name.size() <= raw.size(); ++i) {
        bool same = true;
        for (std::size_t j = 0; j < name.size() && same; ++j) {
            const auto lo = static_cast<char>(std::tolower(static_cast<int>(raw[i + 2 * j])));
            same = lo == name[j] && raw[i + 2 * j + 1] == std::byte{0};
        }
        if (same) {
            return true;
        }
    }
    return false;
}

// True when the bytes of a record hold the name hiberfil.sys. The last 2 bytes of each sector hold
// the update sequence number, so put the saved bytes back first, also when the fixups do not match.
bool holds_hiberfil_name(ByteSpan raw) {
    if (holds_name(raw)) {
        return true;
    }
    if (raw.size() < 8) {
        return false;
    }
    Bytes fixed(raw.begin(), raw.end());
    const std::size_t usa = get<u16>(raw, 4);
    const std::size_t count = get<u16>(raw, 6);
    for (std::size_t i = 1; i < count && usa + 2 * i + 2 <= raw.size() && i * 512 <= raw.size(); ++i) {
        fixed[i * 512 - 2] = raw[usa + 2 * i];
        fixed[i * 512 - 1] = raw[usa + 2 * i + 1];
    }
    return holds_name(fixed);
}

// Sets the bits [first, first + len). Gives the number of these bits that were set before.
u64 set_range(std::vector<u64>& words, u64 first, u64 len, u64* first_dup) {
    u64 dups = 0;
    u64 i = first;
    const u64 end = first + len;
    while (i < end) {
        const u64 w = i / 64;
        const u64 b = i % 64;
        const u64 n = std::min<u64>(64 - b, end - i);
        const u64 mask = n == 64 ? ~0ULL : ((1ULL << n) - 1) << b;
        const u64 overlap = words[w] & mask;
        if (overlap != 0) {
            if (dups == 0 && first_dup != nullptr) {
                *first_dup = w * 64 + static_cast<u64>(std::countr_zero(overlap));
            }
            dups += static_cast<u64>(std::popcount(overlap));
        }
        words[w] |= mask;
        i += n;
    }
    return dups;
}

std::string name_of(const FileInfo& f) {
    for (const auto& n : f.names) {
        if (n.name_space != FileNameSpace::dos) {
            return to_utf8(n.name);
        }
    }
    return f.names.empty() ? std::string{} : to_utf8(f.names.front().name);
}

bool is_system_record(u64 n) noexcept {
    return n < sysfile::first_normal;
}

class Checker {
public:
    Checker(Device& dev, const CheckOptions& opts, CheckResult& res)
        : dev_(dev), opts_(opts), res_(res), sink_(res, opts.max_findings_per_code) {
        threads_ = opts.threads != 0 ? opts.threads : std::max(1U, std::thread::hardware_concurrency());
    }

    void run() {
        const auto t0 = std::chrono::steady_clock::now();
        if (!stage_boot()) {
            finish(t0);
            return;
        }
        stage_records();
        stage_clusters();
        stage_names();
        stage_extend_indexes();
        stage_security();
        if (opts_.surface_scan) {
            stage_surface();
        }
        res_.completed = true;
        finish(t0);
    }

private:
    void finish(std::chrono::steady_clock::time_point t0) {
        res_.stats.seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        // Sort on all fields, so that the order does not depend on the order of the threads.
        std::ranges::stable_sort(res_.findings, [](const Finding& a, const Finding& b) {
            return std::tie(a.stage, a.record, a.code, a.arg0, a.message) <
                   std::tie(b.stage, b.record, b.code, b.arg0, b.message);
        });
    }

    void progress(Stage s, u64 done, u64 total) {
        if (opts_.progress) {
            opts_.progress(s, done, total);
        }
    }

    void add(Code c, std::optional<u64> rec, std::string msg, bool repairable = false, u64 a0 = 0, u64 a1 = 0) {
        auto f = make_finding(c, rec, std::move(msg), a0, a1);
        f.repairable = repairable;
        sink_.add(std::move(f));
    }

    // Stage 0: the boot sectors and the system files.
    bool stage_boot() {
        progress(Stage::boot, 0, 1);
        auto sectors = read_boot_sectors(dev_);
        if (!sectors) {
            add(Code::check_aborted, std::nullopt,
                std::format("cannot read the boot sector: {}", sectors.error().message));
            return false;
        }
        std::vector<BootProblem> problems;
        auto choice = choose_boot_sector(dev_, *sectors, &problems);
        const auto& primary = choice.primary;
        const auto& backup = choice.backup;
        for (const auto& p : problems) {
            add(Code::boot_field_unusual, std::nullopt, p.message);
        }
        if (!primary) {
            res_.model.boot_primary_wrong = backup.has_value();
            add(Code::boot_primary_invalid, std::nullopt,
                std::format("the primary boot sector is invalid: {}{}", primary.error().message,
                            backup ? "; the backup boot sector is valid" : ""),
                backup.has_value());
        } else if (choice.use_backup) {
            // Volume::open reports this finding.
            res_.model.boot_primary_wrong = true;
        }
        if (!backup) {
            res_.model.boot_backup_wrong = primary.has_value();
            add(Code::boot_backup_invalid, std::nullopt,
                std::format("the backup boot sector (offset {}) is invalid: {}", sectors->backup_offset,
                            backup.error().message),
                primary.has_value());
        } else if (primary && !choice.use_backup && !boot_fields_equal(sectors->primary, sectors->backup)) {
            res_.model.boot_backup_wrong = true;
            add(Code::boot_backup_mismatch, std::nullopt, "the backup boot sector differs from the primary boot sector",
                true);
        }

        auto vol = Volume::open(dev_);
        if (!vol) {
            add(Code::mft_unreadable, std::nullopt, std::format("cannot open the volume: {}", vol.error().message));
            add(Code::check_aborted, std::nullopt, "the check cannot continue without a readable $MFT");
            return false;
        }
        vol_ = std::move(*vol);
        for (auto f : vol_->open_findings()) {
            if (f.code == Code::boot_primary_invalid && res_.model.boot_primary_wrong) {
                f.repairable = true;
            }
            sink_.add(std::move(f));
        }
        res_.volume.boot = vol_->boot();
        res_.stats.total_clusters = vol_->cluster_count();
        res_.stats.cluster_size = vol_->cluster_size();
        nrec_ = vol_->mft_record_count();
        res_.stats.records_total = nrec_;
        // The runs of $MFT can map fewer records than its size. The records after the cut are
        // not known, but they can be in use. Do not delete their names or their clusters.
        mft_end_ = std::max(nrec_, vol_->mft_data().data_size / vol_->record_size());
        // A run of $MFT that does not hold $MFT records (for example one that points to the wrong
        // clusters) gives records that read as free or as damage. Their content is not known.
        bad_mft_ranges_ = vol_->bad_mft_record_ranges();
        for (const auto& [first, end] : bad_mft_ranges_) {
            add(Code::mft_system_record_bad, sysfile::mft,
                std::format("$MFT records {} to {} are in a run that does not hold $MFT records; their content is "
                            "not known",
                            first, end - 1));
        }

        if (auto r0 = vol_->mft_record_in_use(); r0) {
            if (auto bm = vol_->read_attribute(r0->record, AttrType::bitmap); bm) {
                mft_bitmap_ = std::move(*bm);
            } else {
                add(Code::mft_system_record_bad, sysfile::mft,
                    std::format("cannot read the $MFT bitmap: {}", bm.error().message));
            }
        }
        if (mft_bitmap_.size() * 8 < nrec_) {
            add(Code::mft_system_record_bad, sysfile::mft,
                std::format("the $MFT bitmap has {} bits for {} records", mft_bitmap_.size() * 8, nrec_), true);
            res_.model.mft_bitmap_wrong = true;
        }
        check_mirror();
        check_volume_file();
        check_logfile();
        check_attrdef();
        progress(Stage::boot, 1, 1);
        return true;
    }

    void check_mirror() {
        auto rec = vol_->read_record(sysfile::mftmirr);
        if (!rec || !rec->record.in_use()) {
            add(Code::mftmirr_unreadable, sysfile::mftmirr, "cannot read the $MFTMirr file record");
            return;
        }
        const auto* data = rec->record.find(AttrType::data);
        if (data == nullptr || data->resident) {
            add(Code::mftmirr_unreadable, sysfile::mftmirr, "$MFTMirr has no non-resident $DATA attribute");
            return;
        }
        const u32 rs = vol_->record_size();
        const u64 count = std::max<u64>(1, std::min<u64>(data->data_size / rs, mirror_records));
        auto mirror = vol_->read_runs(data->runs, 0, static_cast<std::size_t>(count * rs));
        if (!mirror) {
            add(Code::mftmirr_unreadable, sysfile::mftmirr,
                std::format("cannot read $MFTMirr: {}", mirror.error().message));
            return;
        }
        for (u64 i = 0; i < count; ++i) {
            auto primary = vol_->read_record_raw(i);
            if (!primary) {
                continue;
            }
            Bytes a = std::move(*primary);
            Bytes b(mirror->begin() + static_cast<std::ptrdiff_t>(i * rs),
                    mirror->begin() + static_cast<std::ptrdiff_t>((i + 1) * rs));
            const bool fa = apply_fixups(a).has_value();
            const bool fb = apply_fixups(b).has_value();
            bool same = fa && fb;
            if (same) {
                // Compare all bytes except the update sequence array. The array can be different in the copy.
                const u16 usa_off = get<u16>(a, 4);
                const u16 usa_cnt = get<u16>(a, 6);
                for (std::size_t k = 0; k < rs && same; ++k) {
                    if (k >= usa_off && k < usa_off + 2U * usa_cnt) {
                        continue;
                    }
                    same = a[k] == b[k];
                }
            }
            if (!same) {
                const bool fixable = fa || vol_->used_mft_mirror();
                res_.model.mftmirr_wrong = res_.model.mftmirr_wrong || fixable;
                add(Code::mftmirr_mismatch, i, std::format("$MFTMirr copy of record {} differs from $MFT", i), fixable);
            }
        }
    }

    void check_volume_file() {
        // The serial number is in the boot sector. The undo file uses it to know the volume, also
        // when $Volume is damaged.
        res_.volume.serial = vol_->boot().serial;
        auto rec = vol_->read_record(sysfile::volume);
        if (!rec || !rec->record.in_use()) {
            add(Code::volume_info_missing, sysfile::volume, "cannot read the $Volume file record");
            return;
        }
        if (const auto* n = rec->record.find(AttrType::volume_name); n != nullptr && n->resident) {
            res_.volume.label = to_utf8(read_utf16(n->value, 0, n->value.size() / 2));
        }
        const auto* vi = rec->record.find(AttrType::volume_information);
        auto info = vi != nullptr && vi->resident ? VolumeInformation::parse(vi->value)
                                                  : Result<VolumeInformation>(fail(Errc::corrupt, "missing"));
        if (!info) {
            add(Code::volume_info_missing, sysfile::volume, "$Volume has no valid $VOLUME_INFORMATION attribute");
            return;
        }
        res_.volume.major = info->major;
        res_.volume.minor = info->minor;
        res_.volume.flags = info->flags;
        if (info->major != 3 || info->minor > 1) {
            add(Code::volume_version_unsupported, sysfile::volume,
                std::format("NTFS version {}.{} is not supported (only 3.0 and 3.1)", info->major, info->minor));
        }
        if ((info->flags & volume_flags::dirty) != 0) {
            add(Code::volume_dirty, sysfile::volume, "the volume is marked dirty", true);
        }
    }

    void check_logfile() {
        auto rec = vol_->read_record(sysfile::logfile);
        if (!rec || !rec->record.in_use()) {
            add(Code::logfile_invalid, sysfile::logfile, "cannot read the $LogFile file record");
            return;
        }
        const auto* data = rec->record.find(AttrType::data);
        if (data == nullptr || data->resident) {
            add(Code::logfile_invalid, sysfile::logfile, "$LogFile has no non-resident $DATA attribute");
            return;
        }
        // Read both restart pages. A restart page can be as large as 64 KiB.
        auto head = vol_->read_runs(data->runs, 0, static_cast<std::size_t>(std::min<u64>(data->data_size, 2 * 65536)));
        if (!head) {
            add(Code::logfile_invalid, sysfile::logfile, std::format("cannot read $LogFile: {}", head.error().message));
            return;
        }
        res_.volume.log = inspect_logfile(*head);
        switch (res_.volume.log.state) {
        case LogFileState::unclean: add(Code::logfile_unclean, sysfile::logfile, res_.volume.log.detail); break;
        case LogFileState::invalid: add(Code::logfile_invalid, sysfile::logfile, res_.volume.log.detail); break;
        default: break;
        }
    }

    void check_attrdef() {
        auto rec = vol_->read_record(sysfile::attrdef);
        if (!rec || !rec->record.in_use()) {
            add(Code::attrdef_invalid, sysfile::attrdef, "cannot read the $AttrDef file record");
            return;
        }
        auto data = vol_->read_attribute(rec->record, AttrType::data, {}, 1ULL << 20);
        if (!data || data->empty() || data->size() % 0xA0 != 0) {
            add(Code::attrdef_invalid, sysfile::attrdef, "the $AttrDef table has an invalid size");
            return;
        }
        bool has_data = false;
        for (std::size_t off = 0; off + 0xA0 <= data->size(); off += 0xA0) {
            has_data = has_data || get<u32>(*data, off + 0x80) == static_cast<u32>(AttrType::data);
        }
        if (!has_data) {
            add(Code::attrdef_invalid, sysfile::attrdef, "the $AttrDef table has no $DATA entry");
        }
    }

    // Stage 1: the file records.
    void stage_records() {
        auto& files = res_.model.files;
        files.assign(nrec_, FileInfo{});
        constexpr u64 chunk = 1024;
        const u64 chunks = div_ceil(nrec_, chunk);
        std::atomic<u64> done{0};
        const u32 rs = vol_->record_size();
        parallel_for(chunks, threads_, [&](u64 c) {
            const u64 first = c * chunk;
            const u64 count = std::min(chunk, nrec_ - first);
            std::vector<Finding> local;
            auto raw = vol_->read_runs(vol_->mft_runs(), first * rs, static_cast<std::size_t>(count * rs));
            if (!raw) {
                // Read the records one at a time. Then a bad sector does not hide the other records.
                for (u64 i = 0; i < count; ++i) {
                    if (in_bad_mft_run(first + i)) {
                        files[first + i].state = RecordState::unreadable;
                        continue;
                    }
                    auto one = first + i == sysfile::mft && vol_->used_mft_mirror()
                                   ? dev_.read_bytes(vol_->boot().mftmirr_lcn * vol_->cluster_size(), rs)
                                   : vol_->read_record_raw(first + i);
                    if (!one) {
                        if (test_bit(mft_bitmap_, first + i)) {
                            // A read error is not damage in the record: the repair must not free
                            // it. A system record that cannot be read stops a mount.
                            const u64 n = first + i;
                            files[n].state = RecordState::unreadable;
                            local.push_back(make_finding(
                                n < sysfile::first_user ? Code::mft_system_record_bad : Code::record_unreadable, n,
                                std::format("cannot read the record: {}", one.error().message)));
                        }
                        continue;
                    }
                    scan_record(first + i, *one, local);
                }
            } else {
                for (u64 i = 0; i < count; ++i) {
                    if (in_bad_mft_run(first + i)) {
                        files[first + i].state = RecordState::unreadable;
                        continue;
                    }
                    Bytes one(raw->begin() + static_cast<std::ptrdiff_t>(i * rs),
                              raw->begin() + static_cast<std::ptrdiff_t>((i + 1) * rs));
                    // The volume uses the $MFTMirr copy of record 0. The repair restores record 0
                    // from it, so the clusters of $MFT are the clusters that the copy gives.
                    if (first + i == sysfile::mft && vol_->used_mft_mirror()) {
                        if (auto m = dev_.read_bytes(vol_->boot().mftmirr_lcn * vol_->cluster_size(), rs); m) {
                            one = std::move(*m);
                        }
                    }
                    scan_record(first + i, one, local);
                }
            }
            for (auto& f : local) {
                annotate(f);
            }
            sink_.add_all(local);
            progress(Stage::records, done.fetch_add(count) + count, nrec_);
        });
        merge_extensions();
        check_base_records();
    }

    void annotate(Finding& f) {
        if (!f.record) {
            return;
        }
        const u64 n = *f.record;
        std::scoped_lock lock(model_mutex_);
        auto& m = res_.model;
        switch (f.code) {
        case Code::attr_instance_too_large:
        case Code::attr_instance_duplicate:
        case Code::attr_order_invalid:
        case Code::record_number_mismatch:
            m.records_to_rewrite.insert(n);
            f.repairable = true;
            break;
        case Code::attr_header_invalid:
        case Code::attr_runlist_invalid:
        case Code::attr_runlist_out_of_volume:
        case Code::attr_sizes_invalid:
        case Code::attr_unknown_type:
        case Code::attr_value_invalid:
            if (!is_system_record(n)) {
                m.records_to_rewrite.insert(n);
                f.repairable = true;
            }
            break;
        case Code::record_fixup_failed:
        case Code::record_magic_invalid:
        case Code::record_marked_baad:
        case Code::record_header_invalid:
            if (!is_system_record(n)) {
                m.records_to_free.insert(n);
                f.repairable = true;
            }
            break;
        case Code::mft_bitmap_mismatch_used:
        case Code::mft_bitmap_mismatch_free:
            m.mft_bitmap_wrong = true;
            f.repairable = true;
            break;
        default: break;
        }
    }

    void scan_record(u64 n, Bytes& raw, std::vector<Finding>& out) {
        auto& fi = res_.model.files[n];
        const bool bit = test_bit(mft_bitmap_, n);
        const u32 magic = get<u32>(raw, 0);
        const u16 hdr_flags = get<u16>(raw, 0x16);
        const bool claims_use = bit || (magic == magic_file && (hdr_flags & record_flags::in_use) != 0);
        auto corrupt = [&](Code c, std::string msg) {
            if (!claims_use) {
                return;
            }
            fi.state = RecordState::corrupt;
            if (is_system_record(n) && n < sysfile::first_user) {
                out.push_back(make_finding(Code::mft_system_record_bad, n,
                                           std::format("system file record {} is corrupt: {}", n, msg)));
            } else {
                out.push_back(make_finding(c, n, std::format("file record segment {} is corrupt: {}", n, msg)));
            }
        };
        if (magic == 0) {
            // Also a bit of the other copy of record 0: the bitmap of the copy in use can be damaged.
            // A record after the end of both bitmaps has no bit. It can be in use, as in mft_run_bad.
            const bool no_bit = n / 8 >= mft_bitmap_.size() && n / 8 >= vol_->mft_bitmap_any().size();
            fi.zeros_marked_used = bit || no_bit || test_bit(vol_->mft_bitmap_any(), n);
            // Also the records 16 to 23: Windows leaves them as zeros, and reports a bit that marks
            // one in use (see below).
            if (bit && n >= sysfile::first_user) {
                out.push_back(
                    make_finding(Code::mft_bitmap_mismatch_free, n,
                                 std::format("record {} is not in use but the $MFT bitmap marks it used", n)));
            }
            return;
        }
        if (magic == magic_baad) {
            corrupt(Code::record_marked_baad, "it is marked BAAD (a multi-sector transfer failed)");
            return;
        }
        if (magic != magic_file) {
            corrupt(Code::record_magic_invalid, std::format("signature 0x{:08x} is not FILE", magic));
            return;
        }
        // The sequence number is in the first sector, before any fixup. A corrupt record keeps it,
        // so that a stale reference to the record can be found.
        if (raw.size() >= 0x12) {
            fi.sequence = get<u16>(raw, 0x10);
        }
        if (auto s = apply_fixups(raw); !s) {
            corrupt(Code::record_fixup_failed, s.error().message);
            return;
        }
        auto parsed = parse_record(raw, n, vol_->cluster_count());
        if (!parsed) {
            corrupt(Code::record_header_invalid, parsed.error().message);
            return;
        }
        const bool in_use = parsed->record.in_use();
        if (!in_use) {
            fi = file_info_of(*parsed, n, nullptr);
            // The records 16 to 23 are free records that NTFS keeps for later system files. Windows
            // chkdsk reports a bit that marks such a free record used ("The master file table's
            // (MFT) BITMAP attribute is incorrect"), so check them too.
            if (bit && n >= sysfile::first_user) {
                out.push_back(
                    make_finding(Code::mft_bitmap_mismatch_free, n,
                                 std::format("record {} is not in use but the $MFT bitmap marks it used", n)));
            }
            return;
        }
        if (!bit) {
            out.push_back(make_finding(Code::mft_bitmap_mismatch_used, n,
                                       std::format("record {} is in use but the $MFT bitmap marks it free", n)));
        }
        for (const auto& f : parsed->findings) {
            out.push_back(f);
        }
        fi = file_info_of(*parsed, n, &out);
    }

    void merge_extensions() {
        auto& files = res_.model.files;
        for (u64 n = 0; n < nrec_; ++n) {
            auto& f = files[n];
            if (!f.usable() || f.is_base()) {
                continue;
            }
            const u64 b = f.base.record();
            // The base record cannot be read, so it can list this extension. Keep the extension.
            if (unknown_record(b)) {
                continue;
            }
            // When the parse of the base record stopped early, the attribute list can be in the
            // part that was not read. Keep the extension: it can hold the only copy of the data.
            const bool ok = b < nrec_ && files[b].usable() && files[b].is_base() &&
                            files[b].sequence == f.base.sequence() &&
                            (files[b].has_attr_list || !files[b].attrs_complete);
            if (!ok) {
                res_.model.records_to_free.insert(n);
                add(Code::extension_record_orphan, n,
                    std::format("extension record {} belongs to record {}, which does not list it", n, b), true);
                f.extents.clear();
                continue;
            }
            files[b].extensions.push_back(n);
            merge_extension_info(files[b], f);
        }
        // Compare each attribute list with the records that it points to.
        for (u64 n = 0; n < nrec_; ++n) {
            auto& f = files[n];
            if (!f.usable() || !f.is_base() || !f.has_attr_list) {
                continue;
            }
            auto rec = vol_->read_record(n);
            if (!rec) {
                continue;
            }
            auto list = vol_->read_attribute(rec->record, AttrType::attribute_list, {}, 16ULL << 20);
            auto entries =
                list ? parse_attribute_list(*list) : Result<std::vector<AttrListEntry>>(std::unexpected(list.error()));
            if (!entries) {
                add(Code::attr_list_invalid, n, std::format("$ATTRIBUTE_LIST is invalid: {}", entries.error().message),
                    true);
                res_.model.attr_lists_to_rebuild.insert(n);
                continue;
            }
            for (const auto& e : *entries) {
                const u64 t = e.ref.record();
                if (t == n) {
                    // When the parse of the record stopped early, the later attributes are not known.
                    if (!f.attrs_complete) {
                        continue;
                    }
                    const auto* held = find_listed(rec->record, e);
                    const bool present = held != nullptr;
                    if (held != nullptr && wrong_start(*held, e)) {
                        add(Code::attr_list_entry_dangling, n,
                            std::format("$ATTRIBUTE_LIST of record {} gives VCN {} as the start of a {} attribute that "
                                        "starts at VCN {}",
                                        n, e.lowest_vcn, attr_type_name(e.type), held->lowest_vcn),
                            true);
                        res_.model.attr_lists_to_rebuild.insert(n);
                    }
                    if (!present) {
                        add(Code::attr_list_entry_dangling, n,
                            std::format("$ATTRIBUTE_LIST of record {} lists a {} attribute that the record does not "
                                        "have",
                                        n, attr_type_name(e.type)),
                            true);
                        res_.model.attr_lists_to_rebuild.insert(n);
                    }
                    continue;
                }
                const bool listed = std::ranges::find(f.extensions, t) != f.extensions.end();
                // A sequence number of 0 in a list entry means "do not check" (ntfs-3g, Linux).
                if (!listed || (e.ref.sequence() != 0 && files[t].sequence != e.ref.sequence())) {
                    add(Code::attr_list_entry_dangling, n,
                        std::format("$ATTRIBUTE_LIST of record {} points to record {} for a {} attribute, but that "
                                    "record is not a valid extension of it",
                                    n, t, attr_type_name(e.type)),
                        true);
                    res_.model.attr_lists_to_rebuild.insert(n);
                }
            }
            // Each attribute in an extension record must have an entry. NTFS finds an attribute in an
            // extension record only through the list.
            std::map<std::tuple<u64, AttrType, std::u16string_view, u16>, const AttrListEntry*> listed_attrs;
            for (const auto& e : *entries) {
                listed_attrs.emplace(std::tuple{e.ref.record(), e.type, std::u16string_view(e.name), e.instance}, &e);
            }
            // The VCNs of the listed pieces of each non-resident attribute. Two pieces must not hold
            // the same VCN: a reader could read it through either one.
            std::map<std::pair<AttrType, std::u16string>, std::vector<std::pair<u64, u64>>> pieces;
            auto add_piece = [&](u64 t, const Attribute& a) {
                if (!a.resident && a.highest_vcn >= a.lowest_vcn &&
                    listed_attrs.contains({t, a.type, a.name, a.instance})) {
                    pieces[{a.type, a.name}].emplace_back(a.lowest_vcn, a.highest_vcn);
                }
            };
            if (f.attrs_complete) {
                for (const auto& a : rec->record.attrs) {
                    add_piece(n, a);
                }
            }
            for (u64 t : f.extensions) {
                if (!files[t].attrs_complete) {
                    continue;
                }
                auto ext = vol_->read_record(t);
                if (!ext) {
                    continue;
                }
                for (const auto& a : ext->record.attrs) {
                    add_piece(t, a);
                    const auto it = listed_attrs.find({t, a.type, a.name, a.instance});
                    if (it != listed_attrs.end() && wrong_start(a, *it->second)) {
                        add(Code::attr_list_entry_dangling, n,
                            std::format("$ATTRIBUTE_LIST of record {} gives VCN {} as the start of a {} attribute in "
                                        "record {} that starts at VCN {}",
                                        n, it->second->lowest_vcn, attr_type_name(a.type), t, a.lowest_vcn),
                            true, t);
                        res_.model.attr_lists_to_rebuild.insert(n);
                    }
                    if (it == listed_attrs.end()) {
                        add(Code::attr_not_listed, n,
                            std::format("extension record {} has a {} attribute (instance {}) that the "
                                        "$ATTRIBUTE_LIST of record {} does not list",
                                        t, attr_type_name(a.type), a.instance, n),
                            true, t);
                        res_.model.attr_lists_to_rebuild.insert(n);
                    }
                }
            }
            for (auto& [key, vcns] : pieces) {
                std::ranges::sort(vcns);
                for (std::size_t i = 1; i < vcns.size(); ++i) {
                    if (vcns[i].first <= vcns[i - 1].second) {
                        add(Code::attr_list_entry_dangling, n,
                            std::format("$ATTRIBUTE_LIST of record {} lists pieces of a {} attribute whose VCNs "
                                        "overlap ({} to {} and {} to {})",
                                        n, attr_type_name(key.first), vcns[i - 1].first, vcns[i - 1].second,
                                        vcns[i].first, vcns[i].second),
                            true);
                        res_.model.attr_lists_to_rebuild.insert(n);
                        break;
                    }
                }
            }
        }
    }

    static const Attribute* find_listed(const MftRecord& rec, const AttrListEntry& e) {
        const auto it = std::ranges::find_if(rec.attrs, [&](const Attribute& a) {
            return a.type == e.type && a.name == e.name && a.instance == e.instance;
        });
        return it == rec.attrs.end() ? nullptr : &*it;
    }

    // The list gives the first VCN of each piece. A reader that follows the list to find a VCN
    // goes to the wrong piece when the start is wrong.
    static bool wrong_start(const Attribute& a, const AttrListEntry& e) {
        return !a.resident && a.lowest_vcn != e.lowest_vcn;
    }

    void check_base_records() {
        auto& files = res_.model.files;
        for (u64 n = 0; n < nrec_; ++n) {
            auto& f = files[n];
            if (!f.usable() || !f.is_base()) {
                continue;
            }
            ++res_.stats.records_in_use;
            if (!f.has_std_info) {
                add(Code::record_missing_std_info, n, std::format("file {} has no $STANDARD_INFORMATION attribute", n),
                    !is_system_record(n));
                if (!is_system_record(n)) {
                    res_.model.records_to_rewrite.insert(n);
                }
            }
            // Records 12 to 23 are reserved. Windows and mkntfs keep records 12 to 15 in use without a name.
            if (f.names.empty() && n >= sysfile::first_normal) {
                add(Code::record_missing_file_name, n,
                    std::format("there is no NTFS file name attribute in file 0x{:x}", n), !is_system_record(n));
                if (!is_system_record(n)) {
                    res_.model.orphans_to_lost_found.insert(n);
                }
            }
            if (f.has_i30_root != f.is_directory()) {
                add(Code::directory_flag_mismatch, n,
                    f.has_i30_root ? std::format("file {} has a $I30 index but is not marked as a directory", n)
                                   : std::format("file {} is marked as a directory but has no $I30 index", n),
                    !is_system_record(n) || n == sysfile::root);
                if (!is_system_record(n) || n == sysfile::root) {
                    res_.model.records_to_rewrite.insert(n);
                }
            }
            // Windows counts each $FILE_NAME in the link count, a DOS name too: each name has its own
            // entry in the index of the directory. A Win32 and DOS name is one attribute.
            const auto expected = static_cast<u16>(f.names.size());
            const auto links = static_cast<u16>(
                std::ranges::count_if(f.names, [](const NameLink& nl) { return nl.name_space != FileNameSpace::dos; }));
            if (f.is_directory() && links > 1) {
                add(Code::directory_hard_link, n,
                    std::format("directory {} has {} names; a directory can have only one name (and its DOS name)", n,
                                links));
            }
            // On records with an $ATTRIBUTE_LIST, Windows often keeps a link count that is more than the
            // number of names, and its chkdsk does not correct it. This is cleanup, not damage: a check of a
            // good Windows volume must find it clean. A repair still lowers the count.
            if (!f.names.empty() && f.has_attr_list && f.link_count > expected) {
                add(Code::link_count_above_names, n,
                    std::format("file {} has link count {} but {} names", n, f.link_count, expected), true, expected);
                res_.model.records_to_rewrite.insert(n);
            } else if (!f.names.empty() && f.link_count != expected) {
                add(Code::link_count_mismatch, n,
                    std::format("file {} has link count {} but {} names", n, f.link_count, expected), true, expected);
                res_.model.records_to_rewrite.insert(n);
            }
            if (f.is_directory()) {
                ++res_.stats.directories;
            } else {
                ++res_.stats.files;
            }
        }
    }

    // Stage 4: the clusters.
    void stage_clusters() {
        auto& files = res_.model.files;
        const u64 clusters = vol_->cluster_count();
        auto& words = res_.model.computed_bitmap;
        words.assign(div_ceil(clusters, 64), 0);
        std::vector<std::pair<u64, u64>> collisions; // the cluster and the second record that uses it
        auto owner_ok = [&](u64 n) {
            const auto& f = files[n];
            if (!f.usable() || res_.model.records_to_free.contains(n)) {
                return false;
            }
            return f.is_base() || (files[f.base.record()].usable());
        };
        auto& st = res_.stats;
        // The number of cross-links for which the checker looks up the first owner.
        constexpr std::size_t max_owner_searches = 10000;
        // A runlist that cannot be decoded leaves its attribute with no runs. The clusters of
        // that attribute are not known, so they must stay in use.
        if (res_.suppressed.contains(Code::attr_runlist_invalid) ||
            std::ranges::any_of(res_.findings, [](const Finding& f) { return f.code == Code::attr_runlist_invalid; })) {
            res_.model.cluster_owners_unknown = true;
        }
        // The record 0 that the checker reads is not the copy that gives the $MFT runs, or the runs
        // map fewer records than the $MFT size. Then the clusters of $MFT are not known.
        if (mft_end_ > nrec_ || vol_->used_mft_mirror() || vol_->mft_copies_disagree()) {
            res_.model.cluster_owners_unknown = true;
        }
        for (u64 n = 0; n < nrec_; ++n) {
            const auto& f = files[n];
            if (f.state == RecordState::corrupt || f.state == RecordState::unreadable ||
                (f.usable() && !f.attrs_complete)) {
                res_.model.cluster_owners_unknown = true;
            }
            if (!owner_ok(n)) {
                continue;
            }
            for (const auto& e : files[n].extents) {
                if (e.lcn >= clusters || e.length > clusters - e.lcn) {
                    continue;
                }
                u64 dup = 0;
                if (set_range(words, e.lcn, e.length, &dup) != 0) {
                    if (collisions.size() < max_owner_searches) {
                        collisions.emplace_back(dup, n);
                    } else {
                        // Past the limit, the first owner is not looked up. The finding and the
                        // repair still include the cross-link.
                        const bool fixable = n >= sysfile::first_user;
                        if (fixable) {
                            res_.model.records_cross_linked.insert(n);
                        }
                        add(Code::cluster_cross_linked, n,
                            std::format("cluster {} is used by file {} and by another file (cross-linked)", dup, n),
                            fixable, dup);
                    }
                }
                switch (e.kind) {
                case ExtentKind::data: st.file_clusters += e.length; break;
                case ExtentKind::index: st.index_clusters += e.length; break;
                case ExtentKind::system: st.system_clusters += e.length; break;
                case ExtentKind::logfile: st.logfile_clusters += e.length; break;
                case ExtentKind::bad: st.bad_clusters += e.length; break;
                }
            }
        }
        // Find the first owner of each shared cluster in one pass over the extents. A search
        // for each collision took hours on a large volume with many collisions.
        std::vector<std::pair<u64, std::size_t>> wanted; // the cluster and the index in collisions
        for (std::size_t i = 0; i < collisions.size(); ++i) {
            wanted.emplace_back(collisions[i].first, i);
        }
        std::ranges::sort(wanted);
        std::vector<u64> first_owners(collisions.size(), ~u64{0});
        for (u64 n = 0; n < nrec_ && !wanted.empty(); ++n) {
            if (!owner_ok(n)) {
                continue;
            }
            for (const auto& e : files[n].extents) {
                auto it = std::ranges::lower_bound(wanted, std::pair<u64, std::size_t>{e.lcn, 0});
                for (; it != wanted.end() && it->first - e.lcn < e.length; ++it) {
                    if (first_owners[it->second] == ~u64{0} && collisions[it->second].second != n) {
                        first_owners[it->second] = n;
                    }
                }
            }
        }
        for (std::size_t i = 0; i < collisions.size(); ++i) {
            const auto [cluster, second] = collisions[i];
            const u64 first_owner = first_owners[i] == ~u64{0} ? second : first_owners[i];
            // As chkdsk does, the repair gives the second user file its own copy of the clusters.
            const bool fixable = second >= sysfile::first_user;
            if (fixable) {
                res_.model.records_cross_linked.insert(second);
            }
            add(Code::cluster_cross_linked, second,
                std::format("cluster {} is used by file {} and by file {} (cross-linked)", cluster, first_owner,
                            second),
                fixable, cluster, first_owner);
        }
        compare_bitmap(words, clusters);
        check_bad_clusters();
    }

    void compare_bitmap(std::vector<u64>& words, u64 clusters) {
        const bool keep_disk_bits = res_.model.cluster_owners_unknown;
        auto rec = vol_->read_record(sysfile::bitmap);
        if (!rec || !rec->record.in_use()) {
            add(Code::bitmap_size_invalid, sysfile::bitmap, "cannot read the $Bitmap file record");
            return;
        }
        auto view = vol_->attribute(rec->record, AttrType::data);
        if (!view) {
            add(Code::bitmap_size_invalid, sysfile::bitmap, std::format("$Bitmap: {}", view.error().message));
            return;
        }
        const u64 needed = div_ceil(clusters, 8);
        // The parser fills data_size only for a non-resident attribute.
        const u64 have = view->first.resident ? view->first.value.size() : view->first.data_size;
        if (have < needed) {
            add(Code::bitmap_size_invalid, sysfile::bitmap,
                std::format("$Bitmap holds {} bytes; the volume needs {}", have, needed));
            return;
        }
        u64 used_free = 0;
        u64 free_used = 0;
        u64 kept_unowned = 0;
        u64 free_bitmap = 0;
        u64 free_computed = 0;
        std::vector<std::pair<u64, u64>> used_free_ranges;
        constexpr u64 chunk_bytes = 8ULL << 20;
        for (u64 off = 0; off < needed; off += chunk_bytes) {
            const u64 len = std::min(chunk_bytes, needed - off);
            auto data = view->first.resident
                            ? Result<Bytes>(Bytes(view->first.value.begin() + static_cast<std::ptrdiff_t>(off),
                                                  view->first.value.begin() + static_cast<std::ptrdiff_t>(off + len)))
                            : vol_->read_runs(view->runs, off, static_cast<std::size_t>(len));
            if (!data) {
                add(Code::bitmap_size_invalid, sysfile::bitmap,
                    std::format("cannot read $Bitmap: {}", data.error().message));
                return;
            }
            for (u64 i = 0; i < len * 8; ++i) {
                const u64 c = off * 8 + i;
                if (c >= clusters) {
                    break;
                }
                const bool disk = ((static_cast<unsigned>((*data)[i / 8]) >> (i % 8)) & 1U) != 0;
                if (disk && keep_disk_bits) {
                    kept_unowned += ((words[c / 64] >> (c % 64)) & 1U) == 0 ? 1U : 0U;
                    words[c / 64] |= u64{1} << (c % 64);
                }
                const bool real = ((words[c / 64] >> (c % 64)) & 1U) != 0;
                free_bitmap += disk ? 0 : 1;
                free_computed += real ? 0 : 1;
                if (real && !disk) {
                    if (!used_free_ranges.empty() &&
                        used_free_ranges.back().first + used_free_ranges.back().second == c) {
                        ++used_free_ranges.back().second;
                    } else if (used_free_ranges.size() < 16) {
                        used_free_ranges.emplace_back(c, 1);
                    }
                    ++used_free;
                } else if (!real && disk) {
                    ++free_used;
                }
            }
        }
        res_.stats.free_clusters_bitmap = free_bitmap;
        res_.stats.free_clusters_computed = free_computed;
        // Some clusters have no known owner, because a record or a runlist cannot be read. They
        // stay in use, so that no data can be lost. Say so, because lost free space is then hidden.
        if (kept_unowned > 0) {
            add(Code::bitmap_free_space_unchecked, sysfile::bitmap,
                std::format("{} clusters marked in use have no known owner. They stay in use, because a file "
                            "record or a runlist that cannot be read can own them.",
                            kept_unowned));
        }
        if (used_free > 0) {
            std::string ranges;
            for (const auto& [s, l] : used_free_ranges) {
                ranges += std::format(" {}+{}", s, l);
            }
            res_.model.cluster_bitmap_wrong = true;
            add(Code::bitmap_used_marked_free, sysfile::bitmap,
                std::format("{} clusters in use are marked free in $Bitmap (first ranges:{})", used_free, ranges), true,
                used_free);
        }
        if (free_used > 0) {
            res_.model.cluster_bitmap_wrong = true;
            add(Code::bitmap_free_marked_used, sysfile::bitmap,
                std::format("free space marked as allocated in the volume bitmap: {} clusters", free_used), true,
                free_used);
        }
    }

    // Stage 2: the file names and the indexes.
    struct IndexedName {
        u64 dir;
        FileNameSpace ns;
        std::u16string name;
    };

    // Windows with Fast Startup or hibernation keeps the volume mounted in the saved memory image
    // (\hiberfil.sys). When it resumes, it writes its cached metadata back over any change. As
    // ntfs-3g does, report a hiberfil.sys that starts with "hibr" (in any case).
    // Windows writes "hibr" at the start of hiberfil.sys when it hibernates, or when it shuts down
    // with Fast Startup. When the start of the file cannot be read, assume that Windows is
    // hibernated: a repair of a hibernated volume is lost when Windows resumes.
    void check_hibernation() {
        const auto& files = res_.model.files;
        auto hiberfil = [](std::u16string_view name) {
            if (name.size() != 12) {
                return false;
            }
            std::string ascii;
            for (char16_t c : name) {
                ascii += static_cast<char>(c < 0x80 ? std::tolower(static_cast<int>(c)) : '?');
            }
            return ascii == "hiberfil.sys";
        };
        // The names of a record that cannot be read or is corrupt are not known. The root index
        // can still give its name.
        // When entries of the root index can be missing, a record that cannot be read can be
        // hiberfil.sys. Then the state is not known, unless a readable record has the name.
        bool root_complete = false;
        if (auto root = vol_->read_record(sysfile::root); root) {
            std::set<u64> broken;
            bool backed = false; // a corrupt record with the sequence number of the entry
            const auto walk = walk_index(*vol_, root->record, u"$I30");
            // An old entry in a block that no node points to matters only when it is hiberfil.sys.
            root_complete = walk.complete && std::ranges::none_of(walk.stale, [&](const IndexEntry& e) {
                                auto key = FileNameAttr::parse(e.key);
                                return !key || hiberfil(key->name);
                            });
            for (const auto& e : walk.entries) {
                auto key = FileNameAttr::parse(e.key);
                const u64 t = e.file_ref().record();
                // A corrupt record with another sequence number is not the file of a stale entry.
                const bool same = e.file_ref().sequence() == 0 || t >= nrec_ || files[t].sequence == 0 ||
                                  files[t].sequence == e.file_ref().sequence();
                if (key && hiberfil(key->name) &&
                    (unknown_record(t) || (t < nrec_ && files[t].state == RecordState::corrupt && same))) {
                    broken.insert(t);
                    // A stale entry can name a record that cannot be read, or a corrupt record of
                    // another file. Only a matching sequence number shows that hiberfil.sys is there.
                    backed = backed || (t < nrec_ && files[t].state == RecordState::corrupt &&
                                        e.file_ref().sequence() != 0 && files[t].sequence == e.file_ref().sequence());
                }
            }
            res_.model.hiberfil_found = res_.model.hiberfil_found || backed;
            for (u64 t : broken) {
                res_.model.hibernated = true;
                add(Code::volume_hibernated, t,
                    std::format("the file record of hiberfil.sys ({}) cannot be read, so the check cannot tell if "
                                "Windows is hibernated; it assumes that it is",
                                t));
            }
        }
        if (!root_complete && !res_.model.hibernated) {
            auto named_here = [&](const FileInfo& f) {
                return f.usable() && f.is_base() && std::ranges::any_of(f.names, [&](const NameLink& nl) {
                           return nl.parent.record() == sysfile::root && hiberfil(nl.name);
                       });
            };
            const bool found = std::ranges::any_of(files, named_here);
            // A record that can be hiberfil.sys: it cannot be read or is corrupt. Both states need
            // a record in use (its $MFT bitmap bit, or the in-use flag of a corrupt record). The
            // readable bytes of a corrupt record must hold the name; when they do not, the record
            // is not hiberfil.sys.
            auto can_be_hiberfil = [&](u64 n) {
                const auto& f = files[n];
                if (f.state != RecordState::unreadable && f.state != RecordState::corrupt) {
                    return false;
                }
                if (f.state == RecordState::corrupt) {
                    auto raw = vol_->read_runs(vol_->mft_runs(), n * vol_->record_size(), vol_->record_size());
                    return !raw || holds_hiberfil_name(*raw);
                }
                return true;
            };
            // The records after a cut of the $MFT runs are not known.
            std::optional<u64> lost;
            if (mft_end_ > nrec_) {
                lost = nrec_;
            }
            for (u64 n = sysfile::first_user; n < nrec_ && !lost; ++n) {
                if (can_be_hiberfil(n)) {
                    lost = n;
                }
            }
            if (!found && lost) {
                res_.model.hibernated = true;
                add(Code::volume_hibernated, sysfile::root,
                    std::format("the root index cannot be read in full and record {} cannot be read, so the check "
                                "cannot tell if Windows is hibernated; it assumes that it is",
                                *lost));
            }
        }
        for (u64 n = sysfile::first_user; n < nrec_; ++n) {
            const auto& f = files[n];
            if (!f.usable() || !f.is_base()) {
                continue;
            }
            const bool named = std::ranges::any_of(
                f.names, [&](const NameLink& nl) { return nl.parent.record() == sysfile::root && hiberfil(nl.name); });
            if (!named) {
                continue;
            }
            res_.model.hiberfil_found = true;
            auto unknown = [&](std::string_view why) {
                res_.model.hibernated = true;
                add(Code::volume_hibernated, n,
                    std::format("hiberfil.sys cannot be read ({}), so the check cannot tell if Windows is "
                                "hibernated; it assumes that it is",
                                why));
            };
            auto rec = vol_->read_record(n);
            if (!rec) {
                unknown(rec.error().message);
                continue;
            }
            auto view = vol_->attribute(rec->record, AttrType::data);
            if (!view) {
                unknown("it has no $DATA attribute");
                continue;
            }
            const auto& data = view->first;
            if (data.data_size == 0 && (!data.resident || data.value.empty())) {
                continue; // an empty file holds no hibernation image
            }
            if ((data.flags & attr_flags::compression_mask) != 0) {
                unknown("it is compressed");
                continue;
            }
            if (!data.resident && data.initialized_size < 4) {
                continue; // the bytes after the initialized size read as zero
            }
            if (!data.resident && (view->runs.empty() || view->runs.front().sparse())) {
                unknown("its first cluster is sparse");
                continue;
            }
            auto head =
                data.resident
                    ? Result<Bytes>(Bytes(data.value.begin(),
                                          data.value.begin() +
                                              static_cast<std::ptrdiff_t>(std::min<std::size_t>(4, data.value.size()))))
                    : vol_->read_runs(view->runs, 0, 4);
            if (!head) {
                unknown(head.error().message);
                continue;
            }
            if (head->size() < 4) {
                continue; // too short for a hibernation image
            }
            std::string magic;
            for (std::size_t i = 0; i < 4; ++i) {
                magic += static_cast<char>(std::tolower(static_cast<int>((*head)[i])));
            }
            if (magic == "hibr") {
                res_.model.hibernated = true;
                res_.model.hibernation_proven = true;
                add(Code::volume_hibernated, n,
                    "Windows is hibernated or used Fast Startup (hiberfil.sys starts with \"hibr\"), so the volume is "
                    "still in use by Windows");
            }
        }
    }

    void stage_names() {
        check_hibernation();
        auto& files = res_.model.files;
        std::vector<u64> dirs;
        for (u64 n = 0; n < nrec_; ++n) {
            if (files[n].usable() && files[n].is_base() && files[n].has_i30_root) {
                dirs.push_back(n);
            }
        }
        std::vector<std::vector<IndexedName>> indexed(nrec_);
        std::vector<std::vector<u64>> children(nrec_);
        std::mutex mu;
        std::atomic<u64> done{0};
        std::atomic<u64> entries_total{0};
        parallel_for(dirs.size(), threads_, [&](u64 di) {
            const u64 d = dirs[di];
            std::vector<Finding> local;
            std::vector<std::pair<u64, IndexedName>> ok;
            bool rebuild = false;
            auto rec = vol_->read_record(d);
            if (!rec) {
                {
                    std::scoped_lock lock(mu);
                    res_.model.names_complete = false;
                }
                add(Code::record_unreadable, d,
                    std::format("cannot read directory {} to check its index: {}", d, rec.error().message));
                progress(Stage::names, ++done, dirs.size());
                return;
            }
            auto walk = walk_index(*vol_, rec->record, u"$I30");
            if (!walk.structure_ok || !walk.findings.empty()) {
                rebuild = true;
            }
            std::vector<u64> zero_named;
            for (const auto* list : {&walk.entries, &walk.stale}) {
                for (const auto& e : *list) {
                    const u64 t = e.file_ref().record();
                    if (t < nrec_ && files[t].zeros_marked_used) {
                        zero_named.push_back(t);
                    }
                }
            }
            for (auto& f : walk.findings) {
                f.repairable = true;
                local.push_back(std::move(f));
            }
            entries_total += walk.entries.size();
            std::unordered_set<std::u16string> seen;
            std::unordered_set<std::u16string> seen_upper;
            std::vector<IndexEntry> kept;
            std::vector<std::pair<u64, u64>> names;
            const Upcase& up = vol_->upcase();
            for (const auto& e : walk.entries) {
                const FileRef ref = e.file_ref();
                const u64 t = ref.record();
                auto key = FileNameAttr::parse(e.key);
                auto bad = [&](Code c, std::string msg) {
                    auto f = make_finding(c, d, std::move(msg), t);
                    f.repairable = true;
                    local.push_back(std::move(f));
                    rebuild = true;
                };
                if (!key) {
                    bad(Code::index_entry_invalid,
                        std::format("index $I30 of directory {} has an entry with an invalid "
                                    "key: {}",
                                    d, key.error().message));
                    continue;
                }
                if (key->parent.record() == d && key->name_space != FileNameSpace::dos && names_a_file(t, ref)) {
                    names.emplace_back(name_hash(d, key->name, t), t);
                }
                const std::string nm = to_utf8(key->name);
                if (key->parent.record() != d) {
                    bad(Code::index_entry_invalid,
                        std::format("index entry {} in index $I30 of file {} says its parent is {}", nm, d,
                                    key->parent.record()));
                    continue;
                }
                if (unknown_record(t)) {
                    // The record cannot be read, so its names are not known. Keep the entry.
                    kept.push_back(e);
                    continue;
                }
                if (t >= nrec_ || files[t].state != RecordState::in_use) {
                    bad(Code::index_entry_target_free,
                        std::format("index entry {} in index $I30 of file {} points to file {}, which is not in use",
                                    nm, d, t));
                    continue;
                }
                if (files[t].sequence != ref.sequence()) {
                    bad(Code::index_entry_sequence_mismatch,
                        std::format("index entry {} in index $I30 of file {} points to file {} with sequence {}, but "
                                    "the file has sequence {}",
                                    nm, d, t, ref.sequence(), files[t].sequence));
                    continue;
                }
                if (!files[t].is_base()) {
                    bad(Code::index_entry_invalid,
                        std::format("index entry {} in index $I30 of file {} points to extension record {}", nm, d, t));
                    continue;
                }
                const bool has_name = std::ranges::any_of(files[t].names, [&](const NameLink& nl) {
                    return nl.parent.record() == d && nl.name_space == key->name_space && nl.name == key->name;
                });
                if (!has_name) {
                    bad(Code::index_entry_name_missing,
                        std::format("unable to locate the file name attribute of index entry {} of index $I30 with "
                                    "parent 0x{:x} in file 0x{:x}",
                                    nm, d, t));
                    continue;
                }
                std::u16string id = key->name;
                id.push_back(static_cast<char16_t>(key->name_space));
                if (!seen.insert(id).second) {
                    bad(Code::index_entry_duplicate,
                        std::format("index $I30 of file {} has entry {} more than once", d, nm));
                    continue;
                }
                // Windows finds a Win32 name without regard to case. Two Win32 names that differ only in
                // case cannot both be opened. POSIX names (from Linux) can differ only in case.
                if (key->name_space == FileNameSpace::win32 || key->name_space == FileNameSpace::win32_and_dos) {
                    std::u16string upper(key->name.size(), u'\0');
                    std::ranges::transform(key->name, upper.begin(), [&](char16_t c) { return up.up(c); });
                    if (!seen_upper.insert(std::move(upper)).second) {
                        local.push_back(make_finding(Code::file_name_case_duplicate, d,
                                                     std::format("directory {} has more than one Win32 name {} (the "
                                                                 "names differ only in case)",
                                                                 d, nm),
                                                     t));
                    }
                }
                const bool key_dir = (key->file_attributes & file_attr::dup_file_name_index_present) != 0;
                if (key_dir != files[t].is_directory()) {
                    bad(Code::index_entry_dupinfo_stale,
                        std::format("index entry {} in index $I30 of file {} has a wrong directory flag", nm, d));
                }
                ok.emplace_back(t, IndexedName{d, key->name_space, key->name});
            }
            std::scoped_lock lock(mu);
            for (auto& [t, in] : ok) {
                children[d].push_back(t);
                indexed[t].push_back(std::move(in));
            }
            if (!kept.empty()) {
                res_.model.entries_to_keep[d] = std::move(kept);
            }
            res_.model.names.insert(res_.model.names.end(), names.begin(), names.end());
            res_.model.zero_records_named.insert(zero_named.begin(), zero_named.end());
            if (!walk.complete) {
                res_.model.names_complete = false;
            }
            if (rebuild) {
                res_.model.dirs_to_rebuild.insert(d);
            }
            sink_.add_all(local);
            progress(Stage::names, ++done, dirs.size());
        });
        res_.stats.index_entries = entries_total;
        std::ranges::sort(res_.model.names);
        if (!vol_->bad_mft_record_ranges().empty() || mft_end_ > nrec_ ||
            std::ranges::any_of(files, [](const FileInfo& f) {
                return f.state == RecordState::corrupt || f.state == RecordState::unreadable;
            })) {
            res_.model.names_complete = false;
        }

        // Each name must be in the index of its parent directory.
        for (u64 n = 0; n < nrec_; ++n) {
            const auto& f = files[n];
            if (!f.usable() || !f.is_base()) {
                continue;
            }
            for (const auto& nl : f.names) {
                const u64 p = nl.parent.record();
                if (unknown_record(p)) {
                    continue; // the parent cannot be read, so its index is not known
                }
                if (n == sysfile::root) {
                    if (p != sysfile::root) {
                        add(Code::file_name_parent_invalid, n, "the root directory is not its own parent");
                    }
                    continue;
                }
                const bool parent_ok = p < nrec_ && files[p].usable() && files[p].is_base() && files[p].has_i30_root &&
                                       files[p].sequence == nl.parent.sequence();
                if (!parent_ok) {
                    res_.model.orphans_to_lost_found.insert(n);
                    add(Code::file_name_parent_invalid, n,
                        std::format("file {} ({}) has parent {} with sequence {}, which is not a valid directory", n,
                                    to_utf8(nl.name), p, nl.parent.sequence()),
                        !is_system_record(n), p);
                    continue;
                }
                // Windows chkdsk says that such a name is invalid, or that it has a minor error.
                if (correct_namespace(f, nl.parent, nl.name_space, nl.name) != nl.name_space) {
                    res_.model.names_bad_namespace.insert(n);
                    res_.model.dirs_to_rebuild.insert(p);
                    if (nl.name_space == FileNameSpace::win32_and_dos) {
                        add(Code::file_name_dos_invalid, n,
                            std::format("file 0x{:x} has the name {} in the Win32 and DOS namespace, but the name is "
                                        "not a valid 8.3 name",
                                        n, to_utf8(nl.name)),
                            true, p);
                    } else {
                        add(Code::file_name_dos_missing, n,
                            std::format("file 0x{:x} has the Win32 name {}, but no DOS name in the same directory", n,
                                        to_utf8(nl.name)),
                            true, p);
                    }
                }
                const bool found = std::ranges::any_of(indexed[n], [&](const IndexedName& in) {
                    return in.dir == p && in.ns == nl.name_space && in.name == nl.name;
                });
                if (!found) {
                    res_.model.dirs_to_rebuild.insert(p);
                    add(Code::file_name_not_indexed, n,
                        std::format("file 0x{:x} ({}) is not in the index of its directory 0x{:x} (an orphan)", n,
                                    to_utf8(nl.name), p),
                        true, p);
                }
            }
        }

        // The root directory must lead to each directory.
        std::vector<bool> reached(nrec_, false);
        std::deque<u64> queue{sysfile::root};
        if (sysfile::root < nrec_) {
            reached[sysfile::root] = true;
        }
        // The path to a directory whose parent cannot be read is not known. Count the directory
        // as reached, so that it and the directories in it stay where they are.
        for (u64 d : dirs) {
            if (std::ranges::any_of(files[d].names,
                                    [&](const NameLink& nl) { return unknown_record(nl.parent.record()); })) {
                reached[d] = true;
                queue.push_back(d);
            }
        }
        while (!queue.empty()) {
            const u64 d = queue.front();
            queue.pop_front();
            for (u64 c : children[d]) {
                if (!reached[c]) {
                    reached[c] = true;
                    if (files[c].has_i30_root) {
                        queue.push_back(c);
                    }
                }
            }
        }
        for (u64 d : dirs) {
            if (reached[d] || res_.model.orphans_to_lost_found.contains(d)) {
                continue;
            }
            bool explained = false;
            for (const auto& nl : files[d].names) {
                explained = explained || res_.model.dirs_to_rebuild.contains(nl.parent.record()) ||
                            unknown_record(nl.parent.record());
            }
            if (!explained) {
                res_.model.orphans_to_lost_found.insert(d);
                add(Code::directory_unreachable, d,
                    std::format("directory {} ({}) cannot be reached from the root directory", d, name_of(files[d])),
                    true);
            }
        }
        children_ = std::move(children);
    }

    void stage_extend_indexes() {
        auto& files = res_.model.files;
        if (sysfile::extend >= nrec_ || !files[sysfile::extend].usable()) {
            return;
        }
        // The $R index of $Reparse lists each file with a reparse point. The $O index of $ObjId lists
        // each file with an object id. Check both directions.
        std::vector<bool> in_r(nrec_, false);
        std::vector<bool> in_o(nrec_, false);
        bool saw_r = false;
        bool saw_o = false;
        auto check_entry = [&](u64 c, std::string_view index, FileRef ref, bool FileInfo::* has, std::string_view what,
                               std::vector<bool>& listed) {
            const u64 t = ref.record();
            if (t >= nrec_ || !files[t].usable() || !files[t].is_base() || !(files[t].*has)) {
                add(Code::index_entry_target_free, c,
                    std::format("{} index entry points to file {}, which has no {}", index, t, what),
                    index == "$Reparse", t);
                res_.model.reparse_index_wrong = res_.model.reparse_index_wrong || index == "$Reparse";
            } else if (files[t].sequence != ref.sequence()) {
                add(Code::index_entry_sequence_mismatch, c,
                    std::format("{} index entry points to file {} with sequence {}, but the file has sequence {}",
                                index, t, ref.sequence(), files[t].sequence),
                    index == "$Reparse", t);
                res_.model.reparse_index_wrong = res_.model.reparse_index_wrong || index == "$Reparse";
            } else {
                listed[t] = true;
            }
        };
        for (u64 c : children_[sysfile::extend]) {
            auto rec = vol_->read_record(c);
            if (!rec) {
                continue;
            }
            // Choose the index by its file: $Quota also has an index named $O.
            const std::string file = name_of(files[c]);
            for (const auto& a : rec->record.attrs) {
                if (a.type != AttrType::index_root || a.name == u"$I30") {
                    continue;
                }
                auto walk = walk_index(*vol_, rec->record, a.name);
                const bool complete = walk.structure_ok && walk.findings.empty();
                if (file == "$Reparse" && a.name == u"$R") {
                    // The $R index holds only what the files hold, so the repair can build it again.
                    for (auto& f : walk.findings) {
                        f.repairable = true;
                    }
                    res_.model.reparse_index_wrong = res_.model.reparse_index_wrong || !complete;
                }
                sink_.add_all(walk.findings);
                if (file == "$Reparse" && a.name == u"$R") {
                    saw_r = saw_r || complete;
                    for (const auto& e : walk.entries) {
                        if (e.key.size() >= 12) {
                            check_entry(c, "$Reparse", FileRef(get<u64>(e.key, 4)), &FileInfo::has_reparse,
                                        "reparse point", in_r);
                        }
                    }
                } else if (file == "$ObjId" && a.name == u"$O") {
                    saw_o = saw_o || complete;
                    for (const auto& e : walk.entries) {
                        if (e.data.size() >= 8) {
                            check_entry(c, "$ObjId", FileRef(get<u64>(e.data, 0)), &FileInfo::has_object_id,
                                        "object id", in_o);
                        }
                    }
                }
            }
        }
        // Look for files that are not in an index only when the walk read the whole index. Leave
        // out the system files: it is not known if Windows indexes the object id of $Volume.
        for (u64 n = sysfile::first_user; n < nrec_; ++n) {
            const auto& f = files[n];
            if (!f.usable() || !f.is_base()) {
                continue;
            }
            if (saw_r && f.has_reparse && !in_r[n]) {
                add(Code::extend_index_entry_missing, n,
                    std::format("file {} has a reparse point, but the $R index of $Reparse does not list it", n), true);
                res_.model.reparse_index_wrong = true;
            }
            if (saw_o && f.has_object_id && !in_o[n]) {
                add(Code::extend_index_entry_missing, n,
                    std::format("file {} has an object id, but the $O index of $ObjId does not list it", n));
            }
        }
    }

    // Stage 3: the security descriptors.
    void stage_security() {
        progress(Stage::security, 0, 1);
        auto& files = res_.model.files;
        auto& m = res_.model;
        if (sysfile::secure >= nrec_ || !files[sysfile::secure].usable()) {
            add(Code::security_stream_invalid, sysfile::secure, "the $Secure file record is not usable");
            return;
        }
        auto rec = vol_->read_record(sysfile::secure);
        if (!rec) {
            return;
        }
        if (!vol_->attribute(rec->record, AttrType::data, u"$SDS")) {
            // An NTFS 3.0 volume without $Secure, or a damaged $Secure.
            add(Code::security_stream_invalid, sysfile::secure, "$Secure has no $SDS stream");
            return;
        }
        auto sds = vol_->read_attribute(rec->record, AttrType::data, u"$SDS", 1ULL << 30);
        if (!sds) {
            add(Code::security_stream_invalid, sysfile::secure,
                std::format("cannot read $Secure:$SDS: {}", sds.error().message));
            return;
        }
        auto scan = scan_sds(*sds);
        for (const auto& p : scan.problems) {
            add(Code::security_stream_invalid, sysfile::secure, p);
        }
        // Windows finds a descriptor through $SII. When $SDS holds an id more than once, use the
        // entry whose offset $SII gives.
        std::map<u32, u64> sii_offsets;
        if (vol_->attribute(rec->record, AttrType::index_root, u"$SII")) {
            for (const auto& e : walk_index(*vol_, rec->record, u"$SII").entries) {
                if (e.data.size() >= 16) {
                    sii_offsets.emplace(get<u32>(e.data, 4), get<u64>(e.data, 8));
                }
            }
        }
        std::map<u32, const SdsEntry*> by_id;
        for (const auto& e : scan.entries) {
            if (auto s = validate_security_descriptor(e.descriptor); !s) {
                add(Code::security_descriptor_invalid, sysfile::secure,
                    std::format("security descriptor {} is invalid: {}", e.security_id, s.error().message), false,
                    e.security_id);
                continue;
            }
            if (security_hash(e.descriptor) != e.hash) {
                m.security_indexes_wrong = true;
                add(Code::security_hash_mismatch, sysfile::secure,
                    std::format("security descriptor {} has a wrong hash", e.security_id), true, e.security_id);
            }
            if (auto [it, fresh] = by_id.emplace(e.security_id, &e); !fresh) {
                if (auto want = sii_offsets.find(e.security_id);
                    want != sii_offsets.end() && want->second == e.offset) {
                    it->second = &e;
                }
                m.security_entry_offsets[e.security_id] = it->second->offset;
                add(Code::security_stream_invalid, sysfile::secure,
                    std::format("$SDS holds security id {} more than once; the entry at offset {} is used",
                                e.security_id, it->second->offset));
                continue;
            }
            m.security_ids.insert(e.security_id);
        }
        res_.stats.security_descriptors = by_id.size();
        // Returns the ids that the index lists, or nothing when the index is missing.
        auto check_view = [&](std::u16string_view name, bool by_hash) -> std::optional<std::set<u32>> {
            if (!vol_->attribute(rec->record, AttrType::index_root, name)) {
                m.security_indexes_wrong = true;
                add(Code::security_index_mismatch, sysfile::secure,
                    std::format("$Secure has no {} index", to_utf8(name)), true);
                return std::nullopt;
            }
            auto walk = walk_index(*vol_, rec->record, name);
            for (auto& f : walk.findings) {
                f.repairable = true;
                m.security_indexes_wrong = true;
                sink_.add(std::move(f));
            }
            std::set<u32> listed;
            for (const auto& e : walk.entries) {
                const u32 id = e.data.size() >= 8 ? get<u32>(e.data, 4) : 0;
                auto it = by_id.find(id);
                const bool key_ok = by_hash ? (e.key.size() >= 8 && it != by_id.end() &&
                                               get<u32>(e.key, 0) == it->second->hash && get<u32>(e.key, 4) == id)
                                            : (e.key.size() >= 4 && get<u32>(e.key, 0) == id);
                if (it == by_id.end() || !key_ok || e.data != sds_header_bytes(*it->second)) {
                    m.security_indexes_wrong = true;
                    add(Code::security_index_mismatch, sysfile::secure,
                        std::format("{} entry for security id {} does not match $SDS", to_utf8(name), id), true, id);
                    continue;
                }
                listed.insert(id);
            }
            return listed;
        };
        const auto sii = check_view(u"$SII", false);
        const auto sdh = check_view(u"$SDH", true);
        // Windows chkdsk removes unused descriptors from both indexes and leaves their bytes in
        // $SDS. An id in neither index is such a descriptor. An id in only one index is a mismatch.
        u64 removed = 0;
        if (sii && sdh) {
            for (const auto& [id, e] : by_id) {
                const bool in_sii = sii->contains(id);
                const bool in_sdh = sdh->contains(id);
                if (!in_sii && !in_sdh) {
                    ++removed;
                } else if (in_sii != in_sdh) {
                    m.security_indexes_wrong = true;
                    add(Code::security_index_mismatch, sysfile::secure,
                        std::format("security id {} is missing from {}", id, in_sii ? "$SDH" : "$SII"), true, id);
                }
            }
        }

        std::set<u32> used;
        if (sysfile::root < nrec_ && m.security_ids.contains(files[sysfile::root].security_id)) {
            m.default_security_id = files[sysfile::root].security_id;
        } else if (!m.security_ids.empty()) {
            m.default_security_id = *m.security_ids.begin();
        }
        for (u64 n = 0; n < nrec_; ++n) {
            const auto& f = files[n];
            if (!f.usable() || !f.is_base() || f.security_id == 0) {
                continue;
            }
            if (!m.security_ids.contains(f.security_id)) {
                m.records_bad_security_id.insert(n);
                add(Code::security_id_unknown, n,
                    std::format("file {} uses security id {}, which is not in $Secure", n, f.security_id),
                    m.default_security_id != 0, f.security_id);
            } else {
                used.insert(f.security_id);
            }
        }
        // Windows finds a descriptor only through $SII. A used id that is in no index is damage.
        if (sii && sdh) {
            for (u32 id : used) {
                if (!sii->contains(id) && !sdh->contains(id)) {
                    m.security_indexes_wrong = true;
                    add(Code::security_index_mismatch, sysfile::secure,
                        std::format("security id {} is used by a file but is in no index of $Secure", id), true, id);
                }
            }
        }
        const u64 unused = by_id.size() - std::min<u64>(by_id.size(), used.size());
        if (unused > 0) {
            add(Code::security_descriptor_unused, sysfile::secure,
                std::format("{} security descriptors are not used by any file ({} of them are in no index)", unused,
                            removed),
                false, unused);
        }
        progress(Stage::security, 1, 1);
    }

    // $BadClus:$Bad is a sparse stream as large as the volume. Its non-sparse runs are the
    // clusters that NTFS marked bad.
    void check_bad_clusters() {
        if (sysfile::badclus >= nrec_ || !res_.model.files[sysfile::badclus].usable()) {
            return;
        }
        for (const auto& e : res_.model.files[sysfile::badclus].extents) {
            if (e.kind == ExtentKind::bad) {
                bad_extents_.push_back(e);
            }
        }
        std::ranges::sort(bad_extents_, {}, &Extent::lcn);
        auto rec = vol_->read_record(sysfile::badclus);
        auto view = rec ? vol_->attribute(rec->record, AttrType::data, u"$Bad")
                        : Result<Volume::AttrView>(std::unexpected(rec.error()));
        const u64 size = vol_->cluster_count() * vol_->cluster_size();
        if (!view) {
            add(Code::bad_cluster_list_invalid, sysfile::badclus, "$BadClus has no $Bad stream");
        } else if (!view->first.resident && view->first.data_size != size) {
            add(Code::bad_cluster_list_invalid, sysfile::badclus,
                std::format("$BadClus:$Bad holds {} bytes, but the volume has {}", view->first.data_size, size));
        }
        u64 count = 0;
        for (const auto& e : bad_extents_) {
            count += e.length;
        }
        if (count > 0) {
            add(Code::bad_clusters_present, sysfile::badclus, std::format("$BadClus lists {} bad clusters", count),
                false, count);
        }
    }

    bool known_bad(u64 c) const {
        auto it = std::ranges::upper_bound(bad_extents_, c, {}, &Extent::lcn);
        return it != bad_extents_.begin() && c - std::prev(it)->lcn < std::prev(it)->length;
    }

    // Stage 5: the surface scan.
    void stage_surface() {
        const u64 cs = vol_->cluster_size();
        const u64 clusters = vol_->cluster_count();
        constexpr u64 chunk_clusters_bytes = 4ULL << 20;
        const u64 per = std::max<u64>(1, chunk_clusters_bytes / cs);
        const u64 chunks = div_ceil(clusters, per);
        std::atomic<u64> done{0};
        std::mutex mu;
        std::vector<u64> bad;
        parallel_for(chunks, threads_, [&](u64 c) {
            const u64 first = c * per;
            const u64 n = std::min(per, clusters - first);
            Bytes buf(static_cast<std::size_t>(n * cs));
            if (!dev_.read(first * cs, buf)) {
                Bytes one(cs);
                for (u64 i = 0; i < n; ++i) {
                    if (!dev_.read((first + i) * cs, one)) {
                        std::scoped_lock lock(mu);
                        bad.push_back(first + i);
                    }
                }
            }
            progress(Stage::surface, ++done, chunks);
        });
        std::ranges::sort(bad);
        const auto& words = res_.model.computed_bitmap;
        for (u64 c : bad) {
            if (known_bad(c)) {
                continue;
            }
            const bool used = ((words[c / 64] >> (c % 64)) & 1U) != 0;
            add(Code::cluster_unreadable, std::nullopt,
                std::format("cluster {} cannot be read{}", c, used ? " and holds data" : " (free space)"), false, c);
        }
    }

    // True for a record that the checker cannot read: a record with a read error, or a record
    // after the cut of a $MFT whose runs map fewer records than its size.
    [[nodiscard]] bool in_bad_mft_run(u64 n) const {
        return std::ranges::any_of(bad_mft_ranges_, [&](const auto& r) { return n >= r.first && n < r.second; });
    }

    // True when index entry ref names a file that a user can find (also with a name that the file
    // does not have: Windows opens the file through the entry), or a file whose content the check
    // cannot see (a record that cannot be read, that is corrupt, or that reads as zeros while the
    // $MFT bitmap marks it in use). An entry to a free record or to an old sequence number names
    // nothing.
    [[nodiscard]] bool names_a_file(u64 t, FileRef ref) const {
        if (unknown_record(t)) {
            return true;
        }
        if (t >= nrec_) {
            return false;
        }
        const auto& f = res_.model.files[t];
        if (f.zeros_marked_used || f.state == RecordState::corrupt) {
            return true;
        }
        return f.usable() && f.is_base() && f.sequence == ref.sequence();
    }

    [[nodiscard]] bool unknown_record(u64 n) const {
        if (n < nrec_) {
            return res_.model.files[n].state == RecordState::unreadable;
        }
        return n < mft_end_;
    }

    Device& dev_;
    const CheckOptions& opts_;
    CheckResult& res_;
    Sink sink_;
    unsigned threads_ = 1;
    std::unique_ptr<Volume> vol_;
    u64 nrec_ = 0;
    u64 mft_end_ = 0;
    std::vector<std::pair<u64, u64>> bad_mft_ranges_;
    Bytes mft_bitmap_;
    std::mutex model_mutex_;
    std::vector<std::vector<u64>> children_;
    std::vector<Extent> bad_extents_;
};

} // namespace

namespace {
// True when two entries are for the same name of the same record. Windows changes the times and
// sizes in the key of a $I30 entry, so an old copy of an entry can have another key.
bool same_entry(const IndexEntry& a, const IndexEntry& b) {
    if (a.file_ref().raw != b.file_ref().raw) {
        return false;
    }
    if (a.key == b.key) {
        return true;
    }
    auto na = FileNameAttr::parse(a.key);
    auto nb = FileNameAttr::parse(b.key);
    return na && nb && na->name == nb->name && na->name_space == nb->name_space;
}

// Reads the index block at off, and adds to stale each of its entries that is not in found. False
// when the block cannot be read or does not parse.
bool read_unlinked_block(Volume& vol, const Volume::AttrView& alloc, u64 off, u64 vcn, u32 bs, bool view,
                         const std::vector<IndexEntry>& found, std::vector<IndexEntry>& stale) {
    auto block = vol.read_runs(alloc.runs, off, bs);
    if (!block || !apply_fixups(*block)) {
        return false;
    }
    std::vector<std::string> problems;
    auto node = parse_index_block(*block, vcn, view, problems);
    if (!node || !problems.empty()) {
        return false;
    }
    for (auto& e : node->entries) {
        if (!e.is_end() && std::ranges::none_of(found, [&](const IndexEntry& f) { return same_entry(f, e); })) {
            stale.push_back(std::move(e));
        }
    }
    return true;
}
} // namespace

FileInfo file_info_of(const RecordParse& parsed, u64 n, std::vector<Finding>* out) {
    const auto& r = parsed.record;
    FileInfo fi;
    fi.flags = r.flags;
    fi.sequence = r.sequence;
    fi.link_count = r.link_count;
    fi.base = r.base;
    if (!r.in_use()) {
        return fi;
    }
    fi.state = RecordState::in_use;
    auto add = [&](Finding f) {
        if (out != nullptr) {
            out->push_back(std::move(f));
        }
    };
    for (const auto& f : parsed.findings) {
        if (f.code == Code::attr_header_invalid || f.code == Code::attr_runlist_invalid ||
            f.code == Code::attr_runlist_out_of_volume || f.code == Code::attr_sizes_invalid ||
            f.code == Code::attr_unknown_type) {
            fi.has_bad_attrs = true;
        }
    }
    fi.attrs_complete = r.attrs_complete;
    for (const auto& a : r.attrs) {
        switch (a.type) {
        case AttrType::standard_information: {
            auto si = a.resident ? StandardInformation::parse(a.value)
                                 : Result<StandardInformation>(fail(Errc::corrupt, "non-resident"));
            if (si) {
                fi.has_std_info = true;
                fi.security_id = si->extended ? si->security_id : 0;
                fi.file_attributes = si->file_attributes;
            } else {
                fi.has_bad_attrs = true;
                add(make_finding(Code::attr_value_invalid, n,
                                 std::format("$STANDARD_INFORMATION is invalid: {}", si.error().message)));
            }
            break;
        }
        case AttrType::file_name: {
            auto fn = a.resident ? FileNameAttr::parse(a.value)
                                 : Result<FileNameAttr>(fail(Errc::corrupt, "it is non-resident"));
            if (fn) {
                fi.names.push_back({fn->parent, fn->name_space, fn->name, a.value, n});
            } else {
                fi.has_bad_attrs = true;
                add(make_finding(Code::attr_value_invalid, n,
                                 std::format("$FILE_NAME is invalid: {}", fn.error().message)));
            }
            break;
        }
        case AttrType::attribute_list: fi.has_attr_list = true; break;
        case AttrType::reparse_point: fi.has_reparse = true; break;
        case AttrType::object_id: fi.has_object_id = true; break;
        case AttrType::index_root:
            if (a.name == u"$I30") {
                fi.has_i30_root = true;
            }
            break;
        case AttrType::data:
            if (a.name.empty() && (a.resident || a.lowest_vcn == 0)) {
                fi.data_size = a.size();
            }
            break;
        default: break;
        }
        if (!a.resident) {
            ExtentKind kind = ExtentKind::data;
            if (a.type == AttrType::index_allocation) {
                kind = ExtentKind::index;
            } else if (n == sysfile::logfile) {
                kind = ExtentKind::logfile;
            } else if (n == sysfile::badclus && a.name == u"$Bad") {
                kind = ExtentKind::bad;
            } else if (is_system_record(n)) {
                kind = ExtentKind::system;
            }
            for (const auto& run : a.runs) {
                if (!run.sparse()) {
                    fi.extents.push_back({static_cast<u64>(run.lcn), run.length, kind});
                }
            }
        }
    }
    return fi;
}

void merge_extension_info(FileInfo& base, FileInfo& ext) {
    // Windows and ntfs-3g can move these attributes to an extension record.
    base.has_reparse = base.has_reparse || ext.has_reparse;
    base.has_object_id = base.has_object_id || ext.has_object_id;
    base.has_i30_root = base.has_i30_root || ext.has_i30_root;
    if (base.data_size == 0) {
        base.data_size = ext.data_size;
    }
    for (auto& nl : ext.names) {
        base.names.push_back(std::move(nl));
    }
    ext.names.clear();
}

IndexWalk walk_index(Volume& vol, const MftRecord& rec, std::u16string_view name) {
    IndexWalk w;
    const u64 d = rec.number;
    const std::string iname = to_utf8(name);
    auto bad = [&](Code c, std::string msg) {
        w.findings.push_back(make_finding(c, d, std::move(msg)));
        w.structure_ok = false;
    };
    // A finding after which entries of the index can be missing.
    auto lost = [&](Code c, std::string msg) {
        bad(c, std::move(msg));
        w.complete = false;
    };
    // The index root can be in an extension record. attribute() follows $ATTRIBUTE_LIST.
    auto root_view = vol.attribute(rec, AttrType::index_root, name);
    const Attribute* ra = root_view ? &root_view->first : nullptr;
    if (ra == nullptr || !ra->resident) {
        lost(Code::index_root_invalid, std::format("file {} has no resident {} index root", d, iname));
        return w;
    }
    std::vector<std::string> problems;
    auto root = parse_index_root(ra->value, problems);
    if (!root) {
        lost(Code::index_root_invalid,
             std::format("index root {} of file {} is corrupt: {}", iname, d, root.error().message));
        return w;
    }
    w.header = root->header;
    if (root->header.block_size != vol.boot().index_block_size) {
        lost(Code::index_root_invalid,
             std::format("index root {} of file {} has index block size {}, but the volume uses {}", iname, d,
                         root->header.block_size, vol.boot().index_block_size));
        return w;
    }
    const bool view = root->header.is_view();
    const Collator coll(root->header.collation, &vol.upcase());
    const u32 bs = root->header.block_size;
    const u32 vcn_unit = bs >= vol.cluster_size() ? vol.cluster_size() : 512U;

    std::optional<Volume::AttrView> alloc;
    Bytes bitmap;
    if (auto a = vol.attribute(rec, AttrType::index_allocation, name); a) {
        alloc = std::move(*a);
        if (auto b = vol.read_attribute(rec, AttrType::bitmap, name, 64ULL << 20); b) {
            bitmap = std::move(*b);
        } else if (root->node.has_children) {
            bad(Code::index_structure_invalid,
                std::format("index {} of file {} has an allocation but no bitmap", iname, d));
        }
    }
    if (root->node.has_children && !alloc) {
        lost(Code::index_structure_invalid,
             std::format("a downpointer was found in index {} in file 0x{:x} but the index has no index allocation "
                         "attribute",
                         iname, d));
        return w;
    }

    std::set<u64> visited;
    std::optional<std::size_t> leaf_depth;
    const IndexEntry* prev = nullptr;
    std::vector<IndexNode> nodes; // keeps the entries alive for prev
    nodes.reserve(64);

    // Walk the tree depth first, in key order. Each frame holds a node and its next entry.
    struct Frame {
        std::size_t node;
        std::size_t next = 0;
        bool child_done = false;
        std::size_t depth;
    };
    std::deque<IndexNode> store;
    store.push_back(std::move(root->node));
    std::vector<Frame> stack{{0, 0, false, 0}};
    std::vector<std::unique_ptr<IndexEntry>> kept;
    while (!stack.empty()) {
        auto& fr = stack.back();
        auto& node = store[fr.node];
        if (fr.next >= node.entries.size()) {
            stack.pop_back();
            continue;
        }
        const IndexEntry& e = node.entries[fr.next];
        if (e.subnode && !fr.child_done) {
            fr.child_done = true;
            const u64 vcn = *e.subnode;
            const u64 off = vcn * vcn_unit;
            if (vcn % (bs / vcn_unit) != 0 || off + bs > alloc->first.data_size) {
                lost(Code::index_structure_invalid,
                     std::format("index {} of file {} points to VCN {}, outside the allocation", iname, d, vcn));
                continue;
            }
            if (!visited.insert(vcn).second) {
                // The pointer to another block is lost, so the entries of that block can be missing.
                lost(Code::index_structure_invalid,
                     std::format("index {} of file {} uses block VCN {} more than once", iname, d, vcn));
                continue;
            }
            if (!test_bit(bitmap, off / bs)) {
                w.findings.push_back(make_finding(Code::index_bitmap_mismatch, d,
                                                  std::format("index {} of file {} uses block VCN {} but its bitmap "
                                                              "marks it free",
                                                              iname, d, vcn)));
            }
            auto block = vol.read_runs(alloc->runs, off, bs);
            if (!block) {
                lost(Code::index_block_unreadable, std::format("cannot read block VCN {} of index {} of file {}: {}",
                                                               vcn, iname, d, block.error().message));
                continue;
            }
            if (auto s = apply_fixups(*block); !s) {
                lost(Code::index_block_invalid,
                     std::format("block VCN {} of index {} of file {}: {}", vcn, iname, d, s.error().message));
                continue;
            }
            auto child = parse_index_block(*block, vcn, view, problems);
            if (!child) {
                lost(Code::index_block_invalid, std::format("block VCN {} of index {} of file {} is corrupt: {}", vcn,
                                                            iname, d, child.error().message));
                continue;
            }
            ++w.blocks;
            store.push_back(std::move(*child));
            const std::size_t depth = fr.depth + 1;
            stack.push_back({store.size() - 1, 0, false, depth});
            continue;
        }
        if (!node.has_children) {
            if (!leaf_depth) {
                leaf_depth = fr.depth;
            } else if (*leaf_depth != fr.depth) {
                bad(Code::index_structure_invalid,
                    std::format("index {} of file {} has leaves at different depths", iname, d));
                leaf_depth = fr.depth;
            }
        }
        if (!e.is_end()) {
            if (prev != nullptr) {
                const int c = coll.compare(prev->key, e.key);
                if (c >= 0) {
                    w.findings.push_back(make_finding(c == 0 ? Code::index_entry_duplicate : Code::index_order_invalid,
                                                      d,
                                                      std::format("index {} of file {} is not sorted (entry {} of a "
                                                                  "node)",
                                                                  iname, d, fr.next)));
                    w.structure_ok = false;
                }
            }
            kept.push_back(std::make_unique<IndexEntry>(e));
            prev = kept.back().get();
            w.entries.push_back(e);
        }
        ++fr.next;
        fr.child_done = false;
    }
    // An entry that does not parse is left out.
    w.complete = w.complete && problems.empty();
    for (const auto& p : problems) {
        w.findings.push_back(
            make_finding(Code::index_entry_invalid, d, std::format("index {} of file {}: {}", iname, d, p)));
    }
    if (alloc) {
        // A damaged data size can be very large. A block after the end of the bitmap is never
        // marked used, so stop there.
        const u64 blocks = std::min<u64>(alloc->first.data_size / bs, u64{bitmap.size()} * 8);
        for (u64 b = 0; b < blocks; ++b) {
            if (test_bit(bitmap, b) && !visited.contains(b * (bs / vcn_unit))) {
                // A block in use that no node points to can hold entries that the walk did not find.
                // A driver can also leave the bit of a free block set, with old entries in the block.
                // Read the block: when it cannot be read, entries can be missing. Else give its
                // entries that the walk did not find, and let the caller decide.
                if (!read_unlinked_block(vol, *alloc, b * bs, b * (bs / vcn_unit), bs, view, w.entries, w.stale)) {
                    w.complete = false;
                }
                w.findings.push_back(make_finding(Code::index_bitmap_mismatch, d,
                                                  std::format("index {} of file {}: block {} is marked used but no "
                                                              "node points to it",
                                                              iname, d, b)));
            }
        }
    }
    (void)nodes;
    return w;
}

FileNameSpace correct_namespace(const FileInfo& f, FileRef parent, FileNameSpace ns, std::u16string_view name) {
    const u64 p = parent.record();
    // A name that needs a DOS name: a Win32 name, or a Win32 and DOS name that is not a valid 8.3 name.
    auto needs_dos = [](const NameLink& nl) {
        return nl.name_space == FileNameSpace::win32 ||
               (nl.name_space == FileNameSpace::win32_and_dos && !is_valid_dos_name(nl.name));
    };
    // One DOS name pairs with one Win32 name. A DOS name first pairs with a Win32 name that it was
    // made from: the upcased Win32 name, without spaces and dots, starts with the text of the DOS
    // name before the "~". The DOS names that are left pair with the Win32 names that are left, in
    // the order of the names in the record.
    std::vector<const NameLink*> longs;
    std::vector<const NameLink*> shorts;
    for (const auto& nl : f.names) {
        if (nl.parent.record() != p) {
            continue;
        }
        if (nl.name_space == FileNameSpace::dos) {
            shorts.push_back(&nl);
        } else if (needs_dos(nl)) {
            longs.push_back(&nl);
        }
    }
    auto made_from = [](const NameLink& dos_name, const NameLink& long_name) {
        const auto tilde = dos_name.name.find(u'~');
        if (tilde == std::u16string::npos || tilde == 0) {
            return false;
        }
        std::u16string basis;
        for (const char16_t c : long_name.name) {
            if (c == u' ' || c == u'.') {
                continue;
            }
            if (c >= 0x80 || std::u16string_view(u"+,;=[]").find(c) != std::u16string_view::npos) {
                basis += u'_';
            } else {
                basis += (c >= u'a' && c <= u'z') ? static_cast<char16_t>(c - u'a' + u'A') : c;
            }
        }
        return basis.starts_with(std::u16string_view(dos_name.name).substr(0, tilde));
    };
    std::vector<bool> paired(longs.size(), false);
    std::size_t left = 0; // the DOS names that no Win32 name was made from
    for (const NameLink* d : shorts) {
        bool found = false;
        for (std::size_t i = 0; i < longs.size() && !found; ++i) {
            if (!paired[i] && made_from(*d, *longs[i])) {
                paired[i] = true;
                found = true;
            }
        }
        left += found ? 0U : 1U;
    }
    for (std::size_t i = 0; i < longs.size() && left > 0; ++i) {
        if (!paired[i]) {
            paired[i] = true;
            --left;
        }
    }
    bool has_dos = false;
    for (std::size_t i = 0; i < longs.size(); ++i) {
        if (longs[i]->name_space == ns && longs[i]->name == name) {
            has_dos = paired[i];
            break;
        }
    }
    if (ns == FileNameSpace::win32_and_dos && !is_valid_dos_name(name)) {
        return has_dos ? FileNameSpace::win32 : FileNameSpace::posix;
    }
    if (ns == FileNameSpace::win32 && !has_dos) {
        return FileNameSpace::posix;
    }
    return ns;
}

Result<CheckResult> check_volume(Device& dev, const CheckOptions& opts) {
    CheckResult res;
    Checker c(dev, opts, res);
    c.run();
    return res;
}

} // namespace ntfs
