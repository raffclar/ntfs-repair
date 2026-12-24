// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#include "support.hpp"

#include "ntfs/fixup.hpp"
#include "ntfs/logfile.hpp"

#include <zstd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <format>
#include <fstream>
#include <map>
#include <random>

namespace ntfs::test {

namespace {
struct ZstdFree {
    void operator()(ZSTD_CCtx* c) const noexcept { ZSTD_freeCCtx(c); }
    void operator()(ZSTD_DCtx* d) const noexcept { ZSTD_freeDCtx(d); }
};
using ZSTD_CCtx_ptr = std::unique_ptr<ZSTD_CCtx, ZstdFree>;
using ZSTD_DCtx_ptr = std::unique_ptr<ZSTD_DCtx, ZstdFree>;
} // namespace

namespace {

IndexRootHeader dir_header(const Volume& vol) {
    IndexRootHeader h;
    h.block_size = vol.boot().index_block_size;
    h.clusters_per_block =
        static_cast<u8>(h.block_size >= vol.cluster_size() ? h.block_size / vol.cluster_size() : h.block_size / 512);
    return h;
}

Bytes text(std::string_view s) {
    Bytes b(s.size());
    std::memcpy(b.data(), s.data(), s.size());
    return b;
}

// Each line of this text is different, so a cluster in the wrong place is easy to see. The text
// also compresses well, which keeps the fixture images small.
Bytes pattern(std::size_t n, u8 seed) {
    std::string s;
    for (std::size_t line = 0; s.size() < n; ++line) {
        s += std::format("file {:3} line {:6}\n", seed, line);
    }
    s.resize(n);
    return text(s);
}

class Tree {
public:
    explicit Tree(VolumeWriter& w) : w_(w), coll_(Collation::file_name, &w.upcase()) {}

    Status load_root() {
        auto rec = w_.load(sysfile::root);
        if (!rec) {
            return std::unexpected(rec.error());
        }
        auto walk = walk_index(w_.volume(), *rec, u"$I30");
        pending_[sysfile::root] = walk.entries;
        root_ = rec->ref();
        return {};
    }

    FileRef root() const { return root_; }

    Result<NewFile> make(FileRef parent, std::u16string name, Bytes data = {}, bool dir = false,
                         FileNameSpace ns = FileNameSpace::win32_and_dos, bool sparse = false) {
        NewFileSpec s;
        s.parent = parent;
        s.name = std::move(name);
        s.data = std::move(data);
        s.directory = dir;
        s.name_space = ns;
        s.sparse = sparse;
        s.security_id = default_security_id;
        s.timestamp = fixed_time;
        s.file_attributes = dir ? file_attr::directory : file_attr::archive;
        auto f = w_.create_file(s);
        if (!f) {
            return f;
        }
        pending_[parent.record()].push_back(make_file_name_entry(f->ref, f->file_name));
        if (dir) {
            pending_[f->ref.record()];
        }
        return f;
    }

    Status add_name(FileRef file, FileRef parent, std::u16string name, FileNameSpace ns) {
        auto rec = w_.load(file.record());
        if (!rec) {
            return std::unexpected(rec.error());
        }
        auto first = FileNameAttr::parse(rec->find(AttrType::file_name)->value);
        FileNameAttr fn = *first;
        fn.parent = parent;
        fn.name = std::move(name);
        fn.name_space = ns;
        Attribute a;
        a.type = AttrType::file_name;
        a.value = fn.serialize();
        a.resident_flags = 1;
        a.instance = rec->next_instance++;
        pending_[parent.record()].push_back(make_file_name_entry(file, a.value));
        rec->attrs.push_back(std::move(a));
        sort(*rec);
        // Windows counts a DOS name in the link count too.
        ++rec->link_count;
        return w_.store(*rec);
    }

    Status add_stream(FileRef file, std::u16string name, Bytes data) {
        auto rec = w_.load(file.record());
        if (!rec) {
            return std::unexpected(rec.error());
        }
        Attribute a;
        a.type = AttrType::data;
        a.name = std::move(name);
        a.value = std::move(data);
        a.instance = rec->next_instance++;
        rec->attrs.push_back(std::move(a));
        sort(*rec);
        return w_.store(*rec);
    }

    Status finish() {
        const auto h = dir_header(w_.volume());
        for (auto& [dir, list] : pending_) {
            std::ranges::sort(
                list, [&](const IndexEntry& a, const IndexEntry& b) { return coll_.compare(a.key, b.key) < 0; });
            if (auto s = w_.rebuild_index(dir, u"$I30", h, list); !s) {
                return s;
            }
        }
        return w_.flush();
    }

private:
    static void sort(MftRecord& r) {
        std::ranges::stable_sort(r.attrs, [](const Attribute& a, const Attribute& b) {
            return a.type != b.type ? a.type < b.type : a.name < b.name;
        });
    }

    VolumeWriter& w_;
    Collator coll_;
    FileRef root_;
    std::map<u64, std::vector<IndexEntry>> pending_;
};

#define TRY(expr)                                                                                                      \
    do {                                                                                                               \
        if (auto _s = (expr); !_s) {                                                                                   \
            return std::unexpected(_s.error());                                                                        \
        }                                                                                                              \
    } while (false)

#define TRY_ASSIGN(var, expr)                                                                                          \
    auto var##_r = (expr);                                                                                             \
    if (!var##_r) {                                                                                                    \
        return std::unexpected(var##_r.error());                                                                       \
    }                                                                                                                  \
    auto& var = *var##_r

} // namespace

Status populate(Device& dev, unsigned many_files) {
    TRY_ASSIGN(w, VolumeWriter::open(dev));
    Tree t(*w);
    TRY(t.load_root());
    const FileRef root = t.root();

    TRY_ASSIGN(docs, t.make(root, u"docs", {}, true));
    TRY_ASSIGN(readme, t.make(docs.ref, u"readme.txt", text("ntfs-chkdsk test volume\n")));
    TRY(t.add_name(readme.ref, docs.ref, u"readme-link.txt", FileNameSpace::posix));
    TRY(t.add_stream(readme.ref, u"Zone.Identifier", text("[ZoneTransfer]\r\nZoneId=3\r\n")));
    TRY(t.make(docs.ref, u"big.bin", pattern(200 * 1024, 1)));
    TRY(t.make(docs.ref, u"other.bin", pattern(40 * 1024, 2)));
    TRY(t.make(docs.ref, u"notes.txt", text("notes\n")));
    TRY_ASSIGN(longname, t.make(docs.ref, u"LongFileName.txt", text("long\n"), false, FileNameSpace::win32));
    TRY(t.add_name(longname.ref, docs.ref, u"LONGFI~1.TXT", FileNameSpace::dos));
    TRY(t.make(docs.ref, u"Übergröße-日本.txt", text("unicode\n")));
    TRY(t.make(root, u"sparse.bin", Bytes(1024 * 1024), false, FileNameSpace::win32_and_dos, true));

    TRY_ASSIGN(many, t.make(root, u"many", {}, true));
    for (unsigned i = 0; i < many_files; ++i) {
        TRY(t.make(many.ref, from_utf8(std::format("file-{:04}.txt", i)),
                   pattern(20 + (i % 7) * 30, static_cast<u8>(i))));
    }
    TRY(t.add_name(readme.ref, many.ref, u"readme-from-many.txt", FileNameSpace::posix));

    FileRef parent = root;
    TRY_ASSIGN(deep, t.make(root, u"deep", {}, true));
    parent = deep.ref;
    for (const char16_t* n : {u"a", u"b", u"c", u"d", u"e", u"f", u"g"}) {
        TRY_ASSIGN(d, t.make(parent, n, {}, true));
        parent = d.ref;
    }
    TRY(t.make(parent, u"leaf.txt", text("leaf\n")));
    TRY(t.make(root, u"empty-dir", {}, true));
    return t.finish();
}

Result<std::unique_ptr<MemoryDevice>> make_volume(const FormatOptions& opts, u64 size, bool fill, unsigned many_files) {
    auto dev = std::make_unique<MemoryDevice>(size, opts.sector_size);
    FormatOptions o = opts;
    if (fill) {
        o.mft_records = std::max<u64>(o.mft_records, align_up(u64{many_files} + 160, 64));
    }
    if (o.timestamp == 0) {
        o.timestamp = fixed_time;
    }
    TRY(format_volume(*dev, o));
    if (fill) {
        TRY(populate(*dev, many_files));
    }
    return dev;
}

Result<FileRef> find_path(Device& dev, std::string_view path) {
    TRY_ASSIGN(vol, Volume::open(dev));
    u64 cur = sysfile::root;
    FileRef ref(sysfile::root, sysfile::root);
    std::string_view rest = path;
    while (!rest.empty()) {
        if (rest.front() == '/') {
            rest.remove_prefix(1);
            continue;
        }
        const auto slash = rest.find('/');
        const auto part = from_utf8(rest.substr(0, slash));
        rest = slash == std::string_view::npos ? std::string_view{} : rest.substr(slash);
        TRY_ASSIGN(rec, vol->read_record(cur));
        auto walk = walk_index(*vol, rec.record, u"$I30");
        bool found = false;
        for (const auto& e : walk.entries) {
            auto fn = FileNameAttr::parse(e.key);
            if (fn && vol->upcase().names_equal_ignore_case(fn->name, part)) {
                ref = e.file_ref();
                cur = ref.record();
                found = true;
                break;
            }
        }
        if (!found) {
            return failf(Errc::invalid_argument, "path {} not found", path);
        }
    }
    return ref;
}

namespace {

constexpr std::array kinds = {
    CorruptionKind{"stale-index-entry", "Free the record of /many/file-0042.txt but keep its directory entry "
                                        "(the ntfs3 'Inode is not in use' pattern)."},
    CorruptionKind{"orphan-file", "Remove /many/file-0007.txt from the index of its directory."},
    CorruptionKind{"torn-record", "Break the update sequence of the record of /docs/readme.txt (a torn write)."},
    CorruptionKind{"torn-directory", "Break the update sequence of the record of the directory /many (a torn write)."},
    CorruptionKind{"bitmap-leak", "Mark 100 free clusters as used in $Bitmap."},
    CorruptionKind{"bitmap-hole", "Mark the clusters of /docs/big.bin as free in $Bitmap."},
    CorruptionKind{"mft-bitmap-hole", "Mark the record of /docs/big.bin as free in the $MFT bitmap."},
    CorruptionKind{"mirror-mismatch", "Change one byte of the $LogFile record copy in $MFTMirr."},
    CorruptionKind{"boot-backup", "Destroy the backup boot sector."},
    CorruptionKind{"boot-primary", "Destroy the OEM signature of the primary boot sector."},
    CorruptionKind{"link-count", "Set the link count of /docs/big.bin to 5."},
    CorruptionKind{"instance-tag", "Set next_instance of /many/file-0100.txt below its attribute tags."},
    CorruptionKind{"index-unsorted", "Write the index of /many in reverse order."},
    CorruptionKind{"dirty", "Set the dirty flag of the volume."},
    CorruptionKind{"bad-security-id", "Give /docs/big.bin a security id that $Secure does not have."},
    CorruptionKind{"sii-empty", "Empty the $SII index of $Secure."},
    CorruptionKind{"parent-gone", "Point the $FILE_NAME of /deep/a/b/c to a directory that does not exist."},
    CorruptionKind{"parent-gone-reused-record",
                   "parent-gone, and the first free record (where the repair makes found.000) is a deleted "
                   "extension record that still names its base record."},
    CorruptionKind{"parent-gone-mft-full", "parent-gone, and the $MFT bitmap marks every record in use, so that "
                                           "the repair must grow $MFT to make found.000."},
    CorruptionKind{"directory-cycle", "Move /deep/a into its own child /deep/a/b, so that the root cannot reach "
                                      "either."},
    CorruptionKind{"self-overlap", "Point both halves of the $DATA runs of /docs/big.bin to the clusters of the "
                                   "first half."},
    CorruptionKind{"cross-link", "Make /docs/other.bin use the first clusters of /docs/big.bin."},
    CorruptionKind{"logfile-unclean", "Write a $LogFile restart page that says the log is not clean."},
    CorruptionKind{"torn-index-block", "Break the update sequence of the first index block of /many."},
    CorruptionKind{"missing-file-name", "Remove the $FILE_NAME attribute from /docs/notes.txt."},
    CorruptionKind{"runlist-out-of-volume", "Move the $DATA run of /docs/other.bin past the end of the volume."},
    CorruptionKind{"extension-orphan",
                   "Make a free record an extension of /docs/notes.txt, which has no attribute list."},
    CorruptionKind{"mft-run-sparse", "Make the runs of $MFT record 0 sparse from the record of /many/file-0100.txt on. "
                                     "$MFTMirr keeps the good copy."},
    CorruptionKind{"mft-run-moved", "Point the runs of $MFT record 0 from the record of /many/file-0100.txt on to free "
                                    "clusters that hold zeros. $MFTMirr keeps the good copy."},
    CorruptionKind{"mft-run-moved-used", "Point the runs of $MFT record 0 from the record of /many/file-0100.txt on to "
                                         "clusters in use. $MFTMirr keeps the good copy."},
    CorruptionKind{"mft-run-moved-both", "Point the runs of $MFT record 0 and of its $MFTMirr copy from the record of "
                                         "/many/file-0100.txt on to free clusters that hold zeros."},
    CorruptionKind{
        "mft-run-moved-sparse-samples",
        "Delete the files at 8 evenly spaced records of the $MFT run from the record of /many/file-0100.txt, "
        "then point that run of $MFT record 0 on to free clusters that hold zeros. $MFTMirr keeps the good "
        "copy."},
    CorruptionKind{"ntfs3-damage", "The damage that the Linux ntfs3 driver left on 2026-12-19: stale entries, a lost "
                                   "parent, a missing $FILE_NAME and the dirty flag."},
};

Result<MftRecord> load_path(VolumeWriter& w, Device& dev, std::string_view path) {
    TRY_ASSIGN(ref, find_path(dev, path));
    return w.load(ref.record());
}

Status rewrite_index(Device& dev, VolumeWriter& w, std::string_view dir, auto&& edit) {
    TRY_ASSIGN(rec, load_path(w, dev, dir));
    auto walk = walk_index(w.volume(), rec, u"$I30");
    std::vector<IndexEntry> entries = walk.entries;
    edit(entries);
    IndexRootHeader h = walk.header;
    TRY(w.rebuild_index(rec.number, u"$I30", h, entries));
    return w.flush();
}

Status corrupt_one(Device& dev, std::string_view kind) {
    TRY_ASSIGN(w, VolumeWriter::open(dev));
    auto& vol = w->volume();
    const u32 rs = vol.record_size();
    const u64 cs = vol.cluster_size();
    auto store = [&](MftRecord& r) -> Status {
        TRY(w->store(r));
        return w->flush();
    };

    if (kind == "stale-index-entry") {
        TRY_ASSIGN(ref, find_path(dev, "/many/file-0042.txt"));
        TRY(w->free_record(ref.record()));
        return w->flush();
    }
    if (kind == "orphan-file") {
        return rewrite_index(dev, *w, "/many", [](std::vector<IndexEntry>& e) {
            std::erase_if(e, [](const IndexEntry& x) {
                auto f = FileNameAttr::parse(x.key);
                return f && f->name == u"file-0007.txt";
            });
        });
    }
    if (kind == "torn-record" || kind == "torn-directory") {
        TRY_ASSIGN(ref, find_path(dev, kind == "torn-record" ? "/docs/readme.txt" : "/many"));
        auto off = vol.record_offset(ref.record());
        const Bytes junk{std::byte{0xEF}, std::byte{0xBE}};
        return dev.write(*off + 510, junk);
    }
    if (kind == "bitmap-leak") {
        TRY(w->allocate_clusters(100));
        return w->flush();
    }
    if (kind == "bitmap-hole" || kind == "link-count" || kind == "mft-bitmap-hole" || kind == "bad-security-id") {
        TRY_ASSIGN(rec, load_path(*w, dev, "/docs/big.bin"));
        if (kind == "bitmap-hole") {
            for (const auto& r : rec.find(AttrType::data)->runs) {
                w->set_cluster_bits(static_cast<u64>(r.lcn), r.length, false);
            }
            return w->flush();
        }
        if (kind == "mft-bitmap-hole") {
            w->set_mft_bit(rec.number, false);
            return w->flush();
        }
        if (kind == "link-count") {
            rec.link_count = 5;
            return store(rec);
        }
        auto* a = rec.find(AttrType::standard_information);
        auto si = StandardInformation::parse(a->value);
        si->security_id = 0x9999;
        a->value = si->serialize();
        return store(rec);
    }
    if (kind == "mirror-mismatch") {
        const Bytes b{std::byte{0x5A}};
        return dev.write(vol.boot().mftmirr_lcn * cs + 2 * rs + 0x100, b);
    }
    if (kind == "boot-backup") {
        const Bytes zero(512);
        return dev.write(vol.boot().total_sectors * vol.boot().bytes_per_sector, zero);
    }
    if (kind == "boot-primary") {
        const Bytes bad{std::byte{'X'}, std::byte{'X'}, std::byte{'X'}, std::byte{'X'}};
        return dev.write(3, bad);
    }
    if (kind == "instance-tag") {
        TRY_ASSIGN(rec, load_path(*w, dev, "/many/file-0100.txt"));
        rec.next_instance = 1;
        return store(rec);
    }
    if (kind == "index-unsorted") {
        return rewrite_index(dev, *w, "/many", [](std::vector<IndexEntry>& e) { std::ranges::reverse(e); });
    }
    if (kind == "dirty") {
        auto rec = w->load(sysfile::volume);
        auto* vi = rec->find(AttrType::volume_information);
        auto info = VolumeInformation::parse(vi->value);
        info->flags |= volume_flags::dirty;
        vi->value = info->serialize();
        return store(*rec);
    }
    if (kind == "sii-empty") {
        auto rec = w->load(sysfile::secure);
        std::vector<std::string> problems;
        auto root = parse_index_root(rec->find(AttrType::index_root, u"$SII")->value, problems);
        TRY(w->rebuild_index(sysfile::secure, u"$SII", root->header, {}));
        return w->flush();
    }
    if (kind == "parent-gone") {
        TRY_ASSIGN(rec, load_path(*w, dev, "/deep/a/b/c"));
        auto* a = rec.find(AttrType::file_name);
        auto fn = FileNameAttr::parse(a->value);
        fn->parent = FileRef(vol.mft_record_count() - 1, 77);
        a->value = fn->serialize();
        return store(rec);
    }
    if (kind == "parent-gone-mft-full") {
        w.reset();
        TRY(corrupt_one(dev, "parent-gone"));
        TRY_ASSIGN(w2, VolumeWriter::open(dev));
        for (u64 n = 0; n < w2->volume().mft_record_count(); ++n) {
            w2->set_mft_bit(n, true);
        }
        return w2->flush();
    }
    if (kind == "parent-gone-reused-record") {
        w.reset();
        TRY(corrupt_one(dev, "parent-gone"));
        TRY_ASSIGN(w2, VolumeWriter::open(dev));
        TRY_ASSIGN(owner, load_path(*w2, dev, "/docs/notes.txt"));
        // allocate_record gives the record that the repair later uses for found.000.
        TRY_ASSIGN(ref, w2->allocate_record());
        MftRecord ext;
        ext.number = ref.record();
        ext.sequence = ref.sequence();
        // A deleted extension record, as Windows leaves it: the in-use flag is clear, and the
        // base reference stays.
        ext.flags = 0;
        ext.base = owner.ref();
        TRY(w2->store(ext));
        w2->set_mft_bit(ext.number, false);
        return w2->flush();
    }
    if (kind == "directory-cycle") {
        TRY_ASSIGN(b, find_path(dev, "/deep/a/b"));
        TRY_ASSIGN(rec, load_path(*w, dev, "/deep/a"));
        for (auto& a : rec.attrs) {
            if (a.type == AttrType::file_name) {
                auto fn = FileNameAttr::parse(a.value);
                if (!fn) {
                    return std::unexpected(fn.error());
                }
                fn->parent = b;
                a.value = fn->serialize();
            }
        }
        return store(rec);
    }
    if (kind == "self-overlap") {
        TRY_ASSIGN(rec, load_path(*w, dev, "/docs/big.bin"));
        auto* d = rec.find(AttrType::data);
        const u64 half = runlist_clusters(d->runs) / 2;
        auto start = runlist_lookup(d->runs, 0);
        if (!start || half == 0) {
            return failf(Errc::invalid_argument, "/docs/big.bin has no runs to overlap");
        }
        d->runs = {Run{0, *start, half}, Run{half, *start, runlist_clusters(d->runs) - half}};
        return store(rec);
    }
    if (kind == "cross-link") {
        TRY_ASSIGN(big, load_path(*w, dev, "/docs/big.bin"));
        TRY_ASSIGN(other, load_path(*w, dev, "/docs/other.bin"));
        auto* d = other.find(AttrType::data);
        d->runs = {Run{0, big.find(AttrType::data)->runs.front().lcn, runlist_clusters(d->runs)}};
        return store(other);
    }
    if (kind == "logfile-unclean") {
        auto rec = w->load(sysfile::logfile);
        const auto& runs = rec->find(AttrType::data)->runs;
        Bytes page(4096);
        put<u32>(page, 0, magic_rstr);
        put<u16>(page, 4, 0x1E);
        put<u16>(page, 6, 9);
        put<u32>(page, 0x10, 4096);
        put<u32>(page, 0x14, 4096);
        put<u16>(page, 0x18, 0x30);
        put<u16>(page, 0x1A, 1);
        put<u16>(page, 0x1C, 1);
        put<u64>(page, 0x30, 0x1000);
        put<u16>(page, 0x38, 1);
        put<u16>(page, 0x3A, 0xFFFF);
        put<u16>(page, 0x3C, 0);
        put<u16>(page, 0x3E, 0);
        TRY(prepare_fixups(page));
        TRY(w->write_stream(runs, 0, page));
        return w->write_stream(runs, 4096, page);
    }
    if (kind == "torn-index-block") {
        TRY_ASSIGN(rec, load_path(*w, dev, "/many"));
        const auto* alloc = rec.find(AttrType::index_allocation, u"$I30");
        if (alloc == nullptr) {
            return fail(Errc::invalid_argument, "/many has no index blocks");
        }
        const u64 off = static_cast<u64>(alloc->runs.front().lcn) * cs + 510;
        const Bytes junk{std::byte{0xAD}, std::byte{0xDE}};
        return dev.write(off, junk);
    }
    if (kind == "missing-file-name") {
        TRY_ASSIGN(rec, load_path(*w, dev, "/docs/notes.txt"));
        std::erase_if(rec.attrs, [](const Attribute& a) { return a.type == AttrType::file_name; });
        return store(rec);
    }
    if (kind == "runlist-out-of-volume") {
        TRY_ASSIGN(rec, load_path(*w, dev, "/docs/other.bin"));
        auto* d = rec.find(AttrType::data);
        d->runs.front().lcn = static_cast<i64>(vol.cluster_count() + 1000);
        return store(rec);
    }
    if (kind == "extension-orphan") {
        TRY_ASSIGN(owner, load_path(*w, dev, "/docs/notes.txt"));
        TRY_ASSIGN(ref, w->allocate_record());
        MftRecord ext;
        ext.number = ref.record();
        ext.sequence = ref.sequence();
        ext.flags = record_flags::in_use;
        ext.base = owner.ref();
        Attribute a;
        a.type = AttrType::data;
        a.name = u"orphaned";
        a.value = text("lost extent");
        a.instance = ext.next_instance++;
        ext.attrs.push_back(std::move(a));
        return store(ext);
    }
    if (kind == "mft-run-moved" || kind == "mft-run-moved-both" || kind == "mft-run-moved-used" ||
        kind == "mft-run-moved-sparse-samples") {
        // mft-run-moved-used: the run points to clusters in use. mft-run-moved-both: $MFTMirr gets the
        // same damage.
        const bool to_used = kind == "mft-run-moved-used";
        TRY_ASSIGN(ref, find_path(dev, "/many/file-0100.txt"));
        const u64 cut = ref.record() * rs / cs;
        if (cut * cs / rs < sysfile::first_normal) {
            return fail(Errc::invalid_argument, "the cut would remove system records");
        }
        if (kind == "mft-run-moved-sparse-samples") {
            // Delete the files at 8 evenly spaced records of the run, as a user can. Other records
            // of the run stay in use.
            const u64 first = div_ceil(cut * cs, rs);
            const u64 last = vol.mft_record_count() - 1;
            if (last < first + 8) {
                return fail(Errc::invalid_argument, "the run is too short");
            }
            std::set<u64> parents;
            std::set<u64> gone;
            for (u64 j = 0; j < 8; ++j) {
                const u64 n = first + (last - first) * j / 7;
                if (!w->mft_bit(n)) {
                    continue;
                }
                TRY_ASSIGN(f, w->load(n));
                if (!f.is_base() || std::ranges::any_of(f.attrs, [](const Attribute& a) { return !a.resident; })) {
                    return fail(Errc::invalid_argument, "a sample record is not a small file");
                }
                for (const auto& a : f.attrs) {
                    if (a.type == AttrType::file_name) {
                        TRY_ASSIGN(fn, FileNameAttr::parse(a.value));
                        parents.insert(fn.parent.record());
                    }
                }
                TRY(w->free_record(n));
                gone.insert(n);
            }
            for (u64 p : parents) {
                TRY_ASSIGN(dir, w->load(p));
                auto walk = walk_index(w->volume(), dir, u"$I30");
                std::erase_if(walk.entries, [&](const IndexEntry& e) { return gone.contains(e.file_ref().record()); });
                TRY(w->rebuild_index(p, u"$I30", walk.header, walk.entries));
            }
        }
        const u64 mirror_at = vol.boot().mftmirr_lcn * cs;
        TRY_ASSIGN(mirror, dev.read_bytes(mirror_at, rs));
        TRY_ASSIGN(rec, w->load(sysfile::mft));
        auto* d = rec.find(AttrType::data);
        const u64 need = runlist_clusters(d->runs) - cut;
        // Free clusters that hold only zeros (or clusters in use, after the $MFT), from the middle
        // of the volume on.
        u64 to = 0;
        u64 len = 0;
        const u64 mft_end = static_cast<u64>(d->runs.back().lcn) + d->runs.back().length;
        for (u64 c = to_used ? mft_end : vol.cluster_count() / 2; c < vol.cluster_count() && len < need; ++c) {
            TRY_ASSIGN(data, dev.read_bytes(c * cs, cs));
            const bool zero = std::ranges::all_of(data, [](std::byte b) { return b == std::byte{0}; });
            const bool fits = to_used ? w->cluster_bit(c) && !zero : !w->cluster_bit(c) && zero;
            len = fits ? len + 1 : 0;
            to = c + 1 - len;
        }
        if (len < need) {
            return fail(Errc::invalid_argument, "no free clusters for the moved run");
        }
        RunList runs;
        for (const auto& r : d->runs) {
            if (r.vcn + r.length <= cut) {
                runs.push_back(r);
            } else if (r.vcn < cut) {
                runs.push_back(Run{r.vcn, r.lcn, cut - r.vcn});
            }
        }
        runs.push_back(Run{cut, static_cast<i64>(to), need});
        d->runs = std::move(runs);
        TRY(store(rec));
        if (kind == "mft-run-moved-both") {
            return {};
        }
        // The store also wrote the damaged record 0 to $MFTMirr. Put the good copy back.
        return dev.write(mirror_at, mirror);
    }
    if (kind == "mft-run-sparse") {
        TRY_ASSIGN(ref, find_path(dev, "/many/file-0100.txt"));
        const u64 cut = ref.record() * rs / cs;
        if (cut * cs / rs < sysfile::first_normal) {
            return fail(Errc::invalid_argument, "the cut would remove system records");
        }
        const u64 mirror_at = vol.boot().mftmirr_lcn * cs;
        TRY_ASSIGN(mirror, dev.read_bytes(mirror_at, rs));
        TRY_ASSIGN(rec, w->load(sysfile::mft));
        auto* d = rec.find(AttrType::data);
        RunList runs;
        for (const auto& r : d->runs) {
            if (r.vcn + r.length <= cut) {
                runs.push_back(r);
                continue;
            }
            if (r.vcn < cut) {
                runs.push_back(Run{r.vcn, r.lcn, cut - r.vcn});
            }
            const u64 from = std::max(r.vcn, cut);
            runs.push_back(Run{from, -1, r.vcn + r.length - from});
        }
        d->runs = std::move(runs);
        TRY(store(rec));
        if (kind == "mft-run-moved-both") {
            return {};
        }
        // The store also wrote the damaged record 0 to $MFTMirr. Put the good copy back.
        return dev.write(mirror_at, mirror);
    }
    if (kind == "ntfs3-damage") {
        w.reset();
        for (std::string_view k : {"stale-index-entry", "parent-gone", "missing-file-name", "dirty"}) {
            TRY(corrupt_one(dev, k));
        }
        return {};
    }
    return failf(Errc::invalid_argument, "unknown corruption kind '{}'", kind);
}

} // namespace

std::span<const CorruptionKind> corruption_kinds() {
    return kinds;
}

Status corrupt(Device& dev, std::string_view kind) {
    return corrupt_one(dev, kind);
}

namespace {
constexpr u64 vhd_partition_offset = 1024 * 1024;

void put_be(MutableByteSpan b, std::size_t off, u64 v, unsigned bytes) {
    for (unsigned i = 0; i < bytes; ++i) {
        b[off + i] = static_cast<std::byte>((v >> (8 * (bytes - 1 - i))) & 0xFF);
    }
}

// The CHS geometry from the Microsoft "Virtual Hard Disk Image Format Specification". See
// https://learn.microsoft.com/en-us/windows/win32/vstor/about-vhd
u32 vhd_geometry(u64 size) {
    u64 total = std::min<u64>(size / 512, 65535ULL * 16 * 255);
    u64 spt = 0;
    u64 heads = 0;
    u64 cth = 0;
    if (total >= 65535ULL * 16 * 63) {
        spt = 255;
        heads = 16;
        cth = total / spt;
    } else {
        spt = 17;
        cth = total / spt;
        heads = std::max<u64>(4, (cth + 1023) / 1024);
        if (cth >= heads * 1024 || heads > 16) {
            spt = 31;
            heads = 16;
            cth = total / spt;
        }
        if (cth >= heads * 1024) {
            spt = 63;
            heads = 16;
            cth = total / spt;
        }
    }
    const u64 cyl = cth / heads;
    return static_cast<u32>((cyl << 16) | (heads << 8) | spt);
}
} // namespace

Bytes to_vhd(ByteSpan volume) {
    const u64 disk = align_up(vhd_partition_offset + volume.size(), 512);
    Bytes out(disk + 512);
    MutableByteSpan d(out);
    put<u32>(d, 0x1B8, 0x4E544653);
    const std::size_t e = 0x1BE;
    put<u8>(d, e + 1, 0xFE);
    put<u8>(d, e + 2, 0xFF);
    put<u8>(d, e + 3, 0xFF);
    put<u8>(d, e + 4, 0x07);
    put<u8>(d, e + 5, 0xFE);
    put<u8>(d, e + 6, 0xFF);
    put<u8>(d, e + 7, 0xFF);
    put<u32>(d, e + 8, static_cast<u32>(vhd_partition_offset / 512));
    put<u32>(d, e + 12, static_cast<u32>(volume.size() / 512));
    put<u16>(d, 0x1FE, 0xAA55);
    auto vol = d.subspan(vhd_partition_offset, volume.size());
    std::ranges::copy(volume, vol.begin());
    // Windows reads the start of the partition from the "hidden sectors" field of the boot sectors.
    if (auto bs = parse_boot_sector(vol); bs) {
        put<u32>(vol, 0x1C, static_cast<u32>(vhd_partition_offset / 512));
        const u64 backup = bs->total_sectors * bs->bytes_per_sector;
        if (backup + 512 <= vol.size()) {
            put<u32>(vol, backup + 0x1C, static_cast<u32>(vhd_partition_offset / 512));
        }
    }
    auto f = d.subspan(disk, 512);
    std::memcpy(f.data(), "conectix", 8);
    put_be(f, 8, 2, 4);
    put_be(f, 12, 0x00010000, 4);
    put_be(f, 16, ~0ULL, 8);
    std::memcpy(f.data() + 28, "nchk", 4);
    put_be(f, 32, 0x00010000, 4);
    std::memcpy(f.data() + 36, "Wi2k", 4);
    put_be(f, 40, disk, 8);
    put_be(f, 48, disk, 8);
    put_be(f, 56, vhd_geometry(disk), 4);
    put_be(f, 60, 2, 4);
    for (std::size_t i = 0; i < 16; ++i) {
        f[68 + i] = static_cast<std::byte>(0xA0 + i);
    }
    u32 sum = 0;
    for (auto b : f) {
        sum += static_cast<u8>(b);
    }
    const u32 checksum = ~sum; // the one's complement, as 32 bits
    put_be(f, 64, checksum, 4);
    return out;
}

Result<Bytes> from_vhd(ByteSpan vhd) {
    if (vhd.size() < 1024 || std::memcmp(vhd.data() + vhd.size() - 512, "conectix", 8) != 0) {
        return fail(Errc::invalid_argument, "not a fixed VHD (no footer)");
    }
    const ByteSpan disk = vhd.first(vhd.size() - 512);
    for (unsigned i = 0; i < 4; ++i) {
        const std::size_t e = 0x1BE + i * 16U;
        if (get<u8>(disk, e + 4) != 0x07) {
            continue;
        }
        const u64 start = u64{get<u32>(disk, e + 8)} * 512;
        const u64 count = u64{get<u32>(disk, e + 12)} * 512;
        if (!in_bounds(disk.size(), start, count)) {
            return fail(Errc::corrupt, "the partition lies outside the VHD");
        }
        Bytes vol(disk.begin() + static_cast<std::ptrdiff_t>(start),
                  disk.begin() + static_cast<std::ptrdiff_t>(start + count));
        put<u32>(vol, 0x1C, 0);
        if (auto bs = parse_boot_sector(vol); bs) {
            const u64 backup = bs->total_sectors * bs->bytes_per_sector;
            if (backup + 512 <= vol.size()) {
                put<u32>(vol, backup + 0x1C, 0);
            }
        }
        return vol;
    }
    return fail(Errc::corrupt, "the VHD has no NTFS (type 7) partition");
}

Result<Bytes> read_file(const std::filesystem::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) {
        return failf(Errc::io, "cannot open {}", p.string());
    }
    in.seekg(0, std::ios::end);
    Bytes b(static_cast<std::size_t>(in.tellg()));
    in.seekg(0);
    in.read(reinterpret_cast<char*>(b.data()), static_cast<std::streamsize>(b.size()));
    if (!in) {
        return failf(Errc::io, "cannot read {}", p.string());
    }
    return b;
}

Status write_file(const std::filesystem::path& p, ByteSpan data) {
    // A new fixture directory has no bases/ or cases/ folder yet.
    if (p.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(p.parent_path(), ec);
        if (ec) {
            return failf(Errc::io, "cannot make {}: {}", p.parent_path().string(), ec.message());
        }
    }
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    if (!out) {
        return failf(Errc::io, "cannot write {}", p.string());
    }
    return {};
}

// Each NTFS volume holds a 128 KiB $UpCase table. LZ compression does badly on its increasing
// values. A dictionary with the default table makes each fixture about 60 KiB smaller.
namespace {
const Bytes& zstd_dictionary() {
    static const Bytes dict = Upcase::build_default().to_bytes();
    return dict;
}
} // namespace

Result<Bytes> zstd_decompress(ByteSpan data) {
    const auto size = ZSTD_getFrameContentSize(data.data(), data.size());
    if (size == ZSTD_CONTENTSIZE_ERROR || size == ZSTD_CONTENTSIZE_UNKNOWN || size > (1ULL << 32)) {
        return fail(Errc::corrupt, "not a zstd frame with a known size");
    }
    Bytes out(static_cast<std::size_t>(size));
    const auto n =
        ZSTD_decompress_usingDict(ZSTD_DCtx_ptr(ZSTD_createDCtx()).get(), out.data(), out.size(), data.data(),
                                  data.size(), zstd_dictionary().data(), zstd_dictionary().size());
    if (ZSTD_isError(n) != 0U || n != out.size()) {
        return fail(Errc::corrupt, "zstd decompression failed");
    }
    return out;
}

Bytes zstd_compress(ByteSpan data, int level) {
    Bytes out(ZSTD_compressBound(data.size()));
    const auto n = ZSTD_compress_usingDict(ZSTD_CCtx_ptr(ZSTD_createCCtx()).get(), out.data(), out.size(), data.data(),
                                           data.size(), zstd_dictionary().data(), zstd_dictionary().size(), level);
    out.resize(ZSTD_isError(n) != 0U ? 0 : n);
    return out;
}

// FIPS 180-4 SHA-256. The fixture manifest uses it.
std::string sha256_hex(ByteSpan data) {
    static constexpr std::array<u32, 64> k = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
    std::array<u32, 8> h = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    Bytes msg(data.begin(), data.end());
    const u64 bits = static_cast<u64>(data.size()) * 8;
    msg.push_back(std::byte{0x80});
    while (msg.size() % 64 != 56) {
        msg.push_back(std::byte{0});
    }
    for (int i = 7; i >= 0; --i) {
        msg.push_back(static_cast<std::byte>((bits >> (8 * i)) & 0xFF));
    }
    for (std::size_t off = 0; off < msg.size(); off += 64) {
        std::array<u32, 64> w{};
        for (std::size_t i = 0; i < 16; ++i) {
            w[i] = (u32{static_cast<u8>(msg[off + i * 4])} << 24) | (u32{static_cast<u8>(msg[off + i * 4 + 1])} << 16) |
                   (u32{static_cast<u8>(msg[off + i * 4 + 2])} << 8) | u32{static_cast<u8>(msg[off + i * 4 + 3])};
        }
        for (std::size_t i = 16; i < 64; ++i) {
            const u32 s0 = std::rotr(w[i - 15], 7) ^ std::rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const u32 s1 = std::rotr(w[i - 2], 17) ^ std::rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        auto [a, b, c, d, e, f, g, hh] = h;
        for (std::size_t i = 0; i < 64; ++i) {
            const u32 s1 = std::rotr(e, 6) ^ std::rotr(e, 11) ^ std::rotr(e, 25);
            const u32 ch = (e & f) ^ (~e & g);
            const u32 t1 = hh + s1 + ch + k[i] + w[i];
            const u32 s0 = std::rotr(a, 2) ^ std::rotr(a, 13) ^ std::rotr(a, 22);
            const u32 maj = (a & b) ^ (a & c) ^ (b & c);
            const u32 t2 = s0 + maj;
            hh = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
        h[5] += f;
        h[6] += g;
        h[7] += hh;
    }
    std::string out;
    for (u32 v : h) {
        out += std::format("{:08x}", v);
    }
    return out;
}

std::filesystem::path temp_path(std::string_view name) {
    static std::atomic<u64> next{0};
    static const u64 run = std::random_device{}() ^ (u64{std::random_device{}()} << 32);
    return std::filesystem::temp_directory_path() / std::format("ntfschk-{:016x}-{}-{}", run, next++, name);
}

} // namespace ntfs::test
