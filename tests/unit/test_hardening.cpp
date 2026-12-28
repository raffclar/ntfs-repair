// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
// Regression tests for the findings of the 2026-12-19 review.
#include "support.hpp"

#include "ntfs/attrs.hpp"
#include "ntfs/boot.hpp"
#include "ntfs/fixup.hpp"
#include "ntfs/logfile.hpp"
#include "ntfs/partition.hpp"
#include "ntfs/repair.hpp"
#include "ntfs/report.hpp"
#include "ntfs/security.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <algorithm>
#include <fstream>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#endif

using namespace ntfs;

namespace {
std::unique_ptr<MemoryDevice> volume(u32 cluster = 4096, u64 size = 8ULL << 20, unsigned many = 40) {
    FormatOptions o;
    o.cluster_size = cluster;
    auto dev = test::make_volume(o, size, true, many);
    REQUIRE(dev.has_value());
    return std::move(*dev);
}

Bytes record_bytes(MemoryDevice& dev, u64 n) {
    auto vol = Volume::open(dev);
    REQUIRE(vol.has_value());
    auto raw = (*vol)->read_record_raw(n);
    REQUIRE(raw.has_value());
    return *raw;
}

// Moves one attribute of the file at path into a new extension record, and gives the base record
// an $ATTRIBUTE_LIST. Gives the number of the extension record.
u64 move_to_extension(MemoryDevice& dev, u64 number, AttrType type, std::u16string_view name = {}) {
    auto w = VolumeWriter::open(dev);
    REQUIRE(w.has_value());
    auto base = (*w)->load(number);
    REQUIRE(base.has_value());
    auto er = (*w)->allocate_record();
    REQUIRE(er.has_value());
    MftRecord ext;
    ext.number = er->record();
    ext.sequence = er->sequence();
    ext.flags = record_flags::in_use;
    ext.base = base->ref();
    auto it = std::ranges::find_if(base->attrs, [&](const Attribute& a) { return a.type == type && a.name == name; });
    REQUIRE(it != base->attrs.end());
    Attribute moved = *it;
    base->attrs.erase(it);
    moved.instance = ext.next_instance++;
    ext.attrs.push_back(moved);
    std::vector<AttrListEntry> list;
    for (const auto& a : base->attrs) {
        list.push_back({a.type, 0, a.lowest_vcn, base->ref(), a.instance, a.name});
    }
    list.push_back({moved.type, 0, moved.lowest_vcn, ext.ref(), moved.instance, moved.name});
    std::ranges::stable_sort(list, [](const AttrListEntry& a, const AttrListEntry& b) {
        return a.type != b.type ? a.type < b.type : a.name < b.name;
    });
    Attribute al;
    al.type = AttrType::attribute_list;
    al.value = serialize_attribute_list(list);
    al.instance = base->next_instance++;
    base->attrs.push_back(al);
    std::ranges::stable_sort(base->attrs, [](const Attribute& a, const Attribute& b) {
        return a.type != b.type ? a.type < b.type : a.name < b.name;
    });
    REQUIRE((*w)->store(ext).has_value());
    REQUIRE((*w)->store(*base).has_value());
    REQUIRE((*w)->flush().has_value());
    return ext.number;
}

u64 move_to_extension(MemoryDevice& dev, std::string_view path, AttrType type, std::u16string_view name = {}) {
    auto ref = test::find_path(dev, path);
    REQUIRE(ref.has_value());
    return move_to_extension(dev, ref->record(), type, name);
}

// Fails every read that touches one cluster, as a bad sector does.
class BadClusterDevice final : public Device {
public:
    BadClusterDevice(MemoryDevice& base, u64 first, u64 last, bool can_write = false)
        : base_(base), first_(first), last_(last), can_write_(can_write) {}
    [[nodiscard]] u64 size() const noexcept override { return base_.size(); }
    [[nodiscard]] u32 sector_size() const noexcept override { return base_.sector_size(); }
    [[nodiscard]] bool writable() const noexcept override { return can_write_; }
    [[nodiscard]] std::string describe() const override { return "bad"; }
    Status read(u64 offset, MutableByteSpan out) override {
        if (offset < last_ && offset + out.size() > first_) {
            return fail(Errc::io, "bad sector");
        }
        return base_.read(offset, out);
    }
    Status write(u64 offset, ByteSpan data) override {
        return can_write_ ? base_.write(offset, data) : fail(Errc::permission, "read-only");
    }
    Status flush() override { return {}; }

private:
    MemoryDevice& base_;
    u64 first_;
    u64 last_;
    bool can_write_;
};

// Fails the reads of one range until the first write, as a sector that reads again after a retry.
class FlakyDevice final : public Device {
public:
    FlakyDevice(MemoryDevice& base, u64 first, u64 last) : base_(base), first_(first), last_(last) {}
    [[nodiscard]] u64 size() const noexcept override { return base_.size(); }
    [[nodiscard]] u32 sector_size() const noexcept override { return base_.sector_size(); }
    [[nodiscard]] bool writable() const noexcept override { return true; }
    [[nodiscard]] std::string describe() const override { return "flaky"; }
    Status read(u64 offset, MutableByteSpan out) override {
        if (!written_ && offset < last_ && offset + out.size() > first_) {
            return fail(Errc::io, "bad sector");
        }
        return base_.read(offset, out);
    }
    Status write(u64 offset, ByteSpan data) override {
        written_ = true;
        return base_.write(offset, data);
    }
    Status flush() override { return {}; }

private:
    MemoryDevice& base_;
    u64 first_;
    u64 last_;
    bool written_ = false;
};
} // namespace

TEST_CASE("the surface scan does not report clusters that $BadClus lists", "[hardening]") {
    auto dev = volume();
    u64 bad = 0;
    u64 cs = 0;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        cs = (*w)->volume().cluster_size();
        auto got = (*w)->allocate_clusters(1);
        REQUIRE(got.has_value());
        bad = static_cast<u64>(got->front().lcn);
        auto rec = (*w)->load(sysfile::badclus);
        REQUIRE(rec.has_value());
        auto* a = rec->find(AttrType::data, u"$Bad");
        REQUIRE(a != nullptr);
        const u64 total = runlist_clusters(a->runs);
        a->runs = {Run{0, -1, bad}, Run{bad, static_cast<i64>(bad), 1}, Run{bad + 1, -1, total - bad - 1}};
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    BadClusterDevice failing(*dev, bad * cs, (bad + 1) * cs);
    CheckOptions o;
    o.surface_scan = true;
    auto r = check_volume(failing, o);
    REQUIRE(r.has_value());
    CHECK(r->count(Code::cluster_unreadable) == 0);
    CHECK(r->count(Code::bad_clusters_present) == 1);
    CHECK(r->count(Code::bad_cluster_list_invalid) == 0);
}

TEST_CASE("a file with an attribute list checks clean", "[hardening]") {
    auto dev = volume();
    move_to_extension(*dev, "/docs/big.bin", AttrType::data);
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    INFO((r->findings.empty() ? std::string() : r->findings.front().message));
    CHECK(r->findings.empty());
}

TEST_CASE("a base record that stops early keeps its extension and clusters", "[hardening]") {
    auto dev = volume();
    const u64 ext = move_to_extension(*dev, "/docs/big.bin", AttrType::data);
    auto ref = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(ref.has_value());
    // Break the length of $STANDARD_INFORMATION, the first attribute. The parse stops there and
    // never sees $ATTRIBUTE_LIST.
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    const u64 off = *(*vol)->record_offset(ref->record());
    Bytes raw = *(*vol)->read_record_raw(ref->record());
    const u16 first = get<u16>(raw, 0x14);
    REQUIRE(dev->write(off + first + 4, Bytes{std::byte{3}, std::byte{0}, std::byte{0}, std::byte{0}}).has_value());
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    CHECK(r->count(Code::extension_record_orphan) == 0);
    CHECK_FALSE(r->model.records_to_free.contains(ext));
    CHECK(r->model.cluster_owners_unknown);
    CHECK(r->count(Code::bitmap_free_marked_used) == 0);
}

TEST_CASE("runs outside the volume cause no I/O", "[hardening]") {
    auto dev = volume();
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    const u64 clusters = (*vol)->cluster_count();
    // A length of 2^52 clusters makes the byte count wrap to 0 with 4 KiB clusters.
    const Run huge{0, 10, u64{1} << 52};
    CHECK_FALSE((*vol)->read_runs(std::span(&huge, 1), 0, 4096).has_value());
    // LCN 2^52 + 3 times 4 KiB wraps to the offset of cluster 3.
    const Run wrap{0, static_cast<i64>((u64{1} << 52) + 3), 1};
    CHECK_FALSE((*vol)->read_runs(std::span(&wrap, 1), 0, 4096).has_value());
    const Run last{0, static_cast<i64>(clusters - 1), 2};
    CHECK_FALSE((*vol)->read_runs(std::span(&last, 1), 0, 8192).has_value());
    const Run top{0, std::numeric_limits<i64>::max() - 1, 4};
    CHECK_FALSE(runlist_lookup(std::span(&top, 1), 3).has_value());
}

namespace {
Bytes restart_page(u64 lsn, bool clean, u32 size = 4096) {
    Bytes page(size);
    const u16 usa_count = static_cast<u16>(size / 512 + 1);
    put<u32>(page, 0, magic_rstr);
    put<u16>(page, 4, 0x1E);
    put<u16>(page, 6, usa_count);
    put<u32>(page, 0x10, size);
    put<u32>(page, 0x14, 4096);
    put<u16>(page, 0x18, static_cast<u16>(align_up(0x1E + 2U * usa_count, 8)));
    const std::size_t ra = get<u16>(page, 0x18);
    put<u64>(page, ra, lsn);
    put<u16>(page, ra + 0x0C, clean ? 0xFFFF : 0);
    put<u16>(page, ra + 0x0E, 0);
    REQUIRE(prepare_fixups(page).has_value());
    return page;
}

LogFileState log_state(const Bytes& a, const Bytes& b) {
    Bytes head = a;
    head.insert(head.end(), b.begin(), b.end());
    return inspect_logfile(head).state;
}
} // namespace

TEST_CASE("the newer $LogFile restart page decides", "[hardening]") {
    CHECK(log_state(restart_page(1, true), restart_page(2, false)) == LogFileState::unclean);
    CHECK(log_state(restart_page(2, false), restart_page(1, true)) == LogFileState::unclean);
    CHECK(log_state(restart_page(2, true), restart_page(1, false)) == LogFileState::clean);
    CHECK(log_state(restart_page(5, true), restart_page(5, false)) == LogFileState::unclean);
    // With 64 KiB pages, the second page starts at 64 KiB.
    CHECK(log_state(restart_page(1, true, 65536), restart_page(2, false, 65536)) == LogFileState::unclean);
}

namespace {
// A disk with a protective MBR and a GPT with one basic data partition at LBA 2048.
std::unique_ptr<MemoryDevice> gpt_disk(u32 sector, u32 esize = 128, u32 count = 128) {
    auto owner = std::make_unique<MemoryDevice>(8ULL << 20);
    auto& disk = *owner;
    Bytes mbr(512);
    put<u8>(mbr, 0x1BE + 4, 0xEE);
    put<u32>(mbr, 0x1BE + 8, 1);
    put<u32>(mbr, 0x1BE + 12, 0xFFFFFFFF);
    put<u16>(mbr, 510, 0xAA55);
    REQUIRE(disk.write(0, mbr).has_value());
    const bool small = u64{count} * esize <= 1ULL << 20;
    Bytes table(small ? std::size_t{count} * esize : 4096);
    const std::array<u8, 16> basic = {0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44,
                                      0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7};
    std::memcpy(table.data(), basic.data(), 16);
    put<u64>(table, 0x20, 2048 * 512 / sector);
    put<u64>(table, 0x28, (4096 * 512 / sector) - 1);
    REQUIRE(disk.write(2ULL * sector, table).has_value());
    const u64 disk_sectors = disk.size() / sector;
    Bytes h(512);
    std::memcpy(h.data(), "EFI PART", 8);
    put<u32>(h, 0x0C, 92);
    put<u64>(h, 0x18, 1);                // MyLBA
    put<u64>(h, 0x20, disk_sectors - 1); // AlternateLBA
    put<u64>(h, 0x28, 2048 * 512 / sector);
    put<u64>(h, 0x30, disk_sectors - 2);
    put<u64>(h, 0x48, 2);
    put<u32>(h, 0x50, count);
    put<u32>(h, 0x54, esize);
    put<u32>(h, 0x58, small ? crc32(table) : 0);
    put<u32>(h, 0x10, crc32(ByteSpan(h).first(92)));
    REQUIRE(disk.write(sector, h).has_value());
    return owner;
}

// Write a copy of the GPT header at `lba` that names `my_lba` as its own place.
void copy_gpt_header(MemoryDevice& disk, u64 lba, u64 my_lba) {
    auto h = disk.read_bytes(512, 512);
    REQUIRE(h.has_value());
    put<u64>(*h, 0x18, my_lba);
    put<u64>(*h, 0x20, 1);
    put<u32>(*h, 0x10, 0);
    put<u32>(*h, 0x10, crc32(ByteSpan(*h).first(92)));
    REQUIRE(disk.write(lba * 512, *h).has_value());
}
} // namespace

TEST_CASE("the GPT reader checks the header and finds 4Kn tables", "[hardening]") {
    auto d512 = gpt_disk(512);
    auto p = list_partitions(*d512);
    REQUIRE(p.has_value());
    REQUIRE(p->size() == 1);
    CHECK(p->front().offset == 1ULL << 20);
    auto d4k = gpt_disk(4096);
    auto q = list_partitions(*d4k);
    REQUIRE(q.has_value());
    REQUIRE(q->size() == 1);
    CHECK(q->front().offset == 1ULL << 20);
    // Before the fix, this entry size made the tool try to allocate about 4 TiB.
    auto huge = gpt_disk(512, 0xFFFFFFF8, 1024);
    CHECK_FALSE(list_partitions(*huge).has_value());
    auto bad_crc = gpt_disk(512);
    REQUIRE(bad_crc->write(512 + 0x50, Bytes{std::byte{1}}).has_value());
    CHECK_FALSE(list_partitions(*bad_crc).has_value());
    // A partition that starts before FirstUsableLBA is not used.
    auto low = gpt_disk(512);
    REQUIRE(low->write(2 * 512 + 0x20, Bytes{std::byte{1}, std::byte{0}}).has_value());
    auto table = low->read_bytes(2 * 512, 128 * 128);
    REQUIRE(table.has_value());
    copy_gpt_header(*low, 1, 1);
    auto h = low->read_bytes(512, 512);
    REQUIRE(h.has_value());
    put<u32>(*h, 0x58, crc32(*table));
    put<u64>(*h, 0x20, (low->size() / 512) - 1);
    put<u32>(*h, 0x10, 0);
    put<u32>(*h, 0x10, crc32(ByteSpan(*h).first(92)));
    REQUIRE(low->write(512, *h).has_value());
    auto lp = list_partitions(*low);
    REQUIRE(lp.has_value());
    CHECK(lp->empty());
}

TEST_CASE("a non-resident attribute with data but no runs is found", "[hardening]") {
    auto dev = volume();
    auto ref = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(ref.has_value());
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(ref->record());
        REQUIRE(rec.has_value());
        rec->find(AttrType::data)->runs.clear();
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    CHECK(r->count(Code::attr_runlist_invalid) == 1);
}

TEST_CASE("an index block size that the volume does not use is found", "[hardening]") {
    auto dev = volume();
    auto ref = test::find_path(*dev, "/many");
    REQUIRE(ref.has_value());
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(ref->record());
        REQUIRE(rec.has_value());
        put<u32>(rec->find(AttrType::index_root, u"$I30")->value, 8, 1U << 31);
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    CHECK(r->count(Code::index_root_invalid) == 1);
    auto fixed = repair_volume(*dev, {});
    REQUIRE(fixed.has_value());
    CHECK(fixed->clean);
}

TEST_CASE("an orphan Win32 name loses its DOS name in found.000 and becomes a POSIX name", "[hardening]") {
    // Windows chkdsk wants a DOS name for each Win32 name. The recovery drops the DOS name.
    auto dev = volume();
    auto ref = test::find_path(*dev, "/docs/LongFileName.txt");
    REQUIRE(ref.has_value());
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        const auto lost = FileRef((*w)->volume().mft_record_count() - 1, 77);
        auto rec = (*w)->load(ref->record());
        REQUIRE(rec.has_value());
        for (auto& a : rec->attrs) {
            if (a.type == AttrType::file_name) {
                auto fn = FileNameAttr::parse(a.value);
                fn->parent = lost;
                a.value = fn->serialize();
            }
        }
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    // The recovery gives the name its namespace. A second pass to correct it is not necessary.
    CHECK(std::ranges::none_of(r->actions,
                               [](const std::string& a) { return a.starts_with("Correcting the namespace"); }));
    auto after = check_volume(*dev);
    REQUIRE(after.has_value());
    CHECK(after->findings.empty());
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(ref->record());
    REQUIRE(rec.has_value());
    std::vector<FileNameSpace> spaces;
    for (const auto* a : rec->record.find_all(AttrType::file_name)) {
        spaces.push_back(FileNameAttr::parse(a->value)->name_space);
    }
    CHECK(spaces == std::vector{FileNameSpace::posix});
}

TEST_CASE("orphans with the same name get different names in found.000", "[hardening]") {
    auto dev = volume();
    std::vector<u64> recs;
    for (const char* p : {"/many/file-0001.txt", "/many/file-0002.txt", "/many/file-0003.txt"}) {
        auto ref = test::find_path(*dev, p);
        REQUIRE(ref.has_value());
        recs.push_back(ref->record());
    }
    std::ranges::sort(recs);
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        const auto lost = FileRef((*w)->volume().mft_record_count() - 1, 77);
        // Before the fix, the third file looped for ever: "dup" and "dup.<n>" were both taken.
        const std::array<std::u16string, 3> names = {from_utf8(std::format("dup.{}", recs[2])), u"dup", u"dup"};
        for (std::size_t i = 0; i < 3; ++i) {
            auto rec = (*w)->load(recs[i]);
            REQUIRE(rec.has_value());
            for (auto& a : rec->attrs) {
                if (a.type == AttrType::file_name) {
                    auto fn = FileNameAttr::parse(a.value);
                    fn->parent = lost;
                    fn->name = names[i];
                    fn->name_space = FileNameSpace::win32;
                    a.value = fn->serialize();
                }
            }
            REQUIRE((*w)->store(*rec).has_value());
        }
        REQUIRE((*w)->flush().has_value());
    }
    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    CHECK(test::find_path(*dev, std::format("/found.000/dup.{}", recs[2])).has_value());
    CHECK(test::find_path(*dev, "/found.000/dup").has_value());
    CHECK(test::find_path(*dev, std::format("/found.000/dup.{}.1", recs[2])).has_value());
}

TEST_CASE("a run outside the volume becomes sparse and the attribute stays", "[hardening]") {
    auto dev = volume();
    REQUIRE(test::corrupt(*dev, "runlist-out-of-volume").has_value());
    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    CHECK(r->data_loss.ranges_zeroed == 1);
    CHECK(r->data_loss.attributes_deleted == 0);
    auto ref = test::find_path(*dev, "/docs/other.bin");
    REQUIRE(ref.has_value());
    auto vol = Volume::open(*dev);
    auto rec = (*vol)->read_record(ref->record());
    REQUIRE(rec.has_value());
    const auto* d = rec->record.find(AttrType::data);
    REQUIRE(d != nullptr);
    CHECK(d->data_size == 40 * 1024);
    // A hole needs the sparse flag on the attribute and in $STANDARD_INFORMATION.
    CHECK((d->flags & attr_flags::sparse) != 0);
    const auto* sa = rec->record.find(AttrType::standard_information);
    REQUIRE(sa != nullptr);
    auto si = StandardInformation::parse(sa->value);
    REQUIRE(si.has_value());
    CHECK((si->file_attributes & file_attr::sparse) != 0);
}

TEST_CASE("wrong attribute sizes are corrected, not deleted", "[hardening]") {
    auto dev = volume();
    auto ref = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(ref.has_value());
    {
        auto w = VolumeWriter::open(*dev);
        auto rec = (*w)->load(ref->record());
        auto* d = rec->find(AttrType::data);
        d->initialized_size = d->data_size + 4096;
        d->highest_vcn += 3;
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    CHECK_FALSE(r->data_loss.any());
    auto vol = Volume::open(*dev);
    auto rec = (*vol)->read_record(ref->record());
    auto data = (*vol)->read_attribute(rec->record, AttrType::data, u"");
    REQUIRE(data.has_value());
    CHECK(data->size() == 200 * 1024);
}

TEST_CASE("a primary boot sector with a smaller volume size loses to the backup", "[hardening]") {
    auto dev = volume();
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    const u64 total = (*vol)->boot().total_sectors;
    const u64 half = total / 2 * 512;
    vol->reset();
    Bytes sectors(8);
    put<u64>(sectors, 0, total / 2);
    REQUIRE(dev->write(0x28, sectors).has_value());
    const Bytes user(dev->data().begin() + static_cast<std::ptrdiff_t>(half),
                     dev->data().begin() + static_cast<std::ptrdiff_t>(half + 512));
    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    CHECK(get<u64>(dev->data(), 0x28) == total);
    // Before the fix, the repair wrote a backup boot sector over this sector in the middle of the volume.
    CHECK(Bytes(dev->data().begin() + static_cast<std::ptrdiff_t>(half),
                dev->data().begin() + static_cast<std::ptrdiff_t>(half + 512)) == user);
}

TEST_CASE("a backup boot sector with other boot code is not a mismatch", "[hardening]") {
    auto dev = volume();
    auto vol = Volume::open(*dev);
    const u64 backup = (*vol)->boot().total_sectors * 512;
    vol->reset();
    REQUIRE(dev->write(backup + 0x100, Bytes(16, std::byte{0x90})).has_value());
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    CHECK(r->count(Code::boot_backup_mismatch) == 0);
}

TEST_CASE("a $MFT with an attribute list opens", "[hardening]") {
    auto dev = volume();
    {
        // Split the $MFT $DATA: record 0 keeps the first k clusters, an extension record holds the rest.
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto base = (*w)->load(sysfile::mft);
        REQUIRE(base.has_value());
        auto* d = base->find(AttrType::data);
        REQUIRE(d->runs.size() == 1);
        const Run all = d->runs.front();
        auto er = (*w)->allocate_record();
        REQUIRE(er.has_value());
        const u64 k = div_ceil((er->record() + 1) * (*w)->volume().record_size(), (*w)->volume().cluster_size());
        REQUIRE(all.length > k);
        MftRecord ext;
        ext.number = er->record();
        ext.sequence = er->sequence();
        ext.flags = record_flags::in_use;
        ext.base = base->ref();
        Attribute tail = *d;
        tail.lowest_vcn = k;
        tail.highest_vcn = all.length - 1;
        tail.runs = {Run{k, all.lcn + static_cast<i64>(k), all.length - k}};
        tail.allocated_size = tail.data_size = tail.initialized_size = 0;
        tail.instance = ext.next_instance++;
        ext.attrs.push_back(tail);
        d->runs = {Run{0, all.lcn, k}};
        d->highest_vcn = k - 1;
        std::vector<AttrListEntry> list;
        for (const auto& a : base->attrs) {
            list.push_back({a.type, 0, a.lowest_vcn, base->ref(), a.instance, a.name});
        }
        list.push_back({AttrType::data, 0, k, ext.ref(), tail.instance, {}});
        std::ranges::stable_sort(list, [](const AttrListEntry& a, const AttrListEntry& b) {
            return a.type != b.type ? a.type < b.type : a.lowest_vcn < b.lowest_vcn;
        });
        Attribute al;
        al.type = AttrType::attribute_list;
        al.value = serialize_attribute_list(list);
        al.instance = base->next_instance++;
        base->attrs.push_back(al);
        std::ranges::stable_sort(base->attrs, [](const Attribute& a, const Attribute& b) { return a.type < b.type; });
        REQUIRE((*w)->store(ext).has_value());
        REQUIRE((*w)->store(*base).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    CHECK((*vol)->mft_record_count() >= sysfile::first_normal);
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    CHECK(r->completed);
}

TEST_CASE("attributes in extension records are found", "[hardening]") {
    auto dev = volume();
    move_to_extension(*dev, sysfile::secure, AttrType::data, u"$SDS");
    move_to_extension(*dev, "/deep/a", AttrType::index_root, u"$I30");
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    INFO((r->findings.empty() ? std::string() : r->findings.front().message));
    CHECK(r->findings.empty());
}

TEST_CASE("the repair keeps the attribute list of a file correct", "[hardening]") {
    auto dev = volume();
    move_to_extension(*dev, "/docs/big.bin", AttrType::file_name);
    auto ref = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(ref.has_value());
    {
        auto w = VolumeWriter::open(*dev);
        auto rec = (*w)->load(ref->record());
        rec->link_count = 5;
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    // Before the fix, the repair counted only the names in the base record (none), so the link
    // count stayed wrong.
    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    auto vol = Volume::open(*dev);
    CHECK((*vol)->read_record(ref->record())->record.link_count == 1);
    // A change to the attribute set of such a file is refused, so that the list stays correct.
    auto w = VolumeWriter::open(*dev);
    auto rec = (*w)->load(ref->record());
    std::erase_if(rec->attrs, [](const Attribute& a) { return a.type == AttrType::data; });
    CHECK_FALSE((*w)->store(*rec).has_value());
}

TEST_CASE("a failed index rebuild writes nothing", "[hardening]") {
    auto dev = volume(4096, 16ULL << 20);
    auto ref = test::find_path(*dev, "/many");
    REQUIRE(ref.has_value());
    auto w = VolumeWriter::open(*dev);
    REQUIRE(w.has_value());
    // Leave only every second cluster free, so that the new index blocks need hundreds of runs.
    for (u64 c = 0; c < (*w)->volume().cluster_count(); c += 2) {
        (*w)->set_cluster_bits(c, 1, true);
    }
    std::vector<IndexEntry> entries;
    for (u64 i = 0; i < 6000; ++i) {
        FileNameAttr fn;
        fn.parent = *ref;
        fn.name = from_utf8(std::format("F{:05}", i));
        entries.push_back(make_file_name_entry(FileRef(100, 1), fn.serialize()));
    }
    const Bytes before = dev->data();
    IndexRootHeader h;
    h.block_size = (*w)->volume().boot().index_block_size;
    h.clusters_per_block = 1;
    CHECK_FALSE((*w)->rebuild_index(ref->record(), u"$I30", h, entries).has_value());
    CHECK(dev->data() == before);
}

TEST_CASE("the volume stays dirty after --discard-log", "[hardening]") {
    auto dev = volume();
    REQUIRE(test::corrupt(*dev, "logfile-unclean").has_value());
    RepairOptions o;
    o.discard_log = true;
    auto r = repair_volume(*dev, o);
    REQUIRE(r.has_value());
    CHECK(r->clean);
    CHECK((r->after.volume.flags & volume_flags::dirty) != 0);
}

TEST_CASE("a rebuilt $STANDARD_INFORMATION keeps the sparse flag and the times", "[hardening]") {
    auto dev = volume();
    auto ref = test::find_path(*dev, "/sparse.bin");
    REQUIRE(ref.has_value());
    {
        auto w = VolumeWriter::open(*dev);
        auto rec = (*w)->load(ref->record());
        std::erase_if(rec->attrs, [](const Attribute& a) { return a.type == AttrType::standard_information; });
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    auto vol = Volume::open(*dev);
    auto rec = (*vol)->read_record(ref->record());
    auto si = StandardInformation::parse(rec->record.find(AttrType::standard_information)->value);
    REQUIRE(si.has_value());
    CHECK((si->file_attributes & file_attr::sparse) != 0);
    CHECK(si->creation_time == test::fixed_time);
}

TEST_CASE("the gate finds a repair that makes the volume worse", "[hardening]") {
    RepairResult r;
    r.before.completed = true;
    r.after.completed = true;
    r.before.findings.push_back(make_finding(Code::link_count_mismatch, 30, "a"));
    r.after.findings.push_back(make_finding(Code::index_entry_target_free, 30, "b"));
    // Before the fix, one error for another counted as no change, and the repair was written.
    CHECK_FALSE(repair_regressions(r).empty());
    r.after.findings.clear();
    CHECK(repair_regressions(r).empty());
    r.after.completed = false;
    CHECK_FALSE(repair_regressions(r).empty());
    DataLoss loss;
    CHECK_FALSE(loss.any());
    loss.names_lost = 2;
    CHECK(describe(loss) == "removes 2 names of files from their directories");
}

TEST_CASE("the findings under the limit are the same for each thread count", "[hardening]") {
    // The record scan gives each thread 1024 records, so the volume needs more than 3 * 1024
    // records, and damage in each part, before -j changes the order of the findings.
    auto dev = volume(4096, 32ULL << 20, 3300);
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        REQUIRE((*w)->volume().mft_record_count() > 3 * 1024);
        for (int i = 0; i < 3300; i += 55) {
            auto ref = test::find_path(*dev, std::format("/many/file-{:04}.txt", i));
            REQUIRE(ref.has_value());
            auto rec = (*w)->load(ref->record());
            rec->next_instance = 1;
            REQUIRE((*w)->store(*rec).has_value());
        }
        REQUIRE((*w)->flush().has_value());
    }
    // The record scan runs in threads. Each record gives an attr_instance_too_large finding.
    auto run = [&](unsigned threads) {
        CheckOptions o;
        o.threads = threads;
        o.max_findings_per_code = 5;
        auto r = check_volume(*dev, o);
        REQUIRE(r.has_value());
        std::vector<std::string> m;
        for (const auto& f : r->findings) {
            m.push_back(f.message);
        }
        return m;
    };
    const auto one = run(1);
    for (int i = 0; i < 5; ++i) {
        CHECK(run(8) == one);
    }
}

TEST_CASE("parsers reject overlaps and keys that do not parse", "[hardening]") {
    const Collator coll(Collation::file_name, nullptr);
    const Bytes a{std::byte{1}};
    const Bytes b{std::byte{2}};
    CHECK(coll.compare(a, b) != 0);
    CHECK(coll.compare(a, a) == 0);

    // A descriptor whose owner offset points into its own header.
    Bytes sd(64);
    put<u8>(sd, 0, 1);
    put<u16>(sd, 2, 0x8000);
    put<u32>(sd, 4, 4);
    CHECK_FALSE(validate_security_descriptor(sd).has_value());

    auto dev = volume();
    auto ref = test::find_path(*dev, "/docs/readme.txt");
    REQUIRE(ref.has_value());
    auto vol = Volume::open(*dev);
    Bytes raw = *(*vol)->read_record_raw(ref->record());
    REQUIRE(apply_fixups(raw).has_value());
    auto p = parse_record(raw, ref->record(), (*vol)->cluster_count());
    REQUIRE(p.has_value());
    // The Zone.Identifier stream is a named resident $DATA. Move its name onto its value.
    const Attribute* ads = p->record.find(AttrType::data, u"Zone.Identifier");
    REQUIRE(ads != nullptr);
    const std::size_t at = ads->offset_in_record;
    put<u16>(raw, at + 0x0A, get<u16>(raw, at + 0x14));
    auto bad = parse_record(raw, ref->record(), (*vol)->cluster_count());
    REQUIRE(bad.has_value());
    CHECK_FALSE(bad->record.attrs_complete);
    // A name in the attribute header.
    put<u16>(raw, at + 0x0A, 0x10);
    auto in_header = parse_record(raw, ref->record(), (*vol)->cluster_count());
    REQUIRE(in_header.has_value());
    CHECK_FALSE(in_header->record.attrs_complete);
}

TEST_CASE("the attribute parser checks the compressed size and the compression unit", "[hardening]") {
    MftRecord rec;
    rec.number = 40;
    rec.flags = record_flags::in_use;
    Attribute a;
    a.type = AttrType::data;
    a.resident = false;
    a.flags = attr_flags::sparse;
    a.compression_unit = 4;
    a.lowest_vcn = 0;
    a.highest_vcn = 0;
    a.allocated_size = a.data_size = a.initialized_size = 4096;
    a.compressed_size = 0;
    a.runs = {{0, 100, 1}};
    a.instance = rec.next_instance++;
    rec.attrs.push_back(a);
    auto raw = serialize_record(rec, 1024);
    REQUIRE(raw.has_value());
    REQUIRE(apply_fixups(*raw).has_value());
    auto ok = parse_record(*raw, 40, 1000);
    REQUIRE(ok.has_value());
    CHECK(ok->findings.empty());
    const std::size_t at = ok->record.attrs.front().offset_in_record;
    Bytes unit = *raw;
    put<u8>(unit, at + 0x22, 7);
    auto p = parse_record(unit, 40, 1000);
    REQUIRE(p.has_value());
    CHECK(std::ranges::any_of(p->findings, [](const Finding& f) { return f.code == Code::attr_header_invalid; }));
    // A sparse header of 0x40 bytes: the bytes at 0x40 are the mapping pairs, not a compressed size.
    Bytes short_header = *raw;
    put<u16>(short_header, at + 0x20, 0x40);
    put<u64>(short_header, at + 0x40, get<u64>(*raw, at + 0x48));
    auto q = parse_record(short_header, 40, 1000);
    REQUIRE(q.has_value());
    CHECK(q->record.attrs.front().compressed_size == 0);
}

TEST_CASE("index entries cannot overlap the update sequence array", "[hardening]") {
    Bytes b(4096);
    put<u32>(b, 0, magic_indx);
    put<u16>(b, 4, 0x28);
    put<u16>(b, 6, 9);
    const u32 entries_off = 0x10; // The entries start at 0x28, on the array.
    put<u32>(b, 0x18, entries_off);
    put<u32>(b, 0x1C, entries_off + 0x10);
    put<u32>(b, 0x20, 4096 - 0x18);
    put<u16>(b, 0x18 + entries_off + 8, 0x10);
    put<u16>(b, 0x18 + entries_off + 0x0C, index_entry_flags::last);
    std::vector<std::string> problems;
    CHECK_FALSE(parse_index_block(b, 0, false, problems).has_value());
    // The same block with the entries after the array is valid.
    put<u32>(b, 0x18, 0x28);
    put<u32>(b, 0x1C, 0x38);
    put<u16>(b, 0x18 + 0x28 + 8, 0x10);
    put<u16>(b, 0x18 + 0x28 + 0x0C, index_entry_flags::last);
    CHECK(parse_index_block(b, 0, false, problems).has_value());
}

TEST_CASE("a large record or block size uses the power-of-two form", "[hardening]") {
    CHECK(encode_cluster_count(1024, 512) == 2);
    CHECK(encode_cluster_count(65536, 512) == -16);
    CHECK(encode_cluster_count(1024, 4096) == -10);
}

TEST_CASE("a resident $Bitmap is read at its real size", "[hardening]") {
    FormatOptions o;
    o.cluster_size = 512;
    auto dev = test::make_volume(o, 1ULL << 20, false);
    REQUIRE(dev.has_value());
    {
        auto w = VolumeWriter::open(**dev);
        auto rec = (*w)->load(sysfile::bitmap);
        auto* d = rec->find(AttrType::data);
        REQUIRE(d != nullptr);
        if (!d->resident) {
            auto bytes = (*w)->volume().read_attribute(*rec, AttrType::data, u"");
            REQUIRE(bytes.has_value());
            for (const auto& r : d->runs) {
                (*w)->set_cluster_bits(static_cast<u64>(r.lcn), r.length, false);
            }
            d->resident = true;
            d->runs.clear();
            d->value = *bytes;
            d->value.resize(div_ceil((*w)->volume().cluster_count(), 8));
            REQUIRE((*w)->store(*rec).has_value());
        }
    }
    auto r = check_volume(**dev);
    REQUIRE(r.has_value());
    CHECK(r->count(Code::bitmap_size_invalid) == 0);
}

TEST_CASE("an unnamed attribute after a named one of the same type is found and sorted", "[hardening]") {
    auto dev = volume();
    auto ref = test::find_path(*dev, "/docs/readme.txt");
    REQUIRE(ref.has_value());
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(ref->record());
        REQUIRE(rec.has_value());
        auto unnamed = std::ranges::find_if(
            rec->attrs, [](const Attribute& a) { return a.type == AttrType::data && a.name.empty(); });
        auto named = std::ranges::find_if(
            rec->attrs, [](const Attribute& a) { return a.type == AttrType::data && !a.name.empty(); });
        REQUIRE(unnamed != rec->attrs.end());
        REQUIRE(named != rec->attrs.end());
        std::iter_swap(unnamed, named);
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    CHECK(r->count(Code::attr_order_invalid) == 1);
    OverlayDevice ov(*dev);
    auto rep = repair_volume(ov, {});
    REQUIRE(rep.has_value());
    auto after = check_volume(ov);
    REQUIRE(after.has_value());
    CHECK(after->count_at_least(Severity::minor) == 0);
}

TEST_CASE("a primary boot sector with a size between $MFTMirr and the real size loses to the backup", "[hardening]") {
    auto dev = volume();
    u64 total = 0;
    u64 mirr_end = 0;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        total = (*vol)->boot().total_sectors;
        mirr_end = ((*vol)->boot().mftmirr_lcn + 1) * (*vol)->cluster_size() / 512;
    }
    // Both copies parse, and both see the $MFT and $MFTMirr. Only the place of the backup can decide.
    const u64 wrong = total / 4 * 3;
    REQUIRE(wrong > mirr_end);
    Bytes sectors(8);
    put<u64>(sectors, 0, wrong);
    REQUIRE(dev->write(0x28, sectors).has_value());
    const auto at = static_cast<std::ptrdiff_t>(wrong * 512);
    const Bytes user(dev->data().begin() + at, dev->data().begin() + at + 512);
    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    CHECK_FALSE(r->data_loss.any());
    CHECK(get<u64>(dev->data(), 0x28) == total);
    CHECK(Bytes(dev->data().begin() + at, dev->data().begin() + at + 512) == user);
}

TEST_CASE("a size error in a split attribute keeps the size of all pieces", "[hardening]") {
    auto dev = volume();
    auto ref = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(ref.has_value());
    u64 size = 0;
    {
        // Split $DATA: the base record keeps the first k clusters, an extension record the rest.
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto base = (*w)->load(ref->record());
        REQUIRE(base.has_value());
        auto* d = base->find(AttrType::data);
        REQUIRE(d != nullptr);
        REQUIRE(d->runs.size() == 1);
        const Run all = d->runs.front();
        const u64 k = 10;
        REQUIRE(all.length > k);
        auto er = (*w)->allocate_record();
        REQUIRE(er.has_value());
        MftRecord ext;
        ext.number = er->record();
        ext.sequence = er->sequence();
        ext.flags = record_flags::in_use;
        ext.base = base->ref();
        Attribute tail = *d;
        tail.lowest_vcn = k;
        tail.highest_vcn = all.length - 1;
        tail.runs = {Run{k, all.lcn + static_cast<i64>(k), all.length - k}};
        tail.allocated_size = tail.data_size = tail.initialized_size = 0;
        tail.instance = ext.next_instance++;
        ext.attrs.push_back(tail);
        d->runs = {Run{0, all.lcn, k}};
        d->highest_vcn = k - 1;
        size = d->data_size;
        // The damage: one bit flip makes the initialized size larger than the data size.
        d->initialized_size = d->data_size + 4096;
        std::vector<AttrListEntry> list;
        for (const auto& a : base->attrs) {
            list.push_back({a.type, 0, a.lowest_vcn, base->ref(), a.instance, a.name});
        }
        list.push_back({AttrType::data, 0, k, ext.ref(), tail.instance, {}});
        std::ranges::stable_sort(list, [](const AttrListEntry& a, const AttrListEntry& b) {
            return a.type != b.type ? a.type < b.type : a.lowest_vcn < b.lowest_vcn;
        });
        Attribute al;
        al.type = AttrType::attribute_list;
        al.value = serialize_attribute_list(list);
        al.instance = base->next_instance++;
        base->attrs.push_back(al);
        std::ranges::stable_sort(base->attrs, [](const Attribute& a, const Attribute& b) { return a.type < b.type; });
        REQUIRE((*w)->store(ext).has_value());
        REQUIRE((*w)->store(*base).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    REQUIRE(before->count(Code::attr_sizes_invalid) > 0);
    OverlayDevice ov(*dev);
    auto rep = repair_volume(ov, {});
    REQUIRE(rep.has_value());
    for (const auto& a : rep->actions) {
        UNSCOPED_INFO(a);
    }
    CHECK_FALSE(rep->data_loss.any());
    auto vol = Volume::open(ov);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(ref->record());
    REQUIRE(rec.has_value());
    const auto* d = rec->record.find(AttrType::data);
    REQUIRE(d != nullptr);
    CHECK(d->data_size == size);
    CHECK(d->initialized_size <= d->data_size);
}

TEST_CASE("a data size past the end of the runs is counted as data loss", "[hardening]") {
    auto dev = volume();
    auto ref = test::find_path(*dev, "/docs/other.bin");
    REQUIRE(ref.has_value());
    {
        auto w = VolumeWriter::open(*dev);
        auto rec = (*w)->load(ref->record());
        auto* d = rec->find(AttrType::data);
        REQUIRE(d != nullptr);
        REQUIRE_FALSE(d->resident);
        d->data_size = d->allocated_size + 8192;
        d->initialized_size = d->data_size;
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    OverlayDevice ov(*dev);
    auto rep = repair_volume(ov, {});
    REQUIRE(rep.has_value());
    CHECK(rep->data_loss.sizes_cut == 1);
}

TEST_CASE("the clusters of a system file with a bad runlist stay in use", "[hardening]") {
    auto dev = volume();
    std::vector<Run> runs;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        const u64 off = (*vol)->boot().mft_lcn * (*vol)->cluster_size() + sysfile::logfile * (*vol)->record_size();
        Bytes raw = record_bytes(*dev, sysfile::logfile);
        REQUIRE(apply_fixups(raw).has_value());
        auto p = parse_record(raw, sysfile::logfile, (*vol)->cluster_count());
        REQUIRE(p.has_value());
        const Attribute* d = p->record.find(AttrType::data);
        REQUIRE(d != nullptr);
        runs = d->runs;
        const std::size_t at = d->offset_in_record;
        // A mapping pair header with a length field of 9 bytes cannot be decoded.
        raw[at + get<u16>(raw, at + 0x20)] = std::byte{0x09};
        REQUIRE(prepare_fixups(raw).has_value());
        REQUIRE(dev->write(off, raw).has_value());
    }
    OverlayDevice ov(*dev);
    auto rep = repair_volume(ov, {});
    REQUIRE(rep.has_value());
    // The check says that the free space check could not free these clusters, and why.
    CHECK(rep->before.count(Code::bitmap_free_space_unchecked) == 1);
    // The text report shows it also without -v, as a diagnosis.
    CHECK(std::ranges::any_of(diagnose(rep->before), [](const std::string& s) {
        return s.find("no readable file record") != std::string::npos;
    }));
    auto vol = Volume::open(ov);
    REQUIRE(vol.has_value());
    auto bm = (*vol)->read_record(sysfile::bitmap);
    REQUIRE(bm.has_value());
    auto bits = (*vol)->read_attribute(bm->record, AttrType::data, u"");
    REQUIRE(bits.has_value());
    for (const auto& r : runs) {
        for (u64 c = 0; c < r.length; ++c) {
            const u64 lcn = static_cast<u64>(r.lcn) + c;
            CAPTURE(lcn);
            CHECK((std::to_integer<unsigned>((*bits)[lcn / 8]) >> (lcn % 8) & 1U) == 1U);
        }
    }
}

TEST_CASE("discard-log does not write through a $LogFile run outside the volume", "[hardening]") {
    auto dev = volume();
    REQUIRE(test::corrupt(*dev, "logfile-unclean").has_value());
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    u64 target = 0;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto file = (*w)->load(big->record());
        target = static_cast<u64>(file->find(AttrType::data)->runs.front().lcn);
        auto rec = (*w)->load(sysfile::logfile);
        REQUIRE(rec.has_value());
        auto* d = rec->find(AttrType::data);
        REQUIRE(d->runs.size() == 1);
        const Run all = d->runs.front();
        // With 4 KiB clusters, the byte offset of LCN 2^52 + target wraps to the offset of target.
        d->runs = {Run{0, all.lcn, all.length - 1}, Run{all.length - 1, (i64{1} << 52) + static_cast<i64>(target), 1}};
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    const auto at = static_cast<std::ptrdiff_t>(target * 4096);
    const Bytes user(dev->data().begin() + at, dev->data().begin() + at + 4096);
    OverlayDevice ov(*dev);
    RepairOptions o;
    o.discard_log = true;
    auto r = repair_volume(ov, o);
    CHECK_FALSE(r.has_value());
    auto now = ov.read_bytes(target * 4096, 4096);
    REQUIRE(now.has_value());
    CHECK(*now == user);
}

TEST_CASE("the gate finds a bitmap problem that grows", "[hardening]") {
    RepairResult r;
    r.before.completed = r.after.completed = true;
    Finding f = make_finding(Code::bitmap_used_marked_free, sysfile::bitmap, "before", 5);
    r.before.findings.push_back(f);
    f.arg0 = 500;
    r.after.findings.push_back(f);
    const auto regressions = repair_regressions(r);
    REQUIRE(regressions.size() == 1);
    CHECK(regressions.front().find("500") != std::string::npos);
}

TEST_CASE("a later piece of an attribute with no runs is found", "[hardening]") {
    MftRecord rec;
    rec.number = 40;
    rec.flags = record_flags::in_use;
    rec.base = FileRef(30, 1);
    Attribute a;
    a.type = AttrType::data;
    a.resident = false;
    a.lowest_vcn = 5;
    a.highest_vcn = 9;
    a.instance = rec.next_instance++;
    rec.attrs.push_back(a);
    auto raw = serialize_record(rec, 1024);
    REQUIRE(raw.has_value());
    REQUIRE(apply_fixups(*raw).has_value());
    auto p = parse_record(*raw, 40, 1000);
    REQUIRE(p.has_value());
    CHECK(std::ranges::any_of(p->findings, [](const Finding& f) { return f.code == Code::attr_runlist_invalid; }));
}

TEST_CASE("the GPT reader uses the backup header when the primary is bad", "[hardening]") {
    auto disk = gpt_disk(512);
    const u64 last = (disk->size() / 512) - 1;
    copy_gpt_header(*disk, last, last);
    REQUIRE(disk->write(512 + 0x50, Bytes{std::byte{1}}).has_value());
    auto p = list_partitions(*disk);
    REQUIRE(p.has_value());
    CHECK(p->size() == 1);
    // A header that names another sector as its own place is not a valid backup.
    auto moved = gpt_disk(512);
    copy_gpt_header(*moved, last, 1);
    REQUIRE(moved->write(512 + 0x50, Bytes{std::byte{1}}).has_value());
    CHECK_FALSE(list_partitions(*moved).has_value());
    // A table of 2048 entries of 128 bytes (256 KiB) is allowed.
    auto many = gpt_disk(512, 128, 2048);
    CHECK(list_partitions(*many).has_value());
}

TEST_CASE("an MBR on a 4Kn disk image is read with 4096-byte sectors", "[hardening]") {
    MemoryDevice disk(4ULL << 20);
    Bytes mbr(512);
    put<u8>(mbr, 0x1BE + 4, 0x07);
    put<u32>(mbr, 0x1BE + 8, 256);  // 1 MiB in 4096-byte sectors
    put<u32>(mbr, 0x1BE + 12, 512); // 2 MiB
    put<u16>(mbr, 510, 0xAA55);
    REQUIRE(disk.write(0, mbr).has_value());
    Bytes boot(512);
    std::memcpy(boot.data() + 3, "NTFS    ", 8);
    put<u16>(boot, 510, 0xAA55);
    REQUIRE(disk.write(1ULL << 20, boot).has_value());
    auto p = list_partitions(disk);
    REQUIRE(p.has_value());
    REQUIRE(p->size() == 1);
    CHECK(p->front().offset == 1ULL << 20);
    CHECK(p->front().has_ntfs_signature);
}

TEST_CASE("a file whose entry the rebuild drops for a name that is already used goes to found.000", "[hardening]") {
    auto dev = volume();
    auto ref = test::find_path(*dev, "/docs/notes.txt");
    REQUIRE(ref.has_value());
    {
        // Give notes.txt the name of another file in the same directory.
        auto w = VolumeWriter::open(*dev);
        auto rec = (*w)->load(ref->record());
        auto* a = rec->find(AttrType::file_name);
        REQUIRE(a != nullptr);
        auto fn = FileNameAttr::parse(a->value);
        REQUIRE(fn.has_value());
        fn->name = u"other.bin";
        fn->name_space = FileNameSpace::win32;
        a->value = fn->serialize();
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    OverlayDevice ov(*dev);
    auto rep = repair_volume(ov, {});
    REQUIRE(rep.has_value());
    CHECK(rep->passes >= 1);
    // The rebuild keeps one entry other.bin. The next pass moves the file of the dropped entry to
    // found.000, so a user can still find it. Before, it stayed an orphan and lost its name.
    CHECK(rep->clean);
    CHECK(rep->data_loss.names_lost == 0);
    auto moved = test::find_path(ov, "/found.000/other.bin");
    auto kept = test::find_path(ov, "/docs/other.bin");
    REQUIRE(moved.has_value());
    REQUIRE(kept.has_value());
    CHECK(moved->record() != kept->record());
    CHECK((moved->record() == ref->record() || kept->record() == ref->record()));
}

TEST_CASE("a hole in a split attribute counts the clusters of all pieces", "[hardening]") {
    auto dev = volume();
    auto ref = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(ref.has_value());
    u64 ext_number = 0;
    u64 tail_length = 0;
    u64 cs = 0;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        cs = (*w)->volume().cluster_size();
        auto base = (*w)->load(ref->record());
        auto* d = base->find(AttrType::data);
        REQUIRE(d->runs.size() == 1);
        const Run all = d->runs.front();
        const u64 k = 10;
        auto er = (*w)->allocate_record();
        REQUIRE(er.has_value());
        MftRecord ext;
        ext.number = er->record();
        ext.sequence = er->sequence();
        ext.flags = record_flags::in_use;
        ext.base = base->ref();
        Attribute tail = *d;
        tail.lowest_vcn = k;
        tail.highest_vcn = all.length - 1;
        tail.runs = {Run{k, all.lcn + static_cast<i64>(k), all.length - k}};
        tail.allocated_size = tail.data_size = tail.initialized_size = 0;
        tail.instance = ext.next_instance++;
        ext.attrs.push_back(tail);
        tail_length = all.length - k;
        // The damage: the run of the first piece lies past the end of the volume.
        d->runs = {Run{0, static_cast<i64>((*w)->volume().cluster_count() + 5), k}};
        d->highest_vcn = k - 1;
        std::vector<AttrListEntry> list;
        for (const auto& a : base->attrs) {
            list.push_back({a.type, 0, a.lowest_vcn, base->ref(), a.instance, a.name});
        }
        list.push_back({AttrType::data, 0, k, ext.ref(), tail.instance, {}});
        std::ranges::stable_sort(list, [](const AttrListEntry& a, const AttrListEntry& b) {
            return a.type != b.type ? a.type < b.type : a.lowest_vcn < b.lowest_vcn;
        });
        Attribute al;
        al.type = AttrType::attribute_list;
        al.value = serialize_attribute_list(list);
        al.instance = base->next_instance++;
        base->attrs.push_back(al);
        std::ranges::stable_sort(base->attrs, [](const Attribute& a, const Attribute& b) { return a.type < b.type; });
        REQUIRE((*w)->store(ext).has_value());
        REQUIRE((*w)->store(*base).has_value());
        REQUIRE((*w)->flush().has_value());
        ext_number = ext.number;
    }
    OverlayDevice ov(*dev);
    auto rep = repair_volume(ov, {});
    REQUIRE(rep.has_value());
    for (const auto& a : rep->actions) {
        UNSCOPED_INFO(a);
    }
    CHECK(rep->data_loss.ranges_zeroed == 1);
    auto vol = Volume::open(ov);
    REQUIRE(vol.has_value());
    auto base = (*vol)->read_record(ref->record());
    REQUIRE(base.has_value());
    const auto* first = base->record.find(AttrType::data);
    REQUIRE(first != nullptr);
    CHECK((first->flags & attr_flags::sparse) != 0);
    CHECK(first->compressed_size == tail_length * cs);
    auto ext = (*vol)->read_record(ext_number);
    REQUIRE(ext.has_value());
    const auto* later = ext->record.find(AttrType::data);
    REQUIRE(later != nullptr);
    CHECK((later->flags & attr_flags::sparse) != 0);
}

TEST_CASE("an old boot sector at the end of a larger partition does not win", "[hardening]") {
    auto vol8 = volume();
    MemoryDevice dev(vol8->size() + (1ULL << 20));
    std::ranges::copy(vol8->data(), dev.data().begin());
    auto sectors = read_boot_sectors(dev);
    REQUIRE(sectors.has_value());
    auto primary = parse_boot_sector(sectors->primary);
    REQUIRE(primary.has_value());
    // A shrink left an old boot sector in the last sector of the partition, with the old size.
    Bytes old = sectors->primary;
    put<u64>(old, 0x28, dev.size() / 512 - 1);
    REQUIRE(dev.write(dev.size() - 512, old).has_value());
    // Then the real backup, at the end of the volume, was damaged.
    REQUIRE(dev.write(primary->total_sectors * 512, Bytes(512)).has_value());
    auto s = read_boot_sectors(dev);
    REQUIRE(s.has_value());
    REQUIRE(s->backup_offset == dev.size() - 512);
    auto choice = choose_boot_sector(dev, *s);
    REQUIRE(choice.primary.has_value());
    REQUIRE(choice.backup.has_value());
    CHECK_FALSE(choice.use_backup);
    // The repair must not copy the old boot sector to sector 0.
    const Bytes before(dev.data().begin(), dev.data().begin() + 512);
    auto r = repair_volume(dev, {});
    REQUIRE(r.has_value());
    CHECK(Bytes(dev.data().begin(), dev.data().begin() + 512) == before);
}

TEST_CASE("a volume with a larger $Bitmap still selects the right boot sector", "[hardening]") {
    // A volume that a shrink left with a $Bitmap larger than it needs: 512-byte clusters, from
    // 8 MiB to 5.5 MiB. The bitmap holds 2048 bytes, the smaller volume needs 1408.
    auto big = volume(512, 8ULL << 20, 40);
    auto vol = Volume::open(*big);
    REQUIRE(vol.has_value());
    const u64 total = 11264;
    const u64 mirr = (*vol)->boot().mftmirr_lcn;
    REQUIRE((*vol)->boot().mft_lcn < total);
    REQUIRE(mirr + 1 < total / 4 * 3);
    vol->reset();
    MemoryDevice dev(total * 512 + 512);
    std::copy_n(big->data().begin(), total * 512, dev.data().begin());
    Bytes boot(big->data().begin(), big->data().begin() + 512);
    put<u64>(boot, 0x28, total);
    REQUIRE(dev.write(0, boot).has_value());
    REQUIRE(dev.write(total * 512, boot).has_value());
    // The damage of R1: the primary names a smaller size, still past $MFTMirr.
    Bytes sectors(8);
    put<u64>(sectors, 0, total / 4 * 3);
    REQUIRE(dev.write(0x28, sectors).has_value());
    auto s = read_boot_sectors(dev);
    REQUIRE(s.has_value());
    REQUIRE(s->backup_offset == total * 512);
    auto choice = choose_boot_sector(dev, *s);
    REQUIRE(choice.primary.has_value());
    REQUIRE(choice.backup.has_value());
    CHECK(choice.use_backup);
}

TEST_CASE("discard-log resets a $LogFile that shares clusters after the repair separates them", "[hardening]") {
    auto dev = volume();
    REQUIRE(test::corrupt(*dev, "logfile-unclean").has_value());
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    u64 target = 0;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto log = (*w)->load(sysfile::logfile);
        REQUIRE(log.has_value());
        target = static_cast<u64>(log->find(AttrType::data)->runs.front().lcn);
        // The first run of the user file points into $LogFile.
        auto file = (*w)->load(big->record());
        REQUIRE(file.has_value());
        auto& run = file->find(AttrType::data)->runs.front();
        run.lcn = static_cast<i64>(target);
        REQUIRE((*w)->store(*file).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    OverlayDevice ov(*dev);
    RepairOptions o;
    o.discard_log = true;
    auto r = repair_volume(ov, o);
    REQUIRE(r.has_value());
    for (const auto& a : r->actions) {
        UNSCOPED_INFO(a);
    }
    CHECK(r->after.count(Code::logfile_unclean) == 0);
    CHECK(r->after.model.records_cross_linked.empty());
    // The user file has its own clusters now.
    auto vol = Volume::open(ov);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(big->record());
    REQUIRE(rec.has_value());
    CHECK(static_cast<u64>(rec->record.find(AttrType::data)->runs.front().lcn) != target);
}

TEST_CASE("a file that shares clusters with $MFTMirr keeps its data", "[hardening]") {
    auto dev = volume();
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    Bytes data;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        auto rec = (*vol)->read_record(big->record());
        REQUIRE(rec.has_value());
        auto d = (*vol)->read_attribute(rec->record, AttrType::data, u"", 1ULL << 30);
        REQUIRE(d.has_value());
        data = std::move(*d);
    }
    {
        // $MFTMirr points to the first cluster of the user file, and its records are old.
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto file = (*w)->load(big->record());
        REQUIRE(file.has_value());
        const auto lcn = file->find(AttrType::data)->runs.front().lcn;
        auto mirr = (*w)->load(sysfile::mftmirr);
        REQUIRE(mirr.has_value());
        auto& runs = mirr->find(AttrType::data)->runs;
        REQUIRE(runs.size() == 1);
        runs.front().lcn = lcn;
        REQUIRE((*w)->store(*mirr).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    auto vol = Volume::open(ov);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(big->record());
    REQUIRE(rec.has_value());
    auto d = (*vol)->read_attribute(rec->record, AttrType::data, u"", 1ULL << 30);
    REQUIRE(d.has_value());
    // The file got its own copy before the mirror was written.
    CHECK(*d == data);
}

// On Linux the image lock refuses the second open. On Windows the share mode refuses it.
TEST_CASE("a second write open of an image file is refused", "[hardening]") {
    const auto path = test::temp_path("lock.img");
    {
        std::ofstream f(path, std::ios::binary);
        f << std::string(4096, '\0');
    }
    {
        auto a = FileDevice::open(path, OpenMode::read_write);
        REQUIRE(a.has_value());
        auto b = FileDevice::open(path, OpenMode::read_write);
        REQUIRE_FALSE(b.has_value());
        CHECK(b.error().code == Errc::busy);
        // A read-only open (check, --dry-run) still works.
        CHECK(FileDevice::open(path, OpenMode::read_only).has_value());
    }
    // The lock goes away with the device.
    CHECK(FileDevice::open(path, OpenMode::read_write).has_value());
    std::filesystem::remove(path);
}

TEST_CASE("a hibernated Windows volume is reported and not repaired", "[hardening]") {
    auto magic = GENERATE(std::string("HIBR"), std::string("hibr"), std::string("wake"));
    auto dev = volume();
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        NewFileSpec s;
        s.parent = FileRef(sysfile::root, sysfile::root);
        s.name = u"hiberfil.sys";
        s.data = Bytes(8192, std::byte{0});
        std::ranges::transform(magic, s.data.begin(), [](char c) { return static_cast<std::byte>(c); });
        REQUIRE((*w)->create_file(s).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    const bool hibernated = magic != "wake";
    CHECK(r->count(Code::volume_hibernated) == (hibernated ? 1U : 0U));
    OverlayDevice ov(*dev);
    auto rep = repair_volume(ov, {});
    if (hibernated) {
        REQUIRE_FALSE(rep.has_value());
        CHECK(rep.error().message.find("hibernated") != std::string::npos);
    } else {
        CHECK(rep.has_value());
    }
}

TEST_CASE("a crafted $MFT size and boot sector cannot make the record count large", "[hardening]") {
    auto dev = volume();
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto mft = (*w)->load(sysfile::mft);
        REQUIRE(mft.has_value());
        auto* d = mft->find(AttrType::data);
        REQUIRE(d != nullptr);
        // A sparse run of 2^28 clusters after the real runs, and a size to match.
        const u64 end = d->runs.back().vcn + d->runs.back().length;
        d->runs.push_back(Run{end, -1, u64{1} << 28});
        d->highest_vcn = end + (u64{1} << 28) - 1;
        d->allocated_size = d->data_size = d->initialized_size = (end + (u64{1} << 28)) * 4096;
        REQUIRE((*w)->store(*mft).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    // Both boot sectors claim a volume of 2^34 sectors (8 TiB).
    Bytes sectors(8);
    put<u64>(sectors, 0, u64{1} << 34);
    REQUIRE(dev->write(0x28, sectors).has_value());
    REQUIRE(dev->write(dev->size() - 512 + 0x28, sectors).has_value());
    auto vol = Volume::open(*dev);
    INFO((vol ? std::string() : vol.error().message));
    REQUIRE(vol.has_value());
    CHECK((*vol)->mft_record_count() <= dev->size() / 1024);
    auto r = check_volume(*dev);
    CHECK(r.has_value());
}

TEST_CASE("an attribute piece must come from a real extension record", "[hardening]") {
    // 0: a valid split. 1: a wrong sequence number in the list. 2: an extension record that is not
    // in use. 3: the list names the piece twice. 4: the piece ends before it starts.
    const int variant = GENERATE(0, 1, 2, 3, 4);
    auto dev = volume();
    auto ref = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(ref.has_value());
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto base = (*w)->load(ref->record());
        auto* d = base->find(AttrType::data);
        REQUIRE(d->runs.size() == 1);
        const Run all = d->runs.front();
        const u64 k = 10;
        auto er = (*w)->allocate_record();
        REQUIRE(er.has_value());
        MftRecord ext;
        ext.number = er->record();
        ext.sequence = er->sequence();
        ext.flags = variant == 2 ? u16{0} : record_flags::in_use;
        ext.base = base->ref();
        Attribute tail = *d;
        tail.lowest_vcn = k;
        tail.highest_vcn = variant == 4 ? k - 1 : all.length - 1;
        tail.runs = {Run{k, all.lcn + static_cast<i64>(k), all.length - k}};
        tail.allocated_size = tail.data_size = tail.initialized_size = 0;
        tail.instance = ext.next_instance++;
        ext.attrs.push_back(tail);
        d->runs = {Run{0, all.lcn, k}};
        d->highest_vcn = k - 1;
        std::vector<AttrListEntry> list;
        for (const auto& a : base->attrs) {
            list.push_back({a.type, 0, a.lowest_vcn, base->ref(), a.instance, a.name});
        }
        const FileRef listed(ext.number, static_cast<u16>(variant == 1 ? ext.sequence + 1 : ext.sequence));
        list.push_back({AttrType::data, 0, k, listed, tail.instance, {}});
        if (variant == 3) {
            list.push_back({AttrType::data, 0, k, listed, tail.instance, {}});
        }
        std::ranges::stable_sort(list, [](const AttrListEntry& a, const AttrListEntry& b) {
            return a.type != b.type ? a.type < b.type : a.lowest_vcn < b.lowest_vcn;
        });
        Attribute al;
        al.type = AttrType::attribute_list;
        al.value = serialize_attribute_list(list);
        al.instance = base->next_instance++;
        base->attrs.push_back(al);
        std::ranges::stable_sort(base->attrs, [](const Attribute& a, const Attribute& b) { return a.type < b.type; });
        REQUIRE((*w)->store(ext).has_value());
        REQUIRE((*w)->store(*base).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    auto base = (*vol)->read_record(ref->record());
    REQUIRE(base.has_value());
    auto view = (*vol)->attribute(base->record, AttrType::data);
    CHECK(view.has_value() == (variant == 0));
}

TEST_CASE("the gate finds a problem that moves to another record", "[hardening]") {
    RepairResult r;
    r.before.completed = r.after.completed = true;
    r.before.findings.push_back(make_finding(Code::link_count_mismatch, 30, "before"));
    r.after.findings.push_back(make_finding(Code::link_count_mismatch, 40, "after"));
    // A new cleanup problem (lost free space) counts too.
    r.after.findings.push_back(make_finding(Code::bitmap_free_marked_used, sysfile::bitmap, "leak", 7));
    const auto regressions = repair_regressions(r);
    REQUIRE(regressions.size() == 2);
    CHECK(regressions[0].find("record 40") != std::string::npos);
    CHECK(regressions[1].find("bitmap_free_marked_used") != std::string::npos);
    // The same problem in the same record is not a regression.
    r.after.findings.erase(r.after.findings.begin());
    r.after.findings.pop_back();
    r.after.findings.push_back(make_finding(Code::link_count_mismatch, 30, "after"));
    CHECK(repair_regressions(r).empty());
}

TEST_CASE("a reset security id is counted as data loss", "[hardening]") {
    auto dev = volume();
    REQUIRE(test::corrupt(*dev, "bad-security-id").has_value());
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    CHECK(r->data_loss.security_reset == 1);
    CHECK(describe(r->data_loss).find("default security") != std::string::npos);
}

TEST_CASE("boot sectors with 256-byte sectors or records are refused", "[hardening]") {
    auto dev = volume();
    Bytes s(dev->data().begin(), dev->data().begin() + 512);
    REQUIRE(parse_boot_sector(s).has_value());
    Bytes small = s;
    put<u16>(small, 0x0B, 256);
    CHECK_FALSE(parse_boot_sector(small).has_value());
    Bytes rec = s;
    put<u8>(rec, 0x40, static_cast<u8>(-8)); // 2^8 = 256-byte records
    CHECK_FALSE(parse_boot_sector(rec).has_value());
}

TEST_CASE("normalizing a runlist with a huge length does not overflow", "[hardening]") {
    RunList runs{Run{0, i64{1} << 62, u64{1} << 62}, Run{u64{1} << 62, 5, 1}};
    runlist_normalize(runs);
    CHECK(runs.size() == 2);
}

TEST_CASE("an $SDS entry that ends 16 bytes before the block end is valid", "[hardening]") {
    // One entry fills the block up to 16 bytes before its end. The bytes after it are not zero,
    // and the mirror block starts with data that is not a header.
    Bytes sds(2 * sds_block_size, std::byte{0});
    const u32 length = static_cast<u32>(sds_block_size - 16);
    SdsEntry e;
    e.security_id = 0x100;
    e.offset = 0;
    e.length = length;
    const auto hdr = sds_header_bytes(e);
    std::ranges::copy(hdr, sds.begin());
    std::fill(sds.begin() + length, sds.begin() + sds_block_size, std::byte{0xAB});
    std::copy(sds.begin(), sds.begin() + length, sds.begin() + sds_block_size);
    auto scan = scan_sds(sds);
    REQUIRE(scan.entries.size() == 1);
    for (const auto& p : scan.problems) {
        UNSCOPED_INFO(p);
    }
    CHECK(scan.problems.empty());
}

TEST_CASE("a record that cannot be read is not freed", "[hardening]") {
    auto dev = volume();
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    u64 off = 0;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        auto o = (*vol)->record_offset(big->record());
        REQUIRE(o.has_value());
        off = *o;
    }
    BadClusterDevice bad(*dev, off, off + 1024);
    auto r = check_volume(bad);
    REQUIRE(r.has_value());
    CHECK(r->count(Code::record_unreadable) == 1);
    CHECK(r->count(Code::record_fixup_failed) == 0);
    CHECK_FALSE(r->model.records_to_free.contains(big->record()));
    const auto notes = diagnose(*r);
    CHECK(
        std::ranges::any_of(notes, [](const std::string& s) { return s.find("cannot be read") != std::string::npos; }));
    CHECK_FALSE(std::ranges::any_of(notes, [](const std::string& s) { return s.find("torn") != std::string::npos; }));
}

TEST_CASE("the mirror repair writes only records 0 to 3", "[hardening]") {
    auto dev = volume(65536, 32ULL << 20);
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    const u64 mirror = (*vol)->boot().mftmirr_lcn * (*vol)->cluster_size();
    const u32 rs = (*vol)->record_size();
    // A stale copy of the root directory in the mirror, and one changed byte in the $LogFile copy.
    const Bytes junk(64, std::byte{0x5A});
    REQUIRE(dev->write(mirror + sysfile::root * rs + 0x200, junk).has_value());
    REQUIRE(dev->write(mirror + sysfile::logfile * rs + 0x100, Bytes{std::byte{0x5A}}).has_value());
    const Bytes root = record_bytes(*dev, sysfile::root);
    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    CHECK(record_bytes(*dev, sysfile::root) == root);
}

namespace {
// Writes value at offset at of record n, as it is on the disk (before the fixups).
void poke_record(MemoryDevice& dev, u64 n, u64 at, ByteSpan value) {
    auto vol = Volume::open(dev);
    REQUIRE(vol.has_value());
    auto off = (*vol)->record_offset(n);
    REQUIRE(off.has_value());
    REQUIRE(at % 512 < 510); // not a byte that the fixups replace
    REQUIRE(dev.write(*off + at, value).has_value());
}
} // namespace

TEST_CASE("a flipped allocated size in the header of $Extend is corrected and its files stay", "[hardening]") {
    // Bit-flip seed 98: the allocated size of record 11 read 9216, not 1024. The record was then
    // corrupt, and the repair moved $Quota, $ObjId and $Reparse to found.000.
    auto dev = volume();
    auto quota = test::find_path(*dev, "/$Extend/$Quota");
    REQUIRE(quota.has_value());
    u32 rs = 0;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        rs = (*vol)->record_size();
    }
    Bytes size(4);
    put<u32>(size, 0, rs | 0x2000);
    poke_record(*dev, sysfile::extend, 0x1C, size);
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    CHECK(before->count(Code::mft_system_record_bad) == 1);
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    for (const auto& a : r->actions) {
        UNSCOPED_INFO(a);
    }
    CHECK(std::ranges::any_of(r->actions, [](const std::string& a) {
        return a.starts_with("Corrected the allocated size in the header of file record segment 11");
    }));
    CHECK(r->clean);
    CHECK(r->after.findings.empty());
    CHECK_FALSE(r->data_loss.any());
    auto after = test::find_path(ov, "/$Extend/$Quota");
    REQUIRE(after.has_value());
    CHECK(after->record() == quota->record());
    CHECK_FALSE(test::find_path(ov, "/found.000").has_value());
}

TEST_CASE("a flipped base reference in $Secure is cleared and $Secure is not deleted", "[hardening]") {
    // Bit-flip seed 144: the base reference of record 9 named record 128. $Secure then looked
    // like an extension record that its base record does not list, and the repair deleted it.
    // An extension record never holds $STANDARD_INFORMATION, so the reference is the bad part.
    auto dev = volume();
    auto other = test::find_path(*dev, "/many/file-0000.txt");
    REQUIRE(other.has_value());
    Bytes ref(8);
    put<u64>(ref, 0, other->record());
    poke_record(*dev, sysfile::secure, 0x20, ref);
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    CHECK(before->count(Code::extension_record_orphan) == 1);
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    for (const auto& a : r->actions) {
        UNSCOPED_INFO(a);
    }
    CHECK(std::ranges::any_of(r->actions, [](const std::string& a) {
        return a.starts_with("Corrected the base record reference of file record segment 9");
    }));
    CHECK(r->clean);
    CHECK(r->after.findings.empty());
    CHECK_FALSE(r->data_loss.any());
    auto secure = test::find_path(ov, "/$Secure");
    REQUIRE(secure.has_value());
    CHECK(secure->record() == sysfile::secure);
}

TEST_CASE("a file whose name a flip makes the same as another name in its directory goes to found.000", "[hardening]") {
    // Bit-flip seed 89: the name file-0030.txt in the record of that file became file-0034.txt,
    // the name of another file in the directory. The index rebuild kept one entry for the name,
    // and the next pass put the other file back, where the rebuild dropped it again. The repair
    // then left an orphan.
    auto dev = volume();
    auto a = test::find_path(*dev, "/many/file-0030.txt");
    auto b = test::find_path(*dev, "/many/file-0034.txt");
    REQUIRE(a.has_value());
    REQUIRE(b.has_value());
    u32 rs = 0;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        rs = (*vol)->record_size();
    }
    Bytes raw(rs);
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        auto off = (*vol)->record_offset(a->record());
        REQUIRE(off.has_value());
        REQUIRE(dev->read(*off, raw).has_value());
    }
    // The last digit of the name: character 8 of the name, after the 0x42 bytes of the header of
    // the $FILE_NAME value.
    u64 at = get<u16>(raw, 0x14);
    u64 digit = 0;
    while (at + 8 <= rs && get<u32>(raw, at) != 0xFFFF'FFFF) {
        if (get<u32>(raw, at) == static_cast<u32>(AttrType::file_name)) {
            digit = at + get<u16>(raw, at + 0x14) + 0x42 + 2 * 8;
            break;
        }
        at += get<u32>(raw, at + 4);
    }
    REQUIRE(digit != 0);
    REQUIRE(get<u16>(raw, digit) == u'0');
    Bytes four(2);
    put<u16>(four, 0, u'4');
    poke_record(*dev, a->record(), digit, four);
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    for (const auto& act : r->actions) {
        UNSCOPED_INFO(act);
    }
    CHECK(r->clean);
    CHECK(r->after.findings.empty());
    // Both files can be reached. The file that the old index lists with the name keeps it (review
    // AC1): before, the file with the lower record number kept it, here the one with the flip.
    REQUIRE(a->record() < b->record());
    auto kept = test::find_path(ov, "/many/file-0034.txt");
    auto moved = test::find_path(ov, "/found.000/file-0034.txt");
    REQUIRE(kept.has_value());
    REQUIRE(moved.has_value());
    CHECK(kept->record() == b->record());
    CHECK(moved->record() == a->record());
}

TEST_CASE("a flipped compression unit in the $DATA of $AttrDef is corrected", "[hardening]") {
    // Bit-flip seed 106: the compression unit of the $DATA of $AttrDef (record 4) read 128. The
    // repair does not rewrite a system record, so it left the volume as it was.
    auto dev = volume();
    u32 rs = 0;
    Bytes raw;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        rs = (*vol)->record_size();
        auto off = (*vol)->record_offset(sysfile::attrdef);
        REQUIRE(off.has_value());
        raw.resize(rs);
        REQUIRE(dev->read(*off, raw).has_value());
    }
    u64 at = get<u16>(raw, 0x14);
    u64 unit = 0;
    while (at + 8 <= rs && get<u32>(raw, at) != 0xFFFF'FFFF) {
        if (get<u32>(raw, at) == static_cast<u32>(AttrType::data)) {
            REQUIRE(static_cast<u8>(raw[at + 8]) == 1); // non-resident
            unit = at + 0x22;
            break;
        }
        at += get<u32>(raw, at + 4);
    }
    REQUIRE(unit != 0);
    REQUIRE(static_cast<u8>(raw[unit]) == 0);
    poke_record(*dev, sysfile::attrdef, unit, Bytes{std::byte{0x80}});
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    CHECK(before->count(Code::attr_header_invalid) == 1);
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    for (const auto& a : r->actions) {
        UNSCOPED_INFO(a);
    }
    CHECK(std::ranges::contains(
        r->actions,
        std::string("Corrected the compression unit of an attribute of file record segment 4 (128 to 0).")));
    CHECK(r->clean);
    CHECK(r->after.findings.empty());
    CHECK_FALSE(r->data_loss.any());
}

TEST_CASE("a flipped initialized size of the $DATA of $AttrDef is corrected", "[hardening]") {
    // Bit-flip seed 64: the initialized size of the $DATA of $AttrDef read 512, not 2560. The rest
    // of the table then reads as zeros, so the table had no $DATA entry and nothing was written.
    auto dev = volume();
    u32 rs = 0;
    Bytes raw;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        rs = (*vol)->record_size();
        auto off = (*vol)->record_offset(sysfile::attrdef);
        REQUIRE(off.has_value());
        raw.resize(rs);
        REQUIRE(dev->read(*off, raw).has_value());
    }
    u64 at = get<u16>(raw, 0x14);
    u64 init = 0;
    while (at + 8 <= rs && get<u32>(raw, at) != 0xFFFF'FFFF) {
        if (get<u32>(raw, at) == static_cast<u32>(AttrType::data)) {
            REQUIRE(static_cast<u8>(raw[at + 8]) == 1); // non-resident
            init = at + 0x38;
            break;
        }
        at += get<u32>(raw, at + 4);
    }
    REQUIRE(init != 0);
    const u64 size = get<u64>(raw, init);
    REQUIRE(size == get<u64>(raw, init - 8)); // initialized size == data size
    REQUIRE(size > 0x400);
    Bytes flipped(8);
    put<u64>(flipped, 0, 0x200);
    poke_record(*dev, sysfile::attrdef, init, flipped);
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    CHECK(before->count(Code::attrdef_invalid) == 1);
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    for (const auto& a : r->actions) {
        UNSCOPED_INFO(a);
    }
    CHECK(std::ranges::contains(
        r->actions, std::format("Corrected the initialized size of the $DATA of $AttrDef (512 to {}).", size)));
    CHECK(r->clean);
    CHECK(r->after.findings.empty());
    CHECK_FALSE(r->data_loss.any());
}

TEST_CASE("a flipped value length of the $STANDARD_INFORMATION of $Secure is corrected", "[hardening]") {
    // Bit-flip seed 37: the value length of the $STANDARD_INFORMATION of $Secure (record 9) read
    // 0x200048. The record then had no $STANDARD_INFORMATION, and the repair wrote nothing.
    auto dev = volume();
    Bytes raw;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        auto off = (*vol)->record_offset(sysfile::secure);
        REQUIRE(off.has_value());
        raw.resize((*vol)->record_size());
        REQUIRE(dev->read(*off, raw).has_value());
    }
    const u64 at = get<u16>(raw, 0x14);
    REQUIRE(get<u32>(raw, at) == static_cast<u32>(AttrType::standard_information));
    REQUIRE(static_cast<u8>(raw[at + 8]) == 0); // resident
    const u32 vlen = get<u32>(raw, at + 0x10);
    REQUIRE(vlen == 0x48);
    Bytes flipped(4);
    put<u32>(flipped, 0, vlen | (1U << 21));
    poke_record(*dev, sysfile::secure, at + 0x10, flipped);
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    CHECK(before->count(Code::attr_header_invalid) == 1);
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    for (const auto& a : r->actions) {
        UNSCOPED_INFO(a);
    }
    CHECK(std::ranges::contains(
        r->actions,
        std::string(
            "Corrected the value length of the $STANDARD_INFORMATION of file record segment 9 (2097224 to 72).")));
    CHECK(r->clean);
    CHECK(r->after.findings.empty());
    CHECK_FALSE(r->data_loss.any());
}

TEST_CASE("a flipped length of a resident attribute in $BadClus is corrected", "[hardening]") {
    // Bit-flip seed 40: the length of the $FILE_NAME of $BadClus (record 8) read 8 more than it
    // is. The walk of the attributes then broke in the next one, $BadClus lost its $Bad stream,
    // and the repair wrote nothing.
    auto dev = volume();
    u32 rs = 0;
    Bytes raw;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        rs = (*vol)->record_size();
        auto off = (*vol)->record_offset(sysfile::badclus);
        REQUIRE(off.has_value());
        raw.resize(rs);
        REQUIRE(dev->read(*off, raw).has_value());
    }
    u64 at = get<u16>(raw, 0x14);
    u64 fn = 0;
    while (at + 0x18 <= rs && get<u32>(raw, at) != 0xFFFF'FFFF) {
        if (get<u32>(raw, at) == static_cast<u32>(AttrType::file_name)) {
            fn = at;
            break;
        }
        at += get<u32>(raw, at + 4);
    }
    REQUIRE(fn != 0);
    const u32 len = get<u32>(raw, fn + 4);
    REQUIRE(len == align_up(get<u16>(raw, fn + 0x14) + u64{get<u32>(raw, fn + 0x10)}, 8));
    Bytes flipped(4);
    put<u32>(flipped, 0, len + 8);
    poke_record(*dev, sysfile::badclus, fn + 4, flipped);
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    CHECK(before->count(Code::attr_header_invalid) == 1);
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    for (const auto& a : r->actions) {
        UNSCOPED_INFO(a);
    }
    CHECK(std::ranges::contains(
        r->actions,
        std::format("Corrected the length of an attribute of file record segment 8 ({} to {}).", len + 8, len)));
    CHECK(r->clean);
    CHECK(r->after.findings.empty());
    CHECK_FALSE(r->data_loss.any());
}

TEST_CASE("the files in $Extend do not move to found.000 when $Extend cannot be used", "[hardening]") {
    // As the test above, but record 11 cannot be read at all. Windows looks for $Quota, $ObjId
    // and $Reparse in $Extend, so they must not move.
    auto dev = volume();
    REQUIRE(test::find_path(*dev, "/$Extend/$Quota").has_value());
    poke_record(*dev, sysfile::extend, 0, Bytes{std::byte{'B'}, std::byte{'A'}, std::byte{'A'}, std::byte{'D'}});
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    for (const auto& a : r->actions) {
        UNSCOPED_INFO(a);
    }
    for (const auto& n : r->notes) {
        UNSCOPED_INFO(n);
    }
    CHECK(std::ranges::any_of(r->notes,
                              [](const std::string& n) { return n.find("is in $Extend") != std::string::npos; }));
    for (const char* name : {"$Quota", "$ObjId", "$Reparse"}) {
        CAPTURE(name);
        CHECK_FALSE(test::find_path(ov, std::format("/found.000/{}", name)).has_value());
    }
    CHECK_FALSE(std::ranges::any_of(r->actions,
                                    [](const std::string& a) { return a.starts_with("Recovering orphaned file $"); }));
}

TEST_CASE("a $MFT record of the mirror range with a bad name is restored from its clean $MFTMirr copy", "[hardening]") {
    // A bit flip in the name length of the $FILE_NAME of $LogFile (record 2) in $MFT: the record
    // still parses, so the mirror repair took it as the good copy and copied it over the clean
    // mirror copy. The root index then lost $LogFile.
    auto dev = volume();
    u64 off = 0;
    u32 rs = 0;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        rs = (*vol)->record_size();
        auto at = (*vol)->record_offset(sysfile::logfile);
        REQUIRE(at.has_value());
        off = *at;
    }
    Bytes raw(rs);
    REQUIRE(dev->read(off, raw).has_value());
    // Walk the attributes of the record to the $FILE_NAME value.
    u64 a = get<u16>(raw, 0x14);
    u64 name_length = 0;
    while (a + 8 <= rs && get<u32>(raw, a) != 0xFFFF'FFFF) {
        if (get<u32>(raw, a) == static_cast<u32>(AttrType::file_name)) {
            name_length = a + get<u16>(raw, a + 0x14) + 0x40;
            break;
        }
        a += get<u32>(raw, a + 4);
    }
    REQUIRE(name_length != 0);
    REQUIRE(name_length % 512 < 510); // not a byte that the fixups replace
    REQUIRE(dev->write(off + name_length, Bytes{std::byte{0xFF}}).has_value());
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    CHECK(before->count(Code::attr_value_invalid) == 1);
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    for (const auto& act : r->actions) {
        UNSCOPED_INFO(act);
    }
    CHECK(std::ranges::contains(r->actions, std::string("Restored $MFT record 2 from $MFTMirr.")));
    CHECK(r->clean);
    CHECK(r->after.findings.empty());
    CHECK_FALSE(r->data_loss.any());
    auto log = test::find_path(ov, "/$LogFile");
    REQUIRE(log.has_value());
    CHECK(log->record() == sysfile::logfile);
}

TEST_CASE("an older $MFTMirr copy is not restored over a newer $MFT record", "[hardening]") {
    // Review AC4: the restore needed only "the primary is not clean and the mirror copy is clean".
    // A tool that did not update $MFTMirr leaves an older copy there, and the repair wrote it over
    // the newer primary. Now the two copies must have the same LSN and sequence number.
    const u64 field = GENERATE(0x08U, 0x10U); // the LSN or the sequence number
    auto dev = volume();
    u64 off = 0;
    u64 mirror_off = 0;
    u32 rs = 0;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        rs = (*vol)->record_size();
        auto at = (*vol)->record_offset(sysfile::logfile);
        REQUIRE(at.has_value());
        off = *at;
        auto mirr = (*vol)->read_record(sysfile::mftmirr);
        REQUIRE(mirr.has_value());
        const auto* d = mirr->record.find(AttrType::data);
        REQUIRE(d != nullptr);
        REQUIRE_FALSE(d->runs.empty());
        mirror_off = static_cast<u64>(d->runs.front().lcn) * (*vol)->cluster_size() + sysfile::logfile * rs;
    }
    Bytes raw(rs);
    REQUIRE(dev->read(off, raw).has_value());
    Bytes mirror(rs);
    REQUIRE(dev->read(mirror_off, mirror).has_value());
    REQUIRE(mirror == raw);
    // The same flip in the name length as in the test above.
    u64 a = get<u16>(raw, 0x14);
    u64 name_length = 0;
    while (a + 8 <= rs && get<u32>(raw, a) != 0xFFFF'FFFF) {
        if (get<u32>(raw, a) == static_cast<u32>(AttrType::file_name)) {
            name_length = a + get<u16>(raw, a + 0x14) + 0x40;
            break;
        }
        a += get<u32>(raw, a + 4);
    }
    REQUIRE(name_length != 0);
    REQUIRE(name_length % 512 < 510);
    REQUIRE(dev->write(off + name_length, Bytes{std::byte{0xFF}}).has_value());
    // Make the mirror copy an older version of the record.
    Bytes older(2);
    put<u16>(older, 0, static_cast<u16>(get<u16>(mirror, field) - 1));
    REQUIRE(dev->write(mirror_off + field, older).has_value());
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    for (const auto& act : r->actions) {
        UNSCOPED_INFO(act);
    }
    CHECK_FALSE(std::ranges::contains(r->actions, std::string("Restored $MFT record 2 from $MFTMirr.")));
    Bytes after(rs);
    REQUIRE(ov.read(off, after).has_value());
    CHECK(get<u64>(after, 0x08) == get<u64>(raw, 0x08));
    CHECK(get<u16>(after, 0x10) == get<u16>(raw, 0x10));
}

TEST_CASE("growing the $MFT writes the records after its data size", "[hardening]") {
    auto dev = volume();
    u64 rs = 0;
    u64 alloc = 0;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        rs = (*vol)->record_size();
        auto mft = (*vol)->read_record(sysfile::mft);
        REQUIRE(mft.has_value());
        alloc = mft->record.find(AttrType::data)->allocated_size;
        // Put bytes that are not a record into the last 4 records, which are not in use.
        for (u64 n = (alloc / rs) - 4; n < alloc / rs; ++n) {
            auto r = (*vol)->read_record(n);
            REQUIRE(r.has_value());
            REQUIRE_FALSE(r->record.in_use());
            auto off = (*vol)->record_offset(n);
            REQUIRE(off.has_value());
            REQUIRE(dev->write(*off, Bytes(rs, std::byte{0xA5})).has_value());
        }
    }
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto mft = (*w)->load(sysfile::mft);
        REQUIRE(mft.has_value());
        auto* data = mft->find(AttrType::data);
        data->data_size = data->initialized_size = alloc - (4 * rs);
        REQUIRE((*w)->store(*mft).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        REQUIRE((*w)->grow_mft(64).has_value());
    }
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    auto mft = (*vol)->read_record(sysfile::mft);
    REQUIRE(mft.has_value());
    const u64 records = mft->record.find(AttrType::data)->data_size / rs;
    REQUIRE(records > alloc / rs);
    for (u64 n = (alloc / rs) - 4; n < records; ++n) {
        CAPTURE(n);
        auto r = (*vol)->read_record(n);
        REQUIRE(r.has_value());
        CHECK(r->record.stored_number == n);
    }
}

TEST_CASE("the MBR reader finds logical partitions and stops at a loop in the EBR chain", "[hardening]") {
    MemoryDevice disk(8ULL << 20); // 16384 sectors
    auto sector_with = [](std::initializer_list<std::array<u32, 3>> entries) {
        Bytes s(512);
        std::size_t e = 0x1BE;
        for (const auto& [type, start, count] : entries) {
            put<u8>(s, e + 4, static_cast<u8>(type));
            put<u32>(s, e + 8, start);
            put<u32>(s, e + 12, count);
            e += 16;
        }
        put<u16>(s, 510, 0xAA55);
        return s;
    };
    // An extended partition at sector 2048 with two EBRs. The second EBR links back to the first.
    REQUIRE(disk.write(0, sector_with({{0x0F, 2048, 12288}})).has_value());
    REQUIRE(disk.write(2048ULL * 512, sector_with({{0x07, 63, 1000}, {0x05, 2048, 2000}})).has_value());
    REQUIRE(disk.write(4096ULL * 512, sector_with({{0x07, 63, 1000}, {0x05, 0, 2000}})).has_value());
    Bytes boot(512);
    std::memcpy(boot.data() + 3, "NTFS    ", 8);
    REQUIRE(disk.write(2111ULL * 512, boot).has_value());
    auto p = list_partitions(disk);
    REQUIRE(p.has_value());
    REQUIRE(p->size() == 2);
    CHECK((*p)[0].index == 5);
    CHECK((*p)[0].offset == 2111ULL * 512);
    CHECK((*p)[0].has_ntfs_signature);
    CHECK((*p)[1].index == 6);
    CHECK((*p)[1].offset == 4159ULL * 512);
    // An EBR with an empty entry does not use a number, as in Linux.
    REQUIRE(disk.write(2048ULL * 512, sector_with({{0, 0, 0}, {0x05, 2048, 2000}})).has_value());
    REQUIRE(disk.write(4096ULL * 512, sector_with({{0x07, 63, 1000}})).has_value());
    auto e = list_partitions(disk);
    REQUIRE(e.has_value());
    REQUIRE(e->size() == 1);
    CHECK((*e)[0].index == 5);
    CHECK((*e)[0].offset == 4159ULL * 512);
    REQUIRE(disk.write(2048ULL * 512, sector_with({{0x07, 63, 1000}, {0x05, 2048, 2000}})).has_value());
    // A link to the same EBR is a loop too.
    REQUIRE(disk.write(4096ULL * 512, sector_with({{0x07, 63, 1000}, {0x05, 2048, 2000}})).has_value());
    auto q = list_partitions(disk);
    REQUIRE(q.has_value());
    CHECK(q->size() == 2);
}

namespace {
// Adds attr to the record, in the order of the attribute types, with a new instance tag.
void add_attribute(MftRecord& rec, Attribute a) {
    a.instance = rec.next_instance++;
    auto at = std::ranges::find_if(rec.attrs, [&](const Attribute& b) { return b.type > a.type; });
    rec.attrs.insert(at, std::move(a));
}

Attribute resident(AttrType type, Bytes value, std::u16string name = {}) {
    Attribute a;
    a.type = type;
    a.resident = true;
    a.name = std::move(name);
    a.value = std::move(value);
    return a;
}
} // namespace

TEST_CASE("a reparse point or object id that no $Extend index lists is found", "[hardening]") {
    auto dev = volume();
    auto ref = test::find_path(*dev, "/docs/readme.txt");
    REQUIRE(ref.has_value());
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(ref->record());
        REQUIRE(rec.has_value());
        Bytes reparse(8);
        put<u32>(reparse, 0, 0x8000'0017); // a Microsoft tag with no data
        add_attribute(*rec, resident(AttrType::reparse_point, reparse));
        add_attribute(*rec, resident(AttrType::object_id, Bytes(16, std::byte{0x42})));
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    CHECK(r->count(Code::extend_index_entry_missing) == 2);

    // A $R entry with the wrong sequence number.
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        IndexEntry e;
        e.key = Bytes(12);
        put<u32>(e.key, 0, 0x8000'0017);
        put<u64>(e.key, 4, FileRef(ref->record(), static_cast<u16>(ref->sequence() + 1)).raw);
        e.head = 0;
        IndexRootHeader h;
        h.indexed_type = 0;
        h.collation = Collation::ntofs_ulongs;
        h.block_size = 4096;
        h.clusters_per_block = 1;
        REQUIRE((*w)->rebuild_index(26, u"$R", h, std::vector{e}).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto r2 = check_volume(*dev);
    REQUIRE(r2.has_value());
    CHECK(r2->count(Code::index_entry_sequence_mismatch) == 1);
    CHECK(r2->count(Code::extend_index_entry_missing) == 2);
}

TEST_CASE("a directory with two names is found", "[hardening]") {
    auto dev = volume();
    auto ref = test::find_path(*dev, "/docs");
    REQUIRE(ref.has_value());
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(ref->record());
        REQUIRE(rec.has_value());
        const Attribute* fn = rec->find(AttrType::file_name);
        REQUIRE(fn != nullptr);
        add_attribute(*rec, *fn);
        rec->link_count = 2;
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    CHECK(r->count(Code::directory_hard_link) == 1);
}

TEST_CASE("an attribute in an extension record that the list does not list is found", "[hardening]") {
    auto dev = volume();
    auto ref = test::find_path(*dev, "/docs/readme.txt");
    REQUIRE(ref.has_value());
    const u64 ext = move_to_extension(*dev, ref->record(), AttrType::data);
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    CHECK(before->count(Code::attr_not_listed) == 0);
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(ext);
        REQUIRE(rec.has_value());
        add_attribute(*rec, resident(AttrType::data, Bytes(8, std::byte{1}), u"hidden"));
        // store() refuses this record, so write its bytes.
        auto raw = serialize_record(*rec, static_cast<u32>((*w)->volume().record_size()));
        REQUIRE(raw.has_value());
        REQUIRE((*w)->write_raw_record(ext, *raw).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    CHECK(r->count(Code::attr_not_listed) == 1);
}

TEST_CASE("two Win32 names that differ only in case are found, and POSIX names are not", "[hardening]") {
    const auto ns = GENERATE(FileNameSpace::win32, FileNameSpace::posix);
    auto dev = volume();
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto root = (*w)->load(sysfile::root);
        REQUIRE(root.has_value());
        std::vector<IndexEntry> entries = walk_index((*w)->volume(), *root, u"$I30").entries;
        // create_file() does not add the index entries. Add them, and rebuild the root index.
        for (const char16_t* name : {u"Notes.txt", u"NOTES.TXT"}) {
            NewFileSpec s;
            s.parent = FileRef(sysfile::root, sysfile::root);
            s.name = name;
            s.name_space = ns;
            auto made = (*w)->create_file(s);
            REQUIRE(made.has_value());
            entries.push_back(make_file_name_entry(made->ref, made->file_name));
        }
        const Collator coll(Collation::file_name, &(*w)->upcase());
        std::ranges::sort(entries, [&](const auto& a, const auto& b) { return coll.compare(a.key, b.key) < 0; });
        IndexRootHeader h;
        h.block_size = (*w)->volume().boot().index_block_size;
        h.clusters_per_block = 1;
        REQUIRE((*w)->rebuild_index(sysfile::root, u"$I30", h, entries).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    // A Win32 name without a DOS name is also a minor problem.
    CHECK(r->findings.size() == r->count(Code::file_name_case_duplicate) + r->count(Code::file_name_dos_missing));
    CHECK(r->count(Code::file_name_case_duplicate) == (ns == FileNameSpace::win32 ? 1U : 0U));
    CHECK(r->count(Code::file_name_dos_missing) == (ns == FileNameSpace::win32 ? 2U : 0U));
}

TEST_CASE("a name in the Win32 and DOS namespace that is not a valid 8.3 name is found and corrected", "[hardening]") {
    // Windows chkdsk says "All filenames for File ... are invalid" for such a name.
    auto dev = volume();
    u64 made_record = 0;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto root = (*w)->load(sysfile::root);
        REQUIRE(root.has_value());
        std::vector<IndexEntry> entries = walk_index((*w)->volume(), *root, u"$I30").entries;
        NewFileSpec s;
        s.parent = FileRef(sysfile::root, sysfile::root);
        s.name = u"long name.txt";
        auto made = (*w)->create_file(s);
        REQUIRE(made.has_value());
        made_record = made->ref.record();
        auto rec = (*w)->load(made_record);
        REQUIRE(rec.has_value());
        auto* a = rec->find(AttrType::file_name);
        auto fn = FileNameAttr::parse(a->value);
        REQUIRE(fn.has_value());
        CHECK(fn->name_space == FileNameSpace::posix);
        fn->name_space = FileNameSpace::win32_and_dos;
        a->value = fn->serialize();
        REQUIRE((*w)->store(*rec).has_value());
        entries.push_back(make_file_name_entry(made->ref, a->value));
        const Collator coll(Collation::file_name, &(*w)->upcase());
        std::ranges::sort(entries, [&](const auto& x, const auto& y) { return coll.compare(x.key, y.key) < 0; });
        IndexRootHeader h;
        h.block_size = (*w)->volume().boot().index_block_size;
        h.clusters_per_block = 1;
        REQUIRE((*w)->rebuild_index(sysfile::root, u"$I30", h, entries).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    CHECK(before->findings.size() == 1);
    CHECK(before->count(Code::file_name_dos_invalid) == 1);
    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    auto after = check_volume(*dev);
    REQUIRE(after.has_value());
    CHECK(after->findings.empty());
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(made_record);
    REQUIRE(rec.has_value());
    auto fn = FileNameAttr::parse(rec->record.find(AttrType::file_name)->value);
    REQUIRE(fn.has_value());
    CHECK(fn->name_space == FileNameSpace::posix);
    auto root = (*vol)->read_record(sysfile::root);
    REQUIRE(root.has_value());
    bool key_posix = false;
    for (const auto& e : walk_index(**vol, root->record, u"$I30").entries) {
        auto k = FileNameAttr::parse(e.key);
        if (k && e.file_ref().record() == made_record) {
            key_posix = k->name_space == FileNameSpace::posix;
        }
    }
    CHECK(key_posix);
}

TEST_CASE("a Win32 name without a DOS name is found and moved to the POSIX namespace", "[hardening]") {
    // Windows chkdsk says "Minor file name errors were detected" for such a name.
    auto dev = volume();
    u64 made_record = 0;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto root = (*w)->load(sysfile::root);
        REQUIRE(root.has_value());
        std::vector<IndexEntry> entries = walk_index((*w)->volume(), *root, u"$I30").entries;
        NewFileSpec s;
        s.parent = FileRef(sysfile::root, sysfile::root);
        s.name = u"long name.txt";
        s.name_space = FileNameSpace::win32;
        auto made = (*w)->create_file(s);
        REQUIRE(made.has_value());
        made_record = made->ref.record();
        auto rec = (*w)->load(made_record);
        REQUIRE(rec.has_value());
        auto* a = rec->find(AttrType::file_name);
        auto fn = FileNameAttr::parse(a->value);
        REQUIRE(fn.has_value());
        CHECK(fn->name_space == FileNameSpace::win32);
        entries.push_back(make_file_name_entry(made->ref, a->value));
        const Collator coll(Collation::file_name, &(*w)->upcase());
        std::ranges::sort(entries, [&](const auto& x, const auto& y) { return coll.compare(x.key, y.key) < 0; });
        IndexRootHeader h;
        h.block_size = (*w)->volume().boot().index_block_size;
        h.clusters_per_block = 1;
        REQUIRE((*w)->rebuild_index(sysfile::root, u"$I30", h, entries).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    CHECK(before->findings.size() == 1);
    CHECK(before->count(Code::file_name_dos_missing) == 1);
    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    auto after = check_volume(*dev);
    REQUIRE(after.has_value());
    CHECK(after->findings.empty());
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(made_record);
    REQUIRE(rec.has_value());
    auto fn = FileNameAttr::parse(rec->record.find(AttrType::file_name)->value);
    REQUIRE(fn.has_value());
    CHECK(fn->name_space == FileNameSpace::posix);
    auto root = (*vol)->read_record(sysfile::root);
    REQUIRE(root.has_value());
    bool key_posix = false;
    for (const auto& e : walk_index(**vol, root->record, u"$I30").entries) {
        auto k = FileNameAttr::parse(e.key);
        if (k && e.file_ref().record() == made_record) {
            key_posix = k->name_space == FileNameSpace::posix;
        }
    }
    CHECK(key_posix);
}

TEST_CASE("a step that fails before it changes anything is skipped, and the repair goes on", "[hardening]") {
    auto dev = volume();
    auto many = test::find_path(*dev, "/many");
    REQUIRE(many.has_value());
    auto readme = test::find_path(*dev, "/docs/readme.txt");
    REQUIRE(readme.has_value());
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto root = (*w)->load(many->record());
        REQUIRE(root.has_value());
        auto walk = walk_index((*w)->volume(), *root, u"$I30");
        REQUIRE(walk.entries.size() > 10);
        // Files in /many that its index does not list. The new index needs more clusters.
        for (int i = 0; i < 200; ++i) {
            NewFileSpec s;
            s.parent = *many;
            s.name = from_utf8(std::format("{:0>120}", i));
            REQUIRE((*w)->create_file(s).has_value());
        }
        auto rec = (*w)->load(readme->record());
        REQUIRE(rec.has_value());
        rec->link_count = 5;
        REQUIRE((*w)->store(*rec).has_value());
        // No free cluster for the new index blocks.
        for (u64 c = 0; c < (*w)->volume().cluster_count(); ++c) {
            (*w)->set_cluster_bits(c, 1, true);
        }
        REQUIRE((*w)->flush().has_value());
    }
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    // The first pass cannot rebuild the index, but it corrects the link count. The bitmap fix at
    // the end of the pass frees the clusters, and the next pass rebuilds the index.
    CHECK(std::ranges::any_of(r->actions, [](const std::string& a) { return a.starts_with("Did not rebuild index"); }));
    CHECK(std::ranges::any_of(r->actions, [](const std::string& a) { return a.starts_with("Rebuilt index"); }));
    CHECK(r->after.count(Code::link_count_mismatch) == 0);
    CHECK(r->clean);
}

TEST_CASE("a record that cannot be read keeps its directory entry and its bitmap bit", "[hardening]") {
    auto dev = volume();
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    auto readme = test::find_path(*dev, "/docs/readme.txt");
    REQUIRE(readme.has_value());
    u64 off = 0;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        // A file that the index of /docs still lists, so that the repair rebuilds the index.
        REQUIRE((*w)->free_record(readme->record()).has_value());
        // A wrong $MFT bitmap bit, so that the repair corrects the $MFT bitmap.
        (*w)->set_mft_bit(readme->record(), true);
        REQUIRE((*w)->flush().has_value());
        auto o = (*w)->volume().record_offset(big->record());
        REQUIRE(o.has_value());
        off = *o;
    }
    BadClusterDevice bad(*dev, off, off + 1024);
    OverlayDevice ov(bad);
    RepairOptions opts;
    auto r = repair_volume(ov, opts);
    REQUIRE(r.has_value());
    CHECK(r->before.count(Code::record_unreadable) == 1);
    CHECK(r->before.count(Code::index_entry_target_free) >= 1);
    CHECK(r->data_loss.records_lost == 0);
    CHECK(r->data_loss.names_lost == 0);
    CHECK(std::ranges::any_of(r->actions, [](const std::string& a) { return a.starts_with("Rebuilt index"); }));
    auto vol = Volume::open(ov);
    REQUIRE(vol.has_value());
    auto docs_ref = test::find_path(*dev, "/docs");
    REQUIRE(docs_ref.has_value());
    auto docs = (*vol)->read_record(docs_ref->record());
    REQUIRE(docs.has_value());
    auto walk = walk_index(**vol, docs->record, u"$I30");
    CHECK(
        std::ranges::any_of(walk.entries, [&](const IndexEntry& e) { return e.file_ref().record() == big->record(); }));
    CHECK_FALSE(std::ranges::any_of(walk.entries,
                                    [&](const IndexEntry& e) { return e.file_ref().record() == readme->record(); }));
    auto w = VolumeWriter::open(ov);
    REQUIRE(w.has_value());
    CHECK((*w)->mft_bit(big->record()));
    CHECK_FALSE((*w)->mft_bit(readme->record()));
}

namespace {
// Rebuilds $SII and $SDH of $Secure from these $SDS entries.
void write_security_indexes(VolumeWriter& w, std::span<const SdsEntry> sii_entries,
                            std::span<const SdsEntry> sdh_entries) {
    IndexRootHeader h;
    h.indexed_type = 0; // a view index
    h.block_size = w.volume().boot().index_block_size;
    h.clusters_per_block = 1;
    std::vector<IndexEntry> sii;
    for (const auto& e : sii_entries) {
        Bytes k(4);
        put<u32>(k, 0, e.security_id);
        sii.push_back(make_view_entry(k, sds_header_bytes(e)));
    }
    std::vector<IndexEntry> sdh;
    for (const auto& e : sdh_entries) {
        Bytes k(8);
        put<u32>(k, 0, e.hash);
        put<u32>(k, 4, e.security_id);
        sdh.push_back(make_view_entry(k, sds_header_bytes(e)));
    }
    h.collation = Collation::ntofs_ulong;
    REQUIRE(w.rebuild_index(sysfile::secure, u"$SII", h, sii).has_value());
    h.collation = Collation::ntofs_security_hash;
    REQUIRE(w.rebuild_index(sysfile::secure, u"$SDH", h, sdh).has_value());
}

std::vector<SdsEntry> sds_entries(VolumeWriter& w) {
    auto rec = w.load(sysfile::secure);
    REQUIRE(rec.has_value());
    auto sds = w.volume().read_attribute(*rec, AttrType::data, u"$SDS", 1ULL << 30);
    REQUIRE(sds.has_value());
    return scan_sds(*sds).entries;
}
} // namespace

TEST_CASE("a used security id that is in no index is found and repaired", "[hardening]") {
    auto dev = volume();
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        write_security_indexes(**w, {}, {});
        REQUIRE((*w)->flush().has_value());
    }
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    CHECK(r->count(Code::security_index_mismatch) >= 1);
    OverlayDevice ov(*dev);
    auto rep = repair_volume(ov, {});
    REQUIRE(rep.has_value());
    CHECK(rep->clean);
}

TEST_CASE("a security id that $SDS holds twice uses the entry that $SII gives", "[hardening]") {
    auto dev = volume();
    SdsEntry second;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto entries = sds_entries(**w);
        REQUIRE(entries.size() == 1);
        const SdsEntry& first = entries.front();
        // A copy of the entry with the same id, after the first one in block 0 and in its mirror.
        second = first;
        second.offset = align_up(first.offset + first.length, 16);
        Bytes bytes = sds_header_bytes(second);
        bytes.insert(bytes.end(), first.descriptor.begin(), first.descriptor.end());
        auto rec = (*w)->load(sysfile::secure);
        REQUIRE(rec.has_value());
        auto view = (*w)->volume().attribute(*rec, AttrType::data, u"$SDS");
        REQUIRE(view.has_value());
        REQUIRE((*w)->write_stream(view->runs, second.offset, bytes).has_value());
        REQUIRE((*w)->write_stream(view->runs, second.offset + sds_block_size, bytes).has_value());
        // $SII gives the second entry. $SDH is empty, so the repair rebuilds both indexes.
        write_security_indexes(**w, std::vector{second}, {});
        REQUIRE((*w)->flush().has_value());
    }
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    CHECK(r->count(Code::security_stream_invalid) == 1);
    CHECK(r->model.security_entry_offsets.at(second.security_id) == second.offset);
    OverlayDevice ov(*dev);
    auto rep = repair_volume(ov, {});
    REQUIRE(rep.has_value());
    auto w = VolumeWriter::open(ov);
    REQUIRE(w.has_value());
    auto rec = (*w)->load(sysfile::secure);
    REQUIRE(rec.has_value());
    auto sii = walk_index((*w)->volume(), *rec, u"$SII");
    CHECK(sii.findings.empty());
    REQUIRE(sii.entries.size() == 1);
    CHECK(get<u64>(sii.entries.front().data, 8) == second.offset);
    auto sdh = walk_index((*w)->volume(), *rec, u"$SDH");
    REQUIRE(sdh.entries.size() == 1);
    CHECK(get<u64>(sdh.entries.front().data, 8) == second.offset);
}

TEST_CASE("an image that ends inside $MFT opens with the records that it holds", "[hardening]") {
    auto dev = volume();
    u64 mft_lcn = 0;
    u64 cs = 0;
    u64 rs = 0;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        cs = (*vol)->cluster_size();
        rs = (*vol)->record_size();
        REQUIRE_FALSE((*vol)->mft_runs().empty());
        mft_lcn = static_cast<u64>((*vol)->mft_runs().front().lcn);
        REQUIRE((*vol)->mft_runs().front().length > 8);
    }
    // Keep 8 clusters of the first $MFT run.
    dev->data().resize(static_cast<std::size_t>((mft_lcn + 8) * cs));
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    CHECK((*vol)->mft_record_count() == 8 * cs / rs);
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    CHECK(r->completed);
}

TEST_CASE("the $O index of $Quota is not taken for the $O index of $ObjId", "[hardening]") {
    auto dev = volume();
    auto ref = test::find_path(*dev, "/docs/readme.txt");
    REQUIRE(ref.has_value());
    auto objid = test::find_path(*dev, "/$Extend/$ObjId");
    REQUIRE(objid.has_value());
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(ref->record());
        REQUIRE(rec.has_value());
        add_attribute(*rec, resident(AttrType::object_id, Bytes(16, std::byte{0x42})));
        REQUIRE((*w)->store(*rec).has_value());
        // $ObjId loses its $O index. $Quota still has a complete $O index.
        auto obj = (*w)->load(objid->record());
        REQUIRE(obj.has_value());
        std::erase_if(obj->attrs, [](const Attribute& a) { return a.type == AttrType::index_root; });
        REQUIRE((*w)->store(*obj).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    CHECK(r->count(Code::extend_index_entry_missing) == 0);
}

TEST_CASE("a hiberfil.sys that cannot be read counts as hibernated", "[hardening]") {
    const auto variant = GENERATE(0, 1, 2);
    CAPTURE(variant);
    auto dev = volume();
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        NewFileSpec s;
        s.parent = FileRef(sysfile::root, sysfile::root);
        s.name = u"hiberfil.sys";
        s.data = Bytes(8192, std::byte{0});
        s.sparse = variant == 1; // a sparse first cluster
        auto made = (*w)->create_file(s);
        REQUIRE(made.has_value());
        if (variant == 0) {
            // No $DATA attribute.
            auto rec = (*w)->load(made->ref.record());
            REQUIRE(rec.has_value());
            std::erase_if(rec->attrs, [](const Attribute& a) { return a.type == AttrType::data; });
            REQUIRE((*w)->store(*rec).has_value());
        }
        REQUIRE((*w)->flush().has_value());
    }
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    // Variant 2 is a file of zeros that can be read: Windows is not hibernated.
    CHECK(r->model.hibernated == (variant != 2));
}

TEST_CASE("the gate compares only counts for a code over the findings cap", "[hardening]") {
    RepairResult r;
    r.before.completed = r.after.completed = true;
    // Before: 2000 findings are kept and 10 are left out. After: the repair fixed the first 10,
    // so the 2000 that are kept now include the 10 that were left out before.
    for (u64 n = 100; n < 2100; ++n) {
        r.before.findings.push_back(make_finding(Code::index_entry_target_free, n, "x"));
    }
    r.before.suppressed[Code::index_entry_target_free] = 10;
    for (u64 n = 110; n < 2110; ++n) {
        r.after.findings.push_back(make_finding(Code::index_entry_target_free, n, "x"));
    }
    CHECK(new_problems(r.before, r.after).empty());
    CHECK(repair_regressions(r).empty());
    // More findings after the repair is still a regression.
    r.after.suppressed[Code::index_entry_target_free] = 50;
    CHECK_FALSE(repair_regressions(r).empty());
}

#ifndef _WIN32
TEST_CASE("a write open of an image file that another program holds with flock is refused", "[hardening]") {
    const auto path = test::temp_path("flock.img");
    {
        std::ofstream f(path, std::ios::binary);
        f << std::string(4096, '\0');
    }
    const int other = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    REQUIRE(other >= 0);
    REQUIRE(::flock(other, LOCK_EX | LOCK_NB) == 0);
    auto dev = FileDevice::open(path, OpenMode::read_write);
    CHECK_FALSE(dev.has_value());
    if (!dev) {
        CHECK(dev.error().code == Errc::busy);
    }
    // --no-lock does not skip a lock that another program holds.
    CHECK_FALSE(FileDevice::open(path, OpenMode::read_write, ImageLock::optional).has_value());
    ::close(other);
    CHECK(FileDevice::open(path, OpenMode::read_write).has_value());
    std::filesystem::remove(path);
}
#endif

TEST_CASE("a wrong compression unit is corrected by the repair", "[hardening]") {
    auto dev = volume();
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(big->record());
        REQUIRE(rec.has_value());
        auto* d = rec->find(AttrType::data);
        REQUIRE(d != nullptr);
        REQUIRE_FALSE(d->resident);
        d->compression_unit = 7;
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    REQUIRE(before->count(Code::attr_header_invalid) == 1);
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    CHECK(r->after.count(Code::attr_header_invalid) == 0);
    CHECK(r->clean);
}

TEST_CASE("a directory that shares clusters gets new clusters when its index is rebuilt", "[hardening]") {
    auto dev = volume();
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    u64 shared = 0;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        // 200 files that are in no index make the root index larger, so the rebuild needs blocks.
        for (int i = 0; i < 200; ++i) {
            NewFileSpec s;
            s.parent = FileRef(sysfile::root, sysfile::root);
            const auto name = std::format("unlisted-{:03}.txt", i);
            s.name = std::u16string(name.begin(), name.end());
            REQUIRE((*w)->create_file(s).has_value());
        }
        auto root = (*w)->load(sysfile::root);
        REQUIRE(root.has_value());
        const auto* alloc = root->find(AttrType::index_allocation, u"$I30");
        REQUIRE(alloc != nullptr);
        shared = static_cast<u64>(alloc->runs.front().lcn);
        // The user file uses the first index block of the root.
        auto file = (*w)->load(big->record());
        REQUIRE(file.has_value());
        file->find(AttrType::data)->runs.front().lcn = static_cast<i64>(shared);
        REQUIRE((*w)->store(*file).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    REQUIRE_FALSE(before->model.records_cross_linked.empty());
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    for (const auto& a : r->actions) {
        UNSCOPED_INFO(a);
    }
    CHECK(r->after.model.records_cross_linked.empty());
    CHECK(r->clean);
    auto vol = Volume::open(ov);
    REQUIRE(vol.has_value());
    auto root = (*vol)->read_record(sysfile::root);
    REQUIRE(root.has_value());
    auto walk = walk_index(**vol, root->record, u"$I30");
    CHECK(walk.findings.empty());
    CHECK(walk.entries.size() >= 200);
}

TEST_CASE("a sequence number of 0 in an attribute list entry is not checked", "[hardening]") {
    auto dev = volume();
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    const u64 ext = move_to_extension(*dev, big->record(), AttrType::data);
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto base = (*w)->load(big->record());
        REQUIRE(base.has_value());
        auto* al = base->find(AttrType::attribute_list);
        REQUIRE(al != nullptr);
        auto list = parse_attribute_list(al->value);
        REQUIRE(list.has_value());
        for (auto& e : *list) {
            if (e.ref.record() == ext) {
                e.ref = FileRef(ext, 0);
            }
        }
        al->value = serialize_attribute_list(*list);
        REQUIRE((*w)->store(*base).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(big->record());
    REQUIRE(rec.has_value());
    CHECK((*vol)->attribute(rec->record, AttrType::data).has_value());
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    CHECK(r->count(Code::attr_list_entry_dangling) == 0);
}

TEST_CASE("the runs of an extent past its last VCN are cut when the extents are joined", "[hardening]") {
    auto dev = volume();
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    u64 total = 0;
    {
        // Split $DATA in two extents. The first extent keeps all its runs, but its highest_vcn
        // ends where the second extent starts, so its runs go past its last VCN.
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto base = (*w)->load(big->record());
        REQUIRE(base.has_value());
        auto* d = base->find(AttrType::data);
        REQUIRE(d != nullptr);
        REQUIRE(d->runs.size() == 1);
        const Run all = d->runs.front();
        REQUIRE(all.length >= 4);
        total = all.length;
        const u64 k = all.length / 2;
        auto er = (*w)->allocate_record();
        REQUIRE(er.has_value());
        MftRecord ext;
        ext.number = er->record();
        ext.sequence = er->sequence();
        ext.flags = record_flags::in_use;
        ext.base = base->ref();
        Attribute tail = *d;
        tail.lowest_vcn = k;
        tail.highest_vcn = all.length - 1;
        tail.runs = {Run{k, all.lcn + static_cast<i64>(k), all.length - k}};
        tail.allocated_size = tail.data_size = tail.initialized_size = 0;
        tail.instance = ext.next_instance++;
        ext.attrs.push_back(tail);
        d->highest_vcn = k - 1;
        std::vector<AttrListEntry> list;
        for (const auto& a : base->attrs) {
            list.push_back({a.type, 0, a.lowest_vcn, base->ref(), a.instance, a.name});
        }
        list.push_back({AttrType::data, 0, k, ext.ref(), tail.instance, {}});
        std::ranges::stable_sort(list, [](const AttrListEntry& a, const AttrListEntry& b) {
            return a.type != b.type ? a.type < b.type : a.lowest_vcn < b.lowest_vcn;
        });
        Attribute al;
        al.type = AttrType::attribute_list;
        al.value = serialize_attribute_list(list);
        al.instance = base->next_instance++;
        base->attrs.push_back(al);
        std::ranges::stable_sort(base->attrs, [](const Attribute& a, const Attribute& b) { return a.type < b.type; });
        REQUIRE((*w)->store(ext).has_value());
        REQUIRE((*w)->store(*base).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(big->record());
    REQUIRE(rec.has_value());
    auto view = (*vol)->attribute(rec->record, AttrType::data);
    REQUIRE(view.has_value());
    CHECK(runlist_clusters(view->runs) == total);
    CHECK(std::ranges::is_sorted(view->runs, {}, &Run::vcn));
}

namespace {
// Makes the clusters of $MFT after the first cut clusters a sparse run in record 0, as damage to
// the runlist does. The store also writes the damaged record 0 to $MFTMirr. With keep_mirror, the
// mirror copy then gets its old bytes back. Gives the number of records that the cut runs map.
u64 cut_mft_runs(MemoryDevice& dev, u64 cut, bool keep_mirror) {
    auto w = VolumeWriter::open(dev);
    REQUIRE(w.has_value());
    const u64 cs = (*w)->volume().cluster_size();
    const u64 rs = (*w)->volume().record_size();
    const auto mirror_at = static_cast<std::ptrdiff_t>((*w)->volume().boot().mftmirr_lcn * cs);
    const Bytes mirror(dev.data().begin() + mirror_at,
                       dev.data().begin() + mirror_at + static_cast<std::ptrdiff_t>(rs));
    auto mft = (*w)->load(sysfile::mft);
    REQUIRE(mft.has_value());
    auto* data = mft->find(AttrType::data);
    REQUIRE(data != nullptr);
    REQUIRE(data->runs.size() == 1);
    const Run all = data->runs.front();
    REQUIRE(all.length > cut);
    data->runs = {Run{0, all.lcn, cut}, Run{cut, -1, all.length - cut}};
    REQUIRE((*w)->store(*mft).has_value());
    REQUIRE((*w)->flush().has_value());
    if (keep_mirror) {
        std::ranges::copy(mirror, dev.data().begin() + mirror_at);
    }
    return cut * cs / rs;
}

// Gives the number of clusters of $MFT that hold the records before the record of the file at
// path. The cut must leave the system files in the part that the runs map.
u64 clusters_before(MemoryDevice& dev, std::string_view path) {
    auto ref = test::find_path(dev, path);
    REQUIRE(ref.has_value());
    auto vol = Volume::open(dev);
    REQUIRE(vol.has_value());
    const u64 cut = ref->record() * (*vol)->record_size() / (*vol)->cluster_size();
    REQUIRE(cut * (*vol)->cluster_size() / (*vol)->record_size() >= sysfile::first_user);
    return cut;
}
} // namespace

TEST_CASE("a sparse run in $MFT record 0 makes the volume use the runs of the $MFTMirr copy", "[hardening]") {
    auto dev = volume();
    const std::string_view path = "/many/file-0039.txt";
    const u64 cut = clusters_before(*dev, path);
    cut_mft_runs(*dev, cut, true);
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    CHECK((*vol)->used_mft_mirror());
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    CHECK(r->count(Code::index_entry_target_free) == 0);
    CHECK(r->count(Code::mftmirr_mismatch) == 1);

    auto fixed = repair_volume(*dev, {});
    REQUIRE(fixed.has_value());
    CHECK(fixed->clean);
    CHECK_FALSE(fixed->data_loss.any());
    // The repair copies the mirror copy to record 0, not the damaged record 0 to the mirror.
    auto after = Volume::open(*dev);
    REQUIRE(after.has_value());
    CHECK_FALSE((*after)->used_mft_mirror());
    CHECK((*after)->mft_runs().size() == 1);
    CHECK(test::find_path(*dev, path).has_value());
}

TEST_CASE("the records after the cut of the $MFT runs keep their names and their clusters", "[hardening]") {
    auto dev = volume();
    const std::string_view path = "/many/file-0039.txt";
    const u64 cut = clusters_before(*dev, path);
    const u64 mapped = cut_mft_runs(*dev, cut, false);
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    CHECK(r->stats.records_total == mapped);
    CHECK(r->model.cluster_owners_unknown);
    CHECK(r->count(Code::index_entry_target_free) == 0);
    CHECK(r->count(Code::file_name_parent_invalid) == 0);
    CHECK(r->count(Code::directory_unreachable) == 0);
    CHECK(r->count(Code::bitmap_free_marked_used) == 0);

    // The repair must not drop the names of the files after the cut, or free their clusters.
    auto fixed = repair_volume(*dev, {});
    REQUIRE(fixed.has_value());
    CHECK_FALSE(fixed->data_loss.any());
    // Put the runs back. The volume must then be as it was.
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto mft = (*w)->load(sysfile::mft);
        REQUIRE(mft.has_value());
        auto* data = mft->find(AttrType::data);
        REQUIRE(data != nullptr);
        REQUIRE(data->runs.size() == 2);
        data->runs = {Run{0, data->runs[0].lcn, data->runs[0].length + data->runs[1].length}};
        REQUIRE((*w)->store(*mft).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto ok = check_volume(*dev);
    REQUIRE(ok.has_value());
    INFO((ok->findings.empty() ? std::string() : ok->findings.front().message));
    CHECK(ok->findings.empty());
    CHECK(test::find_path(*dev, path).has_value());
}

TEST_CASE("a skipped step does not give its log lines", "[hardening]") {
    auto dev = volume();
    auto many = test::find_path(*dev, "/many");
    REQUIRE(many.has_value());
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        // Files in /many that its index does not list. The new index needs more clusters. Two of
        // them have the same name, so the rebuild keeps only one of the two.
        for (int i = 0; i < 200; ++i) {
            NewFileSpec s;
            s.parent = *many;
            s.name = i == 199 ? from_utf8(std::format("{:0>120}", 0)) : from_utf8(std::format("{:0>120}", i));
            REQUIRE((*w)->create_file(s).has_value());
        }
        // No free cluster for the new index blocks, so the first pass skips the rebuild.
        for (u64 c = 0; c < (*w)->volume().cluster_count(); ++c) {
            (*w)->set_cluster_bits(c, 1, true);
        }
        REQUIRE((*w)->flush().has_value());
    }
    OverlayDevice ov(*dev);
    std::vector<std::string> given;
    RepairOptions o;
    o.on_action = [&](const std::string& a) { given.push_back(a); };
    auto r = repair_volume(ov, o);
    REQUIRE(r.has_value());
    auto count = [](const std::vector<std::string>& v, std::string_view start) {
        return std::ranges::count_if(v, [&](const std::string& a) { return a.starts_with(start); });
    };
    CHECK(count(r->actions, "Did not rebuild index") == 1);
    // Only a pass that rebuilt the index drops the entry.
    const auto rebuilt = count(r->actions, "Rebuilt index");
    CHECK(rebuilt >= 1);
    // The drop is given one time, also when a later pass rebuilds the index again.
    CHECK(count(r->actions, "Directory ") == 1);
    CHECK(count(given, "Directory ") == 1);
    // No index listed the new files before the repair, so no name that a user could find is lost.
    // The file whose entry the rebuild drops goes to found.000.
    CHECK(r->data_loss.names_lost == 0);
}

TEST_CASE("a user file that still shares clusters with a system file stops the repair", "[hardening]") {
    auto dev = volume();
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto bitmap = (*w)->load(sysfile::bitmap);
        REQUIRE(bitmap.has_value());
        const auto* bd = bitmap->find(AttrType::data);
        REQUIRE(bd != nullptr);
        REQUIRE_FALSE(bd->runs.empty());
        // The first run of big.bin uses the clusters of $Bitmap.
        auto rec = (*w)->load(big->record());
        REQUIRE(rec.has_value());
        auto* data = rec->find(AttrType::data);
        REQUIRE(data != nullptr);
        REQUIRE_FALSE(data->runs.empty());
        data->runs.front().lcn = bd->runs.front().lcn;
        REQUIRE((*w)->store(*rec).has_value());
        // No free cluster, so the repair cannot separate the clusters.
        for (u64 c = 0; c < (*w)->volume().cluster_count(); ++c) {
            (*w)->set_cluster_bits(c, 1, true);
        }
        REQUIRE((*w)->flush().has_value());
    }
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    // A write to $Bitmap would go into the data of big.bin. The repair must stop and write nothing.
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().message.find("system file") != std::string::npos);
    auto changed = ov.changes();
    REQUIRE(changed.has_value());
    CHECK(changed->empty());
}

TEST_CASE("a hiberfil.sys record that cannot be read or is corrupt counts as hibernated", "[hardening]") {
    const auto variant = GENERATE(0, 1, 2);
    CAPTURE(variant);
    auto dev = volume();
    u64 off = 0;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        NewFileSpec s;
        s.parent = FileRef(sysfile::root, sysfile::root);
        s.name = u"hiberfil.sys";
        s.data = Bytes(8192, std::byte{0});
        std::ranges::copy(std::string_view("hibr"), reinterpret_cast<char*>(s.data.data()));
        auto made = (*w)->create_file(s);
        REQUIRE(made.has_value());
        // The root index lists the file.
        auto root = (*w)->load(sysfile::root);
        REQUIRE(root.has_value());
        auto entries = walk_index((*w)->volume(), *root, u"$I30").entries;
        entries.push_back(make_file_name_entry(made->ref, made->file_name));
        const Collator coll(Collation::file_name, &(*w)->upcase());
        std::ranges::sort(entries, [&](const auto& a, const auto& b) { return coll.compare(a.key, b.key) < 0; });
        IndexRootHeader h;
        h.block_size = (*w)->volume().boot().index_block_size;
        h.clusters_per_block = 1;
        REQUIRE((*w)->rebuild_index(sysfile::root, u"$I30", h, entries).has_value());
        if (variant == 2) {
            // The "hibr" bytes are after the initialized size, so they read as zero.
            auto rec = (*w)->load(made->ref.record());
            REQUIRE(rec.has_value());
            auto* data = rec->find(AttrType::data);
            REQUIRE(data != nullptr);
            REQUIRE_FALSE(data->resident);
            data->initialized_size = 0;
            REQUIRE((*w)->store(*rec).has_value());
        }
        REQUIRE((*w)->flush().has_value());
        auto o = (*w)->volume().record_offset(made->ref.record());
        REQUIRE(o.has_value());
        off = *o;
    }
    if (variant == 0) {
        // A torn write: the last bytes of the first sector do not match the update sequence.
        dev->data()[off + 510] ^= std::byte{0xff};
    }
    BadClusterDevice bad(*dev, variant == 1 ? off : 0, variant == 1 ? off + 1024 : 0);
    auto r = check_volume(bad);
    REQUIRE(r.has_value());
    CHECK(r->model.hibernated == (variant != 2));
}

TEST_CASE("the refusal to grow a $MFT that shares clusters changes nothing", "[hardening]") {
    auto dev = volume();
    {
        // The last records of the $MFT were never written.
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto mft = (*w)->load(sysfile::mft);
        REQUIRE(mft.has_value());
        auto* data = mft->find(AttrType::data);
        REQUIRE(data != nullptr);
        const u64 rs = (*w)->volume().record_size();
        REQUIRE(data->initialized_size > 8 * rs);
        data->initialized_size -= 4 * rs;
        REQUIRE((*w)->store(*mft).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto w = VolumeWriter::open(*dev);
    REQUIRE(w.has_value());
    (*w)->keep_runs_of({sysfile::mft});
    const u64 before = (*w)->changes();
    auto s = (*w)->grow_mft(64);
    REQUIRE_FALSE(s.has_value());
    CHECK((*w)->changes() == before);
}

TEST_CASE("a read error in a cross-linked cluster skips the step that separates the clusters", "[hardening]") {
    auto dev = volume();
    REQUIRE(test::corrupt(*dev, "cross-link").has_value());
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    u64 from = 0;
    u64 to = 0;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(big->record());
        REQUIRE(rec.has_value());
        const auto* data = rec->find(AttrType::data);
        REQUIRE(data != nullptr);
        REQUIRE_FALSE(data->runs.empty());
        const u64 cs = (*w)->volume().cluster_size();
        // Every cluster of big.bin, so the shared clusters too, gives a read error.
        from = static_cast<u64>(data->runs.front().lcn) * cs;
        to = from + data->runs.front().length * cs;
    }
    BadClusterDevice bad(*dev, from, to);
    OverlayDevice ov(bad);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    CHECK(std::ranges::any_of(
        r->actions, [](const std::string& a) { return a.starts_with("Did not separate the cross-linked clusters"); }));
}

TEST_CASE("a kept entry does not replace the entry of a readable file and its copy is not a drop", "[hardening]") {
    auto dev = volume();
    auto docs = test::find_path(*dev, "/docs");
    REQUIRE(docs.has_value());
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    auto readme = test::find_path(*dev, "/docs/readme.txt");
    REQUIRE(readme.has_value());
    FileRef same;
    u64 off = 0;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        NewFileSpec s;
        s.parent = *docs;
        s.name = u"same.txt";
        auto made = (*w)->create_file(s);
        REQUIRE(made.has_value());
        same = made->ref;
        auto rec = (*w)->load(docs->record());
        REQUIRE(rec.has_value());
        auto entries = walk_index((*w)->volume(), *rec, u"$I30").entries;
        auto it = std::ranges::find_if(entries, [&](const IndexEntry& e) { return e.file_ref() == *big; });
        REQUIRE(it != entries.end());
        const IndexEntry copy = *it;
        entries.push_back(copy); // the same entry two times
        entries.push_back(make_file_name_entry(made->ref, made->file_name));
        // An entry of big.bin, which cannot be read, with the name of the readable file.
        entries.push_back(make_file_name_entry(*big, made->file_name));
        const Collator coll(Collation::file_name, &(*w)->upcase());
        std::ranges::sort(entries, [&](const auto& a, const auto& b) { return coll.compare(a.key, b.key) < 0; });
        IndexRootHeader h;
        h.block_size = (*w)->volume().boot().index_block_size;
        h.clusters_per_block = 1;
        REQUIRE((*w)->rebuild_index(docs->record(), u"$I30", h, entries).has_value());
        // A file that the index still lists, so that the repair rebuilds the index.
        REQUIRE((*w)->free_record(readme->record()).has_value());
        REQUIRE((*w)->flush().has_value());
        auto o = (*w)->volume().record_offset(big->record());
        REQUIRE(o.has_value());
        off = *o;
    }
    BadClusterDevice bad(*dev, off, off + 1024);
    OverlayDevice ov(bad);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    // Only the entry with the name of the readable file is dropped. big.bin keeps its own entry,
    // so a user can still find it, and no name is lost.
    CHECK(r->data_loss.names_lost == 0);
    auto vol = Volume::open(ov);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(docs->record());
    REQUIRE(rec.has_value());
    const auto entries = walk_index(**vol, rec->record, u"$I30").entries;
    CHECK(std::ranges::count_if(entries, [&](const IndexEntry& e) { return e.file_ref() == same; }) == 1);
    CHECK(std::ranges::count_if(entries, [&](const IndexEntry& e) { return e.file_ref() == *big; }) == 1);
}

TEST_CASE("the runs of one extent after a highest_vcn that is too low still read", "[hardening]") {
    auto dev = volume();
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    Bytes before;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        auto rec = (*vol)->read_record(big->record());
        REQUIRE(rec.has_value());
        auto data = (*vol)->read_attribute(rec->record, AttrType::data);
        REQUIRE(data.has_value());
        before = *data;
    }
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(big->record());
        REQUIRE(rec.has_value());
        auto* data = rec->find(AttrType::data);
        REQUIRE(data != nullptr);
        REQUIRE(data->highest_vcn > 0);
        data->highest_vcn = 0;
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(big->record());
    REQUIRE(rec.has_value());
    auto data = (*vol)->read_attribute(rec->record, AttrType::data);
    REQUIRE(data.has_value());
    // The check reads the same bytes that the repair keeps.
    CHECK(*data == before);
}

TEST_CASE("an extension with a stale base reference is not joined for a list entry with sequence 0", "[hardening]") {
    auto dev = volume();
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    const u64 ext = move_to_extension(*dev, big->record(), AttrType::data);
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto base = (*w)->load(big->record());
        REQUIRE(base.has_value());
        auto* al = base->find(AttrType::attribute_list);
        REQUIRE(al != nullptr);
        auto list = parse_attribute_list(al->value);
        REQUIRE(list.has_value());
        for (auto& e : *list) {
            if (e.ref.record() == ext) {
                e.ref = FileRef(ext, 0);
            }
        }
        al->value = serialize_attribute_list(*list);
        REQUIRE((*w)->store(*base).has_value());
        // The extension belongs to an earlier file in the same base record.
        auto x = (*w)->load(ext);
        REQUIRE(x.has_value());
        x->base = FileRef(big->record(), static_cast<u16>(big->sequence() + 1));
        REQUIRE((*w)->store(*x).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(big->record());
    REQUIRE(rec.has_value());
    CHECK_FALSE((*vol)->attribute(rec->record, AttrType::data).has_value());
}

TEST_CASE("the files in a directory that cannot be read are not moved to found", "[hardening]") {
    auto dev = volume();
    auto a = test::find_path(*dev, "/deep/a");
    REQUIRE(a.has_value());
    auto b = test::find_path(*dev, "/deep/a/b");
    REQUIRE(b.has_value());
    u64 off = 0;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        auto o = (*vol)->record_offset(a->record());
        REQUIRE(o.has_value());
        off = *o;
    }
    BadClusterDevice bad(*dev, off, off + 1024);
    auto r = check_volume(bad);
    REQUIRE(r.has_value());
    CHECK(r->count(Code::record_unreadable) == 1);
    CHECK_FALSE(r->model.orphans_to_lost_found.contains(b->record()));
    CHECK(r->count(Code::file_name_parent_invalid) == 0);
    CHECK(r->count(Code::directory_unreachable) == 0);
}

namespace {
// Gives record 0 of $MFT the runs primary, and its $MFTMirr copy the runs mirror. Each copy is
// written in its place: a writer would follow the runs that it reads.
void set_mft_runs(MemoryDevice& dev, const RunList& primary, const RunList& mirror, u64 mirror_initialized = 0,
                  u64 allocated = 0) {
    auto vol = Volume::open(dev);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(sysfile::mft);
    REQUIRE(rec.has_value());
    const u64 cs = (*vol)->cluster_size();
    const u32 rs = (*vol)->record_size();
    auto put_copy = [&](const RunList& runs, u64 lcn, u64 initialized = 0) {
        MftRecord r = rec->record;
        auto* data = r.find(AttrType::data);
        REQUIRE(data != nullptr);
        data->runs = runs;
        if (initialized != 0) {
            data->initialized_size = initialized;
        }
        if (allocated != 0) {
            data->allocated_size = allocated;
        }
        auto raw = serialize_record(r, rs);
        REQUIRE(raw.has_value());
        std::ranges::copy(*raw, dev.data().begin() + static_cast<std::ptrdiff_t>(lcn * cs));
    };
    put_copy(primary, (*vol)->boot().mft_lcn);
    put_copy(mirror, (*vol)->boot().mftmirr_lcn, mirror_initialized);
}

// The runs of $MFT in the undamaged volume. They are one run.
Run mft_run(MemoryDevice& dev) {
    auto vol = Volume::open(dev);
    REQUIRE(vol.has_value());
    REQUIRE((*vol)->mft_runs().size() == 1);
    return (*vol)->mft_runs().front();
}

// Gives the first of count free clusters that hold only zeros.
u64 free_zero_clusters(MemoryDevice& dev, u64 count) {
    auto w = VolumeWriter::open(dev);
    REQUIRE(w.has_value());
    const u64 cs = (*w)->volume().cluster_size();
    u64 len = 0;
    for (u64 c = (*w)->volume().cluster_count() / 2; c < (*w)->volume().cluster_count(); ++c) {
        const auto at = dev.data().begin() + static_cast<std::ptrdiff_t>(c * cs);
        const bool zero =
            std::all_of(at, at + static_cast<std::ptrdiff_t>(cs), [](std::byte b) { return b == std::byte{0}; });
        len = !(*w)->cluster_bit(c) && zero ? len + 1 : 0;
        if (len == count) {
            return c + 1 - count;
        }
    }
    FAIL("no free clusters");
    return 0;
}

// Copies count clusters from one place to another, so that both places hold the same records.
void copy_clusters(MemoryDevice& dev, u64 from, u64 to, u64 count, u64 cs) {
    const auto src = dev.data().begin() + static_cast<std::ptrdiff_t>(from * cs);
    const Bytes copy(src, src + static_cast<std::ptrdiff_t>(count * cs));
    std::ranges::copy(copy, dev.data().begin() + static_cast<std::ptrdiff_t>(to * cs));
}
} // namespace

TEST_CASE("a $MFT run that points to the wrong clusters makes the volume use the runs of the $MFTMirr copy",
          "[hardening]") {
    const auto variant = GENERATE(0, 1); // 0: clusters of zeros, 1: clusters of other files
    CAPTURE(variant);
    auto dev = volume();
    const u64 cut = clusters_before(*dev, "/many/file-0039.txt");
    const Run all = mft_run(*dev);
    u64 to = 0;
    if (variant == 0) {
        to = free_zero_clusters(*dev, all.length - cut);
    } else {
        auto big = test::find_path(*dev, "/docs/big.bin");
        REQUIRE(big.has_value());
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        auto rec = (*vol)->read_record(big->record());
        REQUIRE(rec.has_value());
        to = static_cast<u64>(rec->record.find(AttrType::data)->runs.front().lcn);
    }
    set_mft_runs(*dev, {Run{0, all.lcn, cut}, Run{cut, static_cast<i64>(to), all.length - cut}}, {all});
    const Bytes damaged = dev->data();
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    CHECK((*vol)->used_mft_mirror());
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    CHECK(r->count(Code::index_entry_target_free) == 0);
    CHECK(r->count(Code::cluster_cross_linked) == 0);
    auto fixed = repair_volume(*dev, {});
    REQUIRE(fixed.has_value());
    CHECK(fixed->clean);
    CHECK_FALSE(fixed->data_loss.any());
    // The repair copies the mirror copy to record 0, and changes nothing else.
    const u64 cs = (*vol)->cluster_size();
    const u64 rs = (*vol)->record_size();
    const auto r0 = static_cast<std::ptrdiff_t>(static_cast<u64>(all.lcn) * cs);
    const auto m0 = static_cast<std::ptrdiff_t>((*vol)->boot().mftmirr_lcn * cs);
    const auto len = static_cast<std::ptrdiff_t>(rs);
    CHECK(std::equal(dev->data().begin() + r0, dev->data().begin() + r0 + len, dev->data().begin() + m0));
    Bytes now = dev->data();
    std::copy(damaged.begin() + r0, damaged.begin() + r0 + len, now.begin() + r0);
    CHECK(now == damaged);
}

TEST_CASE("the records in a $MFT run that does not hold $MFT records are not known", "[hardening]") {
    auto dev = volume();
    const std::string_view path = "/many/file-0039.txt";
    const u64 cut = clusters_before(*dev, path);
    const Run all = mft_run(*dev);
    const u64 to = free_zero_clusters(*dev, all.length - cut);
    const RunList moved{Run{0, all.lcn, cut}, Run{cut, static_cast<i64>(to), all.length - cut}};
    set_mft_runs(*dev, moved, moved);
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    CHECK(r->model.cluster_owners_unknown);
    CHECK(r->count(Code::index_entry_target_free) == 0);
    CHECK(r->count(Code::mft_bitmap_mismatch_free) == 0);
    auto fixed = repair_volume(*dev, {});
    REQUIRE(fixed.has_value());
    CHECK_FALSE(fixed->data_loss.any());
    // Put the runs back. The names of the files after the cut must still be there.
    set_mft_runs(*dev, {all}, {all});
    auto ok = check_volume(*dev);
    REQUIRE(ok.has_value());
    CHECK(ok->count(Code::file_name_not_indexed) == 0);
    CHECK(ok->count(Code::mft_bitmap_mismatch_used) == 0);
    CHECK(test::find_path(*dev, path).has_value());
}

TEST_CASE("the $MFTMirr copy of record 0 is not used when its first run is not where the boot sector says",
          "[hardening]") {
    auto dev = volume();
    const u64 cut = clusters_before(*dev, "/many/file-0039.txt");
    const Run all = mft_run(*dev);
    auto cs = Volume::open(*dev).value()->cluster_size();
    // A copy of all the records in another place, so that the runs of the mirror copy lead to
    // good records.
    const u64 other = free_zero_clusters(*dev, all.length);
    copy_clusters(*dev, static_cast<u64>(all.lcn), other, all.length, cs);
    set_mft_runs(*dev, {Run{0, all.lcn, cut}, Run{cut, -1, all.length - cut}},
                 {Run{0, static_cast<i64>(other), all.length}});
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    CHECK_FALSE((*vol)->used_mft_mirror());
}

TEST_CASE("record 0 is not copied over its mirror copy when their runs differ and neither is better", "[hardening]") {
    auto dev = volume();
    const u64 cut = clusters_before(*dev, "/many/file-0039.txt");
    const Run all = mft_run(*dev);
    auto cs = Volume::open(*dev).value()->cluster_size();
    // The mirror copy maps the second part to a copy of the same records.
    const u64 other = free_zero_clusters(*dev, all.length - cut);
    copy_clusters(*dev, static_cast<u64>(all.lcn) + cut, other, all.length - cut, cs);
    set_mft_runs(*dev, {all}, {Run{0, all.lcn, cut}, Run{cut, static_cast<i64>(other), all.length - cut}});
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    CHECK((*vol)->mft_copies_disagree());
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    CHECK(std::ranges::none_of(r->actions, [](const std::string& a) {
        return a.find("record 0 ") != std::string::npos && a.starts_with("Copied");
    }));
    CHECK(std::ranges::any_of(
        r->actions, [](const std::string& a) { return a.find("neither copy was written") != std::string::npos; }));
}

TEST_CASE("record 0 and a mirror copy that split the same runs in other places agree", "[hardening]") {
    auto dev = volume();
    const Run all = mft_run(*dev);
    const u64 k = all.length / 2;
    set_mft_runs(*dev, {all}, {Run{0, all.lcn, k}, Run{k, all.lcn + static_cast<i64>(k), all.length - k}});
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    CHECK_FALSE((*vol)->mft_copies_disagree());
    CHECK_FALSE((*vol)->used_mft_mirror());
}

TEST_CASE("the repair goes on when a file shares clusters only with files that the repair does not write",
          "[hardening]") {
    // 0: a run of other.bin goes from the clusters of $Bitmap past the end of the volume.
    // 1: big.bin uses the clusters of $UpCase, and no cluster is free.
    // 2: big.bin uses the clusters of other.bin, and no cluster is free.
    const auto variant = GENERATE(0, 1, 2);
    CAPTURE(variant);
    auto dev = volume();
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto first_lcn = [&](u64 n) {
            auto rec = (*w)->load(n);
            REQUIRE(rec.has_value());
            const auto* d = rec->find(AttrType::data);
            REQUIRE(d != nullptr);
            REQUIRE_FALSE(d->runs.empty());
            return d->runs.front().lcn;
        };
        auto other = test::find_path(*dev, "/docs/other.bin");
        REQUIRE(other.has_value());
        auto big = test::find_path(*dev, "/docs/big.bin");
        REQUIRE(big.has_value());
        const u64 target = variant == 0 ? other->record() : big->record();
        auto rec = (*w)->load(target);
        REQUIRE(rec.has_value());
        auto* data = rec->find(AttrType::data);
        REQUIRE(data != nullptr);
        if (variant == 0) {
            data->runs = {Run{0, first_lcn(sysfile::bitmap), (*w)->volume().cluster_count()}};
        } else {
            // Only the first cluster of big.bin moves, so that it does not reach other files.
            const Run head = data->runs.front();
            REQUIRE(head.length >= 2);
            data->runs.erase(data->runs.begin());
            data->runs.insert(data->runs.begin(),
                              {Run{0, first_lcn(variant == 1 ? sysfile::upcase : other->record()), 1},
                               Run{1, head.lcn + 1, head.length - 1}});
        }
        REQUIRE((*w)->store(*rec).has_value());
        if (variant != 0) {
            for (u64 c = 0; c < (*w)->volume().cluster_count(); ++c) {
                (*w)->set_cluster_bits(c, 1, true);
            }
        }
        REQUIRE((*w)->flush().has_value());
    }
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    INFO((r.has_value() ? std::string() : r.error().message));
    REQUIRE(r.has_value());
}

TEST_CASE("clusters that a step gives back are free again and are not counted as a change", "[hardening]") {
    auto dev = volume();
    auto w = VolumeWriter::open(*dev);
    REQUIRE(w.has_value());
    const u64 before = (*w)->changes();
    const auto mark = (*w)->cluster_mark();
    auto runs = (*w)->allocate_clusters(5);
    REQUIRE(runs.has_value());
    CHECK((*w)->changes() != before);
    (*w)->release_clusters(mark, *runs);
    CHECK((*w)->changes() == before);
    for (const auto& r : *runs) {
        for (u64 c = 0; c < r.length; ++c) {
            CHECK_FALSE((*w)->cluster_bit(static_cast<u64>(r.lcn) + c));
        }
    }
    // The allocation hint is back too, so the next step gets the same clusters.
    auto again = (*w)->allocate_clusters(5);
    REQUIRE(again.has_value());
    CHECK(*again == *runs);
}

TEST_CASE("a skipped separation of cross-linked clusters leaves nothing in the overlay", "[hardening]") {
    auto dev = volume();
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    auto other = test::find_path(*dev, "/docs/other.bin");
    REQUIRE(other.has_value());
    u64 bad_at = 0;
    {
        // other.bin uses the first clusters of big.bin. Its own clusters become free, so that the
        // cross-link is the only problem.
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto b = (*w)->load(big->record());
        REQUIRE(b.has_value());
        const Run head = b->find(AttrType::data)->runs.front();
        auto o = (*w)->load(other->record());
        REQUIRE(o.has_value());
        auto* d = o->find(AttrType::data);
        const u64 len = runlist_clusters(d->runs);
        REQUIRE(len >= 2);
        REQUIRE(head.length >= len);
        for (const auto& r : d->runs) {
            (*w)->set_cluster_bits(static_cast<u64>(r.lcn), r.length, false);
        }
        d->runs = {Run{0, head.lcn, len}};
        REQUIRE((*w)->store(*o).has_value());
        REQUIRE((*w)->flush().has_value());
        // Only the last shared cluster gives a read error.
        bad_at = (static_cast<u64>(head.lcn) + len - 1) * (*w)->volume().cluster_size();
    }
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    REQUIRE(before->count(Code::cluster_cross_linked) > 0);
    BadClusterDevice bad(*dev, bad_at, bad_at + 4096);
    OverlayDevice ov(bad);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    CHECK(std::ranges::any_of(
        r->actions, [](const std::string& a) { return a.starts_with("Did not separate the cross-linked clusters"); }));
    // The repair marks the volume dirty, because the cross-link remains. Nothing else changes:
    // no copy is left in free clusters.
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    const u64 rs = (*vol)->record_size();
    const auto vol_at = (*vol)->record_offset(sysfile::volume);
    REQUIRE(vol_at.has_value());
    const u64 mirror_at = (*vol)->boot().mftmirr_lcn * (*vol)->cluster_size() + sysfile::volume * rs;
    auto changed = ov.changes();
    REQUIRE(changed.has_value());
    for (const auto& c : *changed) {
        INFO(std::format("{} bytes at {}", c.data.size(), c.offset));
        const bool in_volume_record = (c.offset >= *vol_at && c.offset + c.data.size() <= *vol_at + rs) ||
                                      (c.offset >= mirror_at && c.offset + c.data.size() <= mirror_at + rs);
        CHECK(in_volume_record);
    }
}

TEST_CASE("a cross-linked file whose new runs do not fit in its record is skipped", "[hardening]") {
    auto dev = volume(4096, 16ULL << 20);
    FileRef first;
    FileRef second;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        NewFileSpec s;
        s.parent = FileRef(sysfile::root, sysfile::root);
        s.name = u"long1.bin";
        s.data = Bytes(400 * 4096, std::byte{0x11});
        auto a = (*w)->create_file(s);
        REQUIRE(a.has_value());
        first = a->ref;
        s.name = u"long2.bin";
        s.data = Bytes(4096, std::byte{0x22});
        auto b = (*w)->create_file(s);
        REQUIRE(b.has_value());
        second = b->ref;
        REQUIRE((*w)->flush().has_value());
    }
    {
        // long2.bin uses the 400 clusters of long1.bin, and every second free cluster is used, so
        // that a copy needs 400 fragments.
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto a = (*w)->load(first.record());
        REQUIRE(a.has_value());
        const auto runs = a->find(AttrType::data)->runs;
        REQUIRE(runs.size() == 1);
        auto b = (*w)->load(second.record());
        REQUIRE(b.has_value());
        auto* d = b->find(AttrType::data);
        for (const auto& r : d->runs) {
            (*w)->set_cluster_bits(static_cast<u64>(r.lcn), r.length, false);
        }
        d->runs = runs;
        d->allocated_size = d->data_size = d->initialized_size = runs.front().length * 4096;
        d->highest_vcn = runs.front().length - 1;
        REQUIRE((*w)->store(*b).has_value());
        for (u64 c = 0; c < (*w)->volume().cluster_count(); c += 2) {
            (*w)->set_cluster_bits(c, 1, true);
        }
        REQUIRE((*w)->flush().has_value());
    }
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    INFO((r.has_value() ? std::string() : r.error().message));
    REQUIRE(r.has_value());
    CHECK(std::ranges::any_of(
        r->actions, [](const std::string& a) { return a.starts_with("Did not separate the cross-linked clusters"); }));
}

TEST_CASE("the repair cuts the runs of a first piece after its last VCN and keeps its last VCN", "[hardening]") {
    auto dev = volume();
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    u64 total = 0;
    {
        // Split $DATA in two extents. The first extent keeps all its runs, but its highest_vcn
        // ends where the second extent starts, so its runs go past its last VCN.
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto base = (*w)->load(big->record());
        REQUIRE(base.has_value());
        auto* d = base->find(AttrType::data);
        REQUIRE(d != nullptr);
        REQUIRE(d->runs.size() == 1);
        const Run all = d->runs.front();
        REQUIRE(all.length >= 4);
        total = all.length;
        const u64 k = all.length / 2;
        auto er = (*w)->allocate_record();
        REQUIRE(er.has_value());
        MftRecord ext;
        ext.number = er->record();
        ext.sequence = er->sequence();
        ext.flags = record_flags::in_use;
        ext.base = base->ref();
        Attribute tail = *d;
        tail.lowest_vcn = k;
        tail.highest_vcn = all.length - 1;
        tail.runs = {Run{k, all.lcn + static_cast<i64>(k), all.length - k}};
        tail.allocated_size = tail.data_size = tail.initialized_size = 0;
        tail.instance = ext.next_instance++;
        ext.attrs.push_back(tail);
        d->highest_vcn = k - 1;
        std::vector<AttrListEntry> list;
        for (const auto& a : base->attrs) {
            list.push_back({a.type, 0, a.lowest_vcn, base->ref(), a.instance, a.name});
        }
        list.push_back({AttrType::data, 0, k, ext.ref(), tail.instance, {}});
        std::ranges::stable_sort(list, [](const AttrListEntry& a, const AttrListEntry& b) {
            return a.type != b.type ? a.type < b.type : a.lowest_vcn < b.lowest_vcn;
        });
        Attribute al;
        al.type = AttrType::attribute_list;
        al.value = serialize_attribute_list(list);
        al.instance = base->next_instance++;
        base->attrs.push_back(al);
        std::ranges::stable_sort(base->attrs, [](const Attribute& a, const Attribute& b) { return a.type < b.type; });
        REQUIRE((*w)->store(ext).has_value());
        REQUIRE((*w)->store(*base).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(big->record());
    REQUIRE(rec.has_value());
    // The two pieces are still contiguous, so the whole stream can be read.
    auto view = (*vol)->attribute(rec->record, AttrType::data);
    INFO((view.has_value() ? std::string() : view.error().message));
    REQUIRE(view.has_value());
    CHECK(runlist_clusters(view->runs) == total);
    // The reader never used the runs after the last VCN, so the cut loses nothing.
    CHECK_FALSE(r->data_loss.any());
}

TEST_CASE("a corrupt hiberfil.sys record and a root index that cannot be read count as hibernated", "[hardening]") {
    auto dev = volume();
    u64 off = 0;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        NewFileSpec s;
        s.parent = FileRef(sysfile::root, sysfile::root);
        s.name = u"hiberfil.sys";
        s.data = Bytes(8192, std::byte{0});
        std::ranges::copy(std::string_view("hibr"), reinterpret_cast<char*>(s.data.data()));
        auto made = (*w)->create_file(s);
        REQUIRE(made.has_value());
        // The root index lists the file.
        auto root = (*w)->load(sysfile::root);
        REQUIRE(root.has_value());
        auto entries = walk_index((*w)->volume(), *root, u"$I30").entries;
        entries.push_back(make_file_name_entry(made->ref, made->file_name));
        const Collator coll(Collation::file_name, &(*w)->upcase());
        std::ranges::sort(entries, [&](const auto& a, const auto& b) { return coll.compare(a.key, b.key) < 0; });
        IndexRootHeader h;
        h.block_size = (*w)->volume().boot().index_block_size;
        h.clusters_per_block = 1;
        REQUIRE((*w)->rebuild_index(sysfile::root, u"$I30", h, entries).has_value());
        REQUIRE((*w)->flush().has_value());
        auto o = (*w)->volume().record_offset(made->ref.record());
        REQUIRE(o.has_value());
        off = *o;
        auto ro = (*w)->volume().record_offset(sysfile::root);
        REQUIRE(ro.has_value());
        // A torn write in the root record: the root index cannot be read.
        dev->data()[*ro + 510] ^= std::byte{0xff};
    }
    dev->data()[off + 510] ^= std::byte{0xff};
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    CHECK(r->model.hibernated);
    OverlayDevice ov(*dev);
    auto rep = repair_volume(ov, {});
    CHECK_FALSE(rep.has_value());
}

TEST_CASE("a stale hiberfil.sys entry to a corrupt record with another sequence number does not count", "[hardening]") {
    auto dev = volume();
    u64 off = 0;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        NewFileSpec s;
        s.parent = FileRef(sysfile::root, sysfile::root);
        s.name = u"hiberfil.sys";
        s.data = Bytes(8192, std::byte{0});
        std::ranges::copy(std::string_view("hibr"), reinterpret_cast<char*>(s.data.data()));
        auto made = (*w)->create_file(s);
        REQUIRE(made.has_value());
        // The root index lists the file.
        auto root = (*w)->load(sysfile::root);
        REQUIRE(root.has_value());
        auto entries = walk_index((*w)->volume(), *root, u"$I30").entries;
        entries.push_back(make_file_name_entry(made->ref, made->file_name));
        const Collator coll(Collation::file_name, &(*w)->upcase());
        std::ranges::sort(entries, [&](const auto& a, const auto& b) { return coll.compare(a.key, b.key) < 0; });
        IndexRootHeader h;
        h.block_size = (*w)->volume().boot().index_block_size;
        h.clusters_per_block = 1;
        REQUIRE((*w)->rebuild_index(sysfile::root, u"$I30", h, entries).has_value());
        // The record gets a new sequence number, so that the root entry is stale.
        auto rec = (*w)->load(made->ref.record());
        REQUIRE(rec.has_value());
        rec->sequence = static_cast<u16>(made->ref.sequence() + 1);
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
        auto o = (*w)->volume().record_offset(made->ref.record());
        REQUIRE(o.has_value());
        off = *o;
    }
    dev->data()[off + 510] ^= std::byte{0xff};
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    CHECK_FALSE(r->model.hibernated);
}

TEST_CASE("the $MFT does not grow when its runs end before its data size", "[hardening]") {
    auto dev = volume();
    const Run whole = mft_run(*dev);
    REQUIRE(whole.length >= 2);
    // The last cluster of $MFT becomes sparse in both copies of record 0.
    const RunList runs = {Run{0, whole.lcn, whole.length - 1}, Run{whole.length - 1, -1, 1}};
    set_mft_runs(*dev, runs, runs);
    auto w = VolumeWriter::open(*dev);
    REQUIRE(w.has_value());
    const u64 count = (*w)->volume().mft_record_count();
    const u64 changes = (*w)->changes();
    CHECK_FALSE((*w)->grow_mft(16).has_value());
    CHECK((*w)->volume().mft_record_count() == count);
    CHECK((*w)->changes() == changes);
}

TEST_CASE("two copies of an entry with the name of a kept entry are one drop", "[hardening]") {
    auto dev = volume();
    auto docs = test::find_path(*dev, "/docs");
    REQUIRE(docs.has_value());
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    auto readme = test::find_path(*dev, "/docs/readme.txt");
    REQUIRE(readme.has_value());
    FileRef same;
    u64 off = 0;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        NewFileSpec s;
        s.parent = *docs;
        s.name = u"same.txt";
        auto made = (*w)->create_file(s);
        REQUIRE(made.has_value());
        same = made->ref;
        auto rec = (*w)->load(docs->record());
        REQUIRE(rec.has_value());
        auto entries = walk_index((*w)->volume(), *rec, u"$I30").entries;
        auto it = std::ranges::find_if(entries, [&](const IndexEntry& e) { return e.file_ref() == *big; });
        REQUIRE(it != entries.end());
        entries.push_back(make_file_name_entry(made->ref, made->file_name));
        // Two copies of an entry of big.bin, which cannot be read, with the name of the readable file.
        entries.push_back(make_file_name_entry(*big, made->file_name));
        entries.push_back(make_file_name_entry(*big, made->file_name));
        const Collator coll(Collation::file_name, &(*w)->upcase());
        std::ranges::sort(entries, [&](const auto& a, const auto& b) { return coll.compare(a.key, b.key) < 0; });
        IndexRootHeader h;
        h.block_size = (*w)->volume().boot().index_block_size;
        h.clusters_per_block = 1;
        REQUIRE((*w)->rebuild_index(docs->record(), u"$I30", h, entries).has_value());
        // A file that the index still lists, so that the repair rebuilds the index.
        REQUIRE((*w)->free_record(readme->record()).has_value());
        REQUIRE((*w)->flush().has_value());
        auto o = (*w)->volume().record_offset(big->record());
        REQUIRE(o.has_value());
        off = *o;
    }
    BadClusterDevice bad(*dev, off, off + 1024);
    OverlayDevice ov(bad);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    // The two copies are one drop in the log. big.bin keeps its own entry, so no name is lost.
    CHECK(std::ranges::count_if(r->actions, [](const std::string& a) { return a.starts_with("Directory "); }) == 1);
    CHECK(r->data_loss.names_lost == 0);
}

TEST_CASE("an extent whose last VCN is the largest VCN is not joined to an extent at VCN 0", "[hardening]") {
    auto dev = volume();
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    {
        // Split $DATA in two extents. The highest_vcn of the first extent is the largest VCN, so
        // highest_vcn + 1 wraps to 0, the lowest_vcn of the second extent.
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto base = (*w)->load(big->record());
        REQUIRE(base.has_value());
        auto* d = base->find(AttrType::data);
        REQUIRE(d != nullptr);
        REQUIRE(d->runs.size() == 1);
        const Run all = d->runs.front();
        REQUIRE(all.length >= 4);
        const u64 k = all.length / 2;
        auto er = (*w)->allocate_record();
        REQUIRE(er.has_value());
        MftRecord ext;
        ext.number = er->record();
        ext.sequence = er->sequence();
        ext.flags = record_flags::in_use;
        ext.base = base->ref();
        Attribute tail = *d;
        tail.lowest_vcn = 0;
        tail.highest_vcn = all.length - 1;
        tail.runs = {Run{0, all.lcn + static_cast<i64>(k), all.length - k}};
        tail.allocated_size = tail.data_size = tail.initialized_size = 0;
        tail.instance = ext.next_instance++;
        ext.attrs.push_back(tail);
        d->highest_vcn = std::numeric_limits<u64>::max();
        std::vector<AttrListEntry> list;
        for (const auto& a : base->attrs) {
            list.push_back({a.type, 0, a.lowest_vcn, base->ref(), a.instance, a.name});
        }
        list.push_back({AttrType::data, 0, 0, ext.ref(), tail.instance, {}});
        std::ranges::stable_sort(list, [](const AttrListEntry& a, const AttrListEntry& b) {
            return a.type != b.type ? a.type < b.type : a.lowest_vcn < b.lowest_vcn;
        });
        Attribute al;
        al.type = AttrType::attribute_list;
        al.value = serialize_attribute_list(list);
        al.instance = base->next_instance++;
        base->attrs.push_back(al);
        std::ranges::stable_sort(base->attrs, [](const Attribute& a, const Attribute& b) { return a.type < b.type; });
        REQUIRE((*w)->store(ext).has_value());
        REQUIRE((*w)->store(*base).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(big->record());
    REQUIRE(rec.has_value());
    CHECK_FALSE((*vol)->attribute(rec->record, AttrType::data).has_value());
}

TEST_CASE("a root index with a duplicate entry and a record that cannot be read do not count as hibernated",
          "[hardening]") {
    auto dev = volume();
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    u64 off = 0;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        // The root index lists one entry two times. All its entries can still be read.
        auto root = (*w)->load(sysfile::root);
        REQUIRE(root.has_value());
        auto entries = walk_index((*w)->volume(), *root, u"$I30").entries;
        REQUIRE_FALSE(entries.empty());
        entries.insert(entries.begin(), entries.front());
        IndexRootHeader h;
        h.block_size = (*w)->volume().boot().index_block_size;
        h.clusters_per_block = 1;
        REQUIRE((*w)->rebuild_index(sysfile::root, u"$I30", h, entries).has_value());
        REQUIRE((*w)->flush().has_value());
        auto o = (*w)->volume().record_offset(big->record());
        REQUIRE(o.has_value());
        off = *o;
    }
    BadClusterDevice bad(*dev, off, off + 1024);
    auto r = check_volume(bad);
    REQUIRE(r.has_value());
    CHECK(r->count(Code::index_entry_duplicate) > 0);
    CHECK(r->count(Code::record_unreadable) == 1);
    CHECK_FALSE(r->model.hibernated);
}

TEST_CASE("a record that cannot be hiberfil.sys does not count as hibernated when the root cannot be read",
          "[hardening]") {
    // 0: a corrupt record whose bytes do not hold the name hiberfil.sys.
    // 1: a corrupt record whose bytes hold the name hiberfil.sys: it still counts.
    const auto variant = GENERATE(0, 1);
    CAPTURE(variant);
    auto dev = volume();
    u64 off = 0;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        NewFileSpec s;
        s.parent = FileRef(sysfile::root, sysfile::root);
        s.name = variant == 1 ? u"HIBERFIL.SYS" : u"plain.txt";
        auto made = (*w)->create_file(s);
        REQUIRE(made.has_value());
        REQUIRE((*w)->flush().has_value());
        auto o = (*w)->volume().record_offset(made->ref.record());
        REQUIRE(o.has_value());
        off = *o;
        auto ro = (*w)->volume().record_offset(sysfile::root);
        REQUIRE(ro.has_value());
        // A torn write in the root record: the root index cannot be read.
        dev->data()[*ro + 510] ^= std::byte{0xff};
    }
    // A broken FILE signature.
    dev->data()[off] ^= std::byte{0xff};
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    CHECK(r->count(Code::record_magic_invalid) == 1);
    CHECK(r->model.hibernated == (variant == 1));
}

TEST_CASE("a cut $MFT and a root index that cannot be read count as hibernated", "[hardening]") {
    auto dev = volume();
    const u64 cut = clusters_before(*dev, "/many/file-0039.txt");
    (void)cut_mft_runs(*dev, cut, false);
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        auto ro = (*vol)->record_offset(sysfile::root);
        REQUIRE(ro.has_value());
        // A torn write in the root record: the root index cannot be read.
        dev->data()[*ro + 510] ^= std::byte{0xff};
    }
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    // hiberfil.sys can be after the cut.
    CHECK(r->model.hibernated);
}

TEST_CASE("the option not to assume hibernation does not work when a record shows hiberfil.sys", "[hardening]") {
    // 0: the record of hiberfil.sys is corrupt, but the root index lists it.
    // 1: hiberfil.sys starts with "hibr".
    // 2: as 0, but the corrupt record has sequence number 0, so it can be another file. The entry
    //    can be stale, and the option works.
    const auto variant = GENERATE(0, 1, 2);
    CAPTURE(variant);
    auto dev = volume();
    u64 off = 0;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        NewFileSpec s;
        s.parent = FileRef(sysfile::root, sysfile::root);
        s.name = u"hiberfil.sys";
        s.data = Bytes(8192, std::byte{0});
        std::ranges::copy(std::string_view("hibr"), reinterpret_cast<char*>(s.data.data()));
        auto made = (*w)->create_file(s);
        REQUIRE(made.has_value());
        // The root index lists the file.
        auto root = (*w)->load(sysfile::root);
        REQUIRE(root.has_value());
        auto entries = walk_index((*w)->volume(), *root, u"$I30").entries;
        entries.push_back(make_file_name_entry(made->ref, made->file_name));
        const Collator coll(Collation::file_name, &(*w)->upcase());
        std::ranges::sort(entries, [&](const auto& a, const auto& b) { return coll.compare(a.key, b.key) < 0; });
        IndexRootHeader h;
        h.block_size = (*w)->volume().boot().index_block_size;
        h.clusters_per_block = 1;
        REQUIRE((*w)->rebuild_index(sysfile::root, u"$I30", h, entries).has_value());
        REQUIRE((*w)->flush().has_value());
        auto o = (*w)->volume().record_offset(made->ref.record());
        REQUIRE(o.has_value());
        off = *o;
    }
    if (variant != 1) {
        // A torn write: the last bytes of the first sector do not match the update sequence.
        dev->data()[off + 510] ^= std::byte{0xff};
    }
    if (variant == 2) {
        dev->data()[off + 0x10] = std::byte{0};
        dev->data()[off + 0x11] = std::byte{0};
    }
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    REQUIRE(r->model.hibernated);
    CHECK(r->model.hibernation_proven == (variant == 1));
    CHECK(r->model.hiberfil_found == (variant != 2));
    {
        OverlayDevice ov(*dev);
        auto refused = repair_volume(ov, {});
        REQUIRE_FALSE(refused.has_value());
        CHECK((refused.error().message.find("--not-hibernated") != std::string::npos) == (variant == 2));
    }
    OverlayDevice ov(*dev);
    RepairOptions o;
    o.assume_not_hibernated = true;
    CHECK(repair_volume(ov, o).has_value() == (variant == 2));
}

TEST_CASE("the option not to assume hibernation works when the hibernation is a guess", "[hardening]") {
    auto dev = volume();
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        NewFileSpec s;
        s.parent = FileRef(sysfile::root, sysfile::root);
        s.name = u"HIBERFIL.SYS";
        auto made = (*w)->create_file(s);
        REQUIRE(made.has_value());
        REQUIRE((*w)->flush().has_value());
        auto o = (*w)->volume().record_offset(made->ref.record());
        REQUIRE(o.has_value());
        // The root index cannot be read in full, and a corrupt record holds the name. Nothing
        // shows that hiberfil.sys is there.
        auto ro = (*w)->volume().record_offset(sysfile::root);
        REQUIRE(ro.has_value());
        dev->data()[*ro + 510] ^= std::byte{0xff};
        dev->data()[*o + 1022] ^= std::byte{0xff};
    }
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    REQUIRE(r->model.hibernated);
    CHECK_FALSE(r->model.hiberfil_found);
    {
        OverlayDevice ov(*dev);
        auto refused = repair_volume(ov, {});
        REQUIRE_FALSE(refused.has_value());
        CHECK(refused.error().message.find("--not-hibernated") != std::string::npos);
    }
    OverlayDevice ov(*dev);
    RepairOptions o;
    o.assume_not_hibernated = true;
    auto fixed = repair_volume(ov, o);
    INFO((fixed.has_value() ? std::string() : fixed.error().message));
    REQUIRE(fixed.has_value());
    CHECK(fixed->notes.size() == 1);
    CHECK(std::ranges::none_of(fixed->actions,
                               [](const std::string& a) { return a.find("--not-hibernated") != std::string::npos; }));
}

TEST_CASE("a new record is not put in a $MFT run that does not hold $MFT records", "[hardening]") {
    auto dev = volume();
    const u64 cut = clusters_before(*dev, "/many/file-0039.txt");
    const Run all = mft_run(*dev);
    const u64 to = free_zero_clusters(*dev, all.length - cut);
    const RunList moved{Run{0, all.lcn, cut}, Run{cut, static_cast<i64>(to), all.length - cut}};
    set_mft_runs(*dev, moved, moved);
    auto w = VolumeWriter::open(*dev);
    REQUIRE(w.has_value());
    const auto bad = (*w)->volume().bad_mft_record_ranges();
    REQUIRE(bad.size() == 1);
    // Every record before the bad run is in use.
    for (u64 n = sysfile::first_normal; n < bad.front().first; ++n) {
        (*w)->set_mft_bit(n, true);
    }
    auto ref = (*w)->allocate_record();
    if (ref.has_value()) {
        CHECK((ref->record() < bad.front().first || ref->record() >= bad.front().second));
    }
}

TEST_CASE("record 0 with a bad run is not copied over a mirror copy that has another bad run", "[hardening]") {
    auto dev = volume();
    const Run all = mft_run(*dev);
    const u64 c1 = clusters_before(*dev, "/many/file-0039.txt");
    const u64 c2 = c1 + (all.length - c1) / 2;
    REQUIRE(c1 < c2);
    REQUIRE(c2 < all.length);
    const u64 to = free_zero_clusters(*dev, c2 - c1);
    // Record 0: the second run points to zeroed clusters. The mirror copy: the third run is sparse.
    const RunList primary{Run{0, all.lcn, c1}, Run{c1, static_cast<i64>(to), c2 - c1},
                          Run{c2, all.lcn + static_cast<i64>(c2), all.length - c2}};
    const RunList mirror{Run{0, all.lcn, c2}, Run{c2, -1, all.length - c2}};
    set_mft_runs(*dev, primary, mirror);
    u64 mirror_at = 0;
    u32 rs = 0;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        CHECK_FALSE((*vol)->used_mft_mirror());
        CHECK_FALSE((*vol)->bad_mft_record_ranges().empty());
        mirror_at = (*vol)->boot().mftmirr_lcn * (*vol)->cluster_size();
        rs = (*vol)->record_size();
    }
    auto mirror_copy = [&](const Device& d) {
        Bytes b(rs);
        REQUIRE(const_cast<Device&>(d).read(mirror_at, b).has_value());
        return b;
    };
    const Bytes before = mirror_copy(*dev);
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    CHECK(mirror_copy(ov) == before);
}

TEST_CASE("a mirror copy of record 0 whose first run is not where the boot sector says is not used", "[hardening]") {
    auto dev = volume();
    const Run all = mft_run(*dev);
    u64 cs = 0;
    u64 mft_at = 0;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        cs = (*vol)->cluster_size();
        mft_at = (*vol)->boot().mft_lcn * cs;
    }
    // A stale copy of the $MFT in other clusters, and a mirror copy of record 0 that points to it.
    const u64 to = free_zero_clusters(*dev, all.length);
    copy_clusters(*dev, static_cast<u64>(all.lcn), to, all.length, cs);
    set_mft_runs(*dev, {all}, {Run{0, static_cast<i64>(to), all.length}});
    // Record 0 is unusable: its FILE signature is broken.
    dev->data()[mft_at] ^= std::byte{0xff};
    auto vol = Volume::open(*dev);
    CHECK_FALSE(vol.has_value());
}

// Splits $DATA of a file with one run in two extents. The second extent starts at VCN k, half of
// the clusters. The runs of the first extent map k - first_runs_less clusters, and its highest_vcn
// is k - 1 + first_highest_more. The attribute list says that the second extent starts at
// k - list_less. Gives the number of clusters of the attribute.
u64 split_data(MemoryDevice& dev, u64 number, u64 first_runs_less, i64 first_highest_more, u64 list_less = 0) {
    auto w = VolumeWriter::open(dev);
    REQUIRE(w.has_value());
    auto base = (*w)->load(number);
    REQUIRE(base.has_value());
    auto* d = base->find(AttrType::data);
    REQUIRE(d != nullptr);
    REQUIRE(d->runs.size() == 1);
    const Run all = d->runs.front();
    REQUIRE(all.length >= 4);
    const u64 k = all.length / 2;
    auto er = (*w)->allocate_record();
    REQUIRE(er.has_value());
    MftRecord ext;
    ext.number = er->record();
    ext.sequence = er->sequence();
    ext.flags = record_flags::in_use;
    ext.base = base->ref();
    Attribute tail = *d;
    tail.lowest_vcn = k;
    tail.highest_vcn = all.length - 1;
    tail.runs = {Run{k, all.lcn + static_cast<i64>(k), all.length - k}};
    tail.allocated_size = tail.data_size = tail.initialized_size = 0;
    tail.instance = ext.next_instance++;
    ext.attrs.push_back(tail);
    d->highest_vcn = static_cast<u64>(static_cast<i64>(k) - 1 + first_highest_more);
    d->runs = {Run{0, all.lcn, k - first_runs_less}};
    std::vector<AttrListEntry> list;
    for (const auto& a : base->attrs) {
        list.push_back({a.type, 0, a.lowest_vcn, base->ref(), a.instance, a.name});
    }
    list.push_back({AttrType::data, 0, k - list_less, ext.ref(), tail.instance, {}});
    std::ranges::stable_sort(list, [](const AttrListEntry& a, const AttrListEntry& b) {
        return a.type != b.type ? a.type < b.type : a.lowest_vcn < b.lowest_vcn;
    });
    Attribute al;
    al.type = AttrType::attribute_list;
    al.value = serialize_attribute_list(list);
    al.instance = base->next_instance++;
    base->attrs.push_back(al);
    std::ranges::stable_sort(base->attrs, [](const Attribute& a, const Attribute& b) { return a.type < b.type; });
    REQUIRE((*w)->store(ext).has_value());
    REQUIRE((*w)->store(*base).has_value());
    REQUIRE((*w)->flush().has_value());
    return all.length;
}

TEST_CASE("a gap before the next piece of an attribute becomes a sparse range", "[hardening]") {
    auto dev = volume();
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    // The runs of the first extent end one cluster before its highest_vcn, so no run maps that
    // cluster.
    const u64 total = split_data(*dev, big->record(), 1, 0);
    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    CHECK(r->data_loss.ranges_zeroed == 1);
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(big->record());
    REQUIRE(rec.has_value());
    auto view = (*vol)->attribute(rec->record, AttrType::data);
    INFO((view.has_value() ? std::string() : view.error().message));
    REQUIRE(view.has_value());
    CHECK(runlist_clusters(view->runs) == total);
    auto after = check_volume(*dev);
    REQUIRE(after.has_value());
    CHECK(after->count_at_least(Severity::minor) == 0);
}

TEST_CASE("a first piece whose last VCN is the largest VCN is not cut in each pass", "[hardening]") {
    auto dev = volume();
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    {
        // Split $DATA in two extents. The highest_vcn of the first extent is the largest VCN.
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto base = (*w)->load(big->record());
        REQUIRE(base.has_value());
        auto* d = base->find(AttrType::data);
        REQUIRE(d != nullptr);
        REQUIRE(d->runs.size() == 1);
        const Run all = d->runs.front();
        REQUIRE(all.length >= 4);
        const u64 k = all.length / 2;
        auto er = (*w)->allocate_record();
        REQUIRE(er.has_value());
        MftRecord ext;
        ext.number = er->record();
        ext.sequence = er->sequence();
        ext.flags = record_flags::in_use;
        ext.base = base->ref();
        Attribute tail = *d;
        tail.lowest_vcn = k;
        tail.highest_vcn = all.length - 1;
        tail.runs = {Run{k, all.lcn + static_cast<i64>(k), all.length - k}};
        tail.allocated_size = tail.data_size = tail.initialized_size = 0;
        tail.instance = ext.next_instance++;
        ext.attrs.push_back(tail);
        d->highest_vcn = std::numeric_limits<u64>::max();
        std::vector<AttrListEntry> list;
        for (const auto& a : base->attrs) {
            list.push_back({a.type, 0, a.lowest_vcn, base->ref(), a.instance, a.name});
        }
        list.push_back({AttrType::data, 0, k, ext.ref(), tail.instance, {}});
        std::ranges::stable_sort(list, [](const AttrListEntry& a, const AttrListEntry& b) {
            return a.type != b.type ? a.type < b.type : a.lowest_vcn < b.lowest_vcn;
        });
        Attribute al;
        al.type = AttrType::attribute_list;
        al.value = serialize_attribute_list(list);
        al.instance = base->next_instance++;
        base->attrs.push_back(al);
        std::ranges::stable_sort(base->attrs, [](const Attribute& a, const Attribute& b) { return a.type < b.type; });
        REQUIRE((*w)->store(ext).has_value());
        REQUIRE((*w)->store(*base).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, RepairOptions{});
    INFO((r.has_value() ? std::string() : r.error().message));
    REQUIRE(r.has_value());
    // The last VCN comes from the start of the next piece, so the runs after it are cut once.
    CHECK(std::ranges::count_if(r->actions, [](const std::string& a) { return a.starts_with("Cut the runs"); }) == 1);
    CHECK_FALSE(r->data_loss.any());
    auto after = check_volume(ov);
    REQUIRE(after.has_value());
    CHECK(after->count_at_least(Severity::minor) == 0);
}

TEST_CASE("an attribute list that cannot be read does not make the repair cut the runs of an attribute",
          "[hardening]") {
    auto dev = volume();
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    u64 total = 0;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto base = (*w)->load(big->record());
        REQUIRE(base.has_value());
        auto* d = base->find(AttrType::data);
        REQUIRE(d != nullptr);
        total = runlist_clusters(d->runs);
        REQUIRE(total >= 2);
        // The last VCN is too low, and an attribute list that does not parse.
        d->highest_vcn = total / 2 - 1;
        Attribute al;
        al.type = AttrType::attribute_list;
        al.value = Bytes(16, std::byte{0xff});
        al.instance = base->next_instance++;
        base->attrs.push_back(al);
        std::ranges::stable_sort(base->attrs, [](const Attribute& a, const Attribute& b) { return a.type < b.type; });
        REQUIRE((*w)->store(*base).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    INFO((r.has_value() ? std::string() : r.error().message));
    REQUIRE(r.has_value());
    CHECK(r->data_loss.sizes_cut == 0);
    auto vol = Volume::open(ov);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(big->record());
    REQUIRE(rec.has_value());
    const auto* d = rec->record.find(AttrType::data);
    REQUIRE(d != nullptr);
    CHECK(runlist_clusters(d->runs) == total);
}

TEST_CASE("a mirror copy with a small initialized size does not hide its wrong runs", "[hardening]") {
    auto dev = volume();
    const Run all = mft_run(*dev);
    const u64 c1 = clusters_before(*dev, "/many/file-0010.txt");
    const u64 len = all.length - c1;
    const u64 z1 = free_zero_clusters(*dev, 2 * len);
    // Both copies point the same part of $MFT to zeroed clusters, each to other clusters. The mirror
    // copy says that only the records before that part were written.
    const RunList primary{Run{0, all.lcn, c1}, Run{c1, static_cast<i64>(z1), len}};
    const RunList mirror{Run{0, all.lcn, c1}, Run{c1, static_cast<i64>(z1 + len), len}};
    u64 cs = 0;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        cs = (*vol)->cluster_size();
    }
    set_mft_runs(*dev, primary, mirror, c1 * cs);
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    CHECK_FALSE((*vol)->used_mft_mirror());
    CHECK((*vol)->mft_copies_disagree());
}

TEST_CASE("the copy of record 0 with fewer clusters in bad runs wins, also with more bad runs", "[hardening]") {
    auto dev = volume();
    const Run all = mft_run(*dev);
    const u64 c1 = clusters_before(*dev, "/many/file-0010.txt");
    REQUIRE(all.length > c1 + 4);
    const u64 len = all.length - c1;
    const u64 z = free_zero_clusters(*dev, len + 2);
    // Record 0: two bad runs of one cluster. The mirror copy: one bad run of all the clusters after c1.
    const RunList primary{Run{0, all.lcn, c1}, Run{c1, static_cast<i64>(z), 1},
                          Run{c1 + 1, all.lcn + static_cast<i64>(c1 + 1), 1}, Run{c1 + 2, static_cast<i64>(z + 1), 1},
                          Run{c1 + 3, all.lcn + static_cast<i64>(c1 + 3), all.length - c1 - 3}};
    const RunList mirror{Run{0, all.lcn, c1}, Run{c1, static_cast<i64>(z + 2), len}};
    set_mft_runs(*dev, primary, mirror);
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    CHECK_FALSE((*vol)->used_mft_mirror());
}

TEST_CASE("a run of $MFT whose records are zeros and free is not a bad run", "[hardening]") {
    auto dev = volume();
    const Run all = mft_run(*dev);
    REQUIRE(all.length >= 2);
    u64 cs = 0;
    u32 rs = 0;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        cs = (*w)->volume().cluster_size();
        rs = (*w)->volume().record_size();
        const u64 first = (all.length - 1) * cs / rs;
        const u64 end = all.length * cs / rs;
        REQUIRE(end <= (*w)->volume().mft_record_count());
        for (u64 n = first; n < end; ++n) {
            REQUIRE_FALSE((*w)->mft_bit(n));
        }
    }
    // The last cluster of $MFT is a run of its own, and its free records were never written.
    const RunList split{Run{0, all.lcn, all.length - 1},
                        Run{all.length - 1, all.lcn + static_cast<i64>(all.length - 1), 1}};
    set_mft_runs(*dev, split, split);
    const u64 last = static_cast<u64>(all.lcn) + all.length - 1;
    std::fill_n(dev->data().begin() + static_cast<std::ptrdiff_t>(last * cs), cs, std::byte{0});
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    CHECK((*vol)->bad_mft_record_ranges().empty());
}

TEST_CASE("the bad records of a $MFT run include a record that starts in the run before", "[hardening]") {
    auto dev = volume(512);
    const Run all = mft_run(*dev);
    u64 rs = 0;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        rs = (*vol)->record_size();
        REQUIRE((*vol)->cluster_size() == 512);
    }
    // An odd cluster count before the moved run, so that a record has a part on each side.
    u64 c1 = clusters_before(*dev, "/many/file-0010.txt");
    if (c1 % 2 == 0) {
        ++c1;
    }
    REQUIRE(all.length > c1 + 1);
    const u64 z = free_zero_clusters(*dev, all.length - c1);
    const RunList moved{Run{0, all.lcn, c1}, Run{c1, static_cast<i64>(z), all.length - c1}};
    set_mft_runs(*dev, moved, moved);
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    const auto bad = (*vol)->bad_mft_record_ranges();
    REQUIRE(bad.size() == 1);
    CHECK(bad.front().first == c1 * 512 / rs);
}

TEST_CASE("the $MFT does not grow when its runs end before its allocated size", "[hardening]") {
    auto dev = volume();
    const Run whole = mft_run(*dev);
    u64 cs = 0;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        cs = (*vol)->cluster_size();
    }
    // The runs cover the data size, but the allocated size says 4 clusters more.
    set_mft_runs(*dev, {whole}, {whole}, 0, (whole.length + 4) * cs);
    auto w = VolumeWriter::open(*dev);
    REQUIRE(w.has_value());
    const u64 count = (*w)->volume().mft_record_count();
    const u64 changes = (*w)->changes();
    CHECK_FALSE((*w)->grow_mft(16).has_value());
    CHECK((*w)->volume().mft_record_count() == count);
    CHECK((*w)->changes() == changes);
}

TEST_CASE("a moved $MFT run is found also when the evenly spaced records of the run are free", "[hardening]") {
    auto dev = volume();
    const Run all = mft_run(*dev);
    const u64 cut = clusters_before(*dev, "/many/file-0010.txt");
    {
        // Free the records at 8 evenly spaced places of the run after the cut, as a normal repair
        // that deletes them does. Other records of the run stay in use.
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        const u64 cs = (*w)->volume().cluster_size();
        const u64 rs = (*w)->volume().record_size();
        const u64 first = div_ceil(cut * cs, rs);
        const u64 last = std::min(all.length * cs / rs, (*w)->volume().mft_record_count()) - 1;
        REQUIRE(last > first + 8);
        for (u64 j = 0; j < 8; ++j) {
            const u64 n = first + (last - first) * j / 7;
            if ((*w)->mft_bit(n)) {
                REQUIRE((*w)->free_record(n).has_value());
            }
        }
        u64 in_use = 0;
        for (u64 n = first; n <= last; ++n) {
            in_use += (*w)->mft_bit(n) ? 1U : 0U;
        }
        REQUIRE(in_use > 0);
        REQUIRE((*w)->flush().has_value());
    }
    const u64 to = free_zero_clusters(*dev, all.length - cut);
    const RunList moved{Run{0, all.lcn, cut}, Run{cut, static_cast<i64>(to), all.length - cut}};
    set_mft_runs(*dev, moved, moved);
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    CHECK_FALSE((*vol)->bad_mft_record_ranges().empty());
}

TEST_CASE("an entry of a record in use that reads as zeros counts as data loss", "[hardening]") {
    auto dev = volume();
    auto f = test::find_path(*dev, "/many/file-0003.txt");
    REQUIRE(f.has_value());
    u64 off = 0;
    u64 rs = 0;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        rs = (*vol)->record_size();
        const Run all = mft_run(*dev);
        REQUIRE(f->record() * rs < all.length * (*vol)->cluster_size());
        off = static_cast<u64>(all.lcn) * (*vol)->cluster_size() + f->record() * rs;
    }
    // The record becomes zeros, and the $MFT bitmap still marks it in use.
    REQUIRE(dev->write(off, Bytes(static_cast<std::size_t>(rs))).has_value());
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    INFO((r.has_value() ? std::string() : r.error().message));
    REQUIRE(r.has_value());
    CHECK(r->data_loss.names_lost == 1);
    CHECK(r->data_loss.any());
}

TEST_CASE("a first piece whose last VCN is after the start of the next piece keeps its data", "[hardening]") {
    auto dev = volume();
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    // The runs of the first extent end where the next extent starts, but its highest_vcn is 2
    // clusters too high.
    const u64 total = split_data(*dev, big->record(), 0, 2);
    auto r = repair_volume(*dev, {});
    INFO((r.has_value() ? std::string() : r.error().message));
    REQUIRE(r.has_value());
    CHECK_FALSE(r->data_loss.any());
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(big->record());
    REQUIRE(rec.has_value());
    auto view = (*vol)->attribute(rec->record, AttrType::data);
    INFO((view.has_value() ? std::string() : view.error().message));
    REQUIRE(view.has_value());
    CHECK(runlist_clusters(view->runs) == total);
    CHECK(std::ranges::none_of(view->runs, [](const Run& x) { return x.sparse(); }));
    auto after = check_volume(*dev);
    REQUIRE(after.has_value());
    CHECK(after->count_at_least(Severity::minor) == 0);
}

TEST_CASE("the $MFT does not grow when the volume uses the runs of the mirror copy", "[hardening]") {
    auto dev = volume();
    const Run all = mft_run(*dev);
    const u64 c1 = clusters_before(*dev, "/many/file-0010.txt");
    REQUIRE(all.length > c1 + 4);
    const u64 len = all.length - c1;
    const u64 z = free_zero_clusters(*dev, len + 2);
    // Record 0: one bad run of all the clusters after c1. The mirror copy: two bad runs of one
    // cluster. The mirror copy wins.
    const RunList primary{Run{0, all.lcn, c1}, Run{c1, static_cast<i64>(z + 2), len}};
    const RunList mirror{Run{0, all.lcn, c1}, Run{c1, static_cast<i64>(z), 1},
                         Run{c1 + 1, all.lcn + static_cast<i64>(c1 + 1), 1}, Run{c1 + 2, static_cast<i64>(z + 1), 1},
                         Run{c1 + 3, all.lcn + static_cast<i64>(c1 + 3), all.length - c1 - 3}};
    set_mft_runs(*dev, primary, mirror);
    const Bytes before = dev->data();
    auto w = VolumeWriter::open(*dev);
    REQUIRE(w.has_value());
    REQUIRE((*w)->volume().used_mft_mirror());
    CHECK_FALSE((*w)->grow_mft(16).has_value());
    REQUIRE((*w)->flush().has_value());
    CHECK(dev->data() == before);
}

TEST_CASE("the $MFT does not grow when its runs go past its allocated size", "[hardening]") {
    auto dev = volume();
    const Run whole = mft_run(*dev);
    u64 cs = 0;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        cs = (*vol)->cluster_size();
    }
    // The runs map 4 clusters after the allocated size.
    const u64 more = free_zero_clusters(*dev, 4);
    const RunList runs{whole, Run{whole.length, static_cast<i64>(more), 4}};
    set_mft_runs(*dev, runs, runs, 0, whole.length * cs);
    auto w = VolumeWriter::open(*dev);
    REQUIRE(w.has_value());
    REQUIRE((*w)->volume().mapped_mft_bytes() > whole.length * cs);
    const u64 count = (*w)->volume().mft_record_count();
    const u64 changes = (*w)->changes();
    CHECK_FALSE((*w)->grow_mft(16).has_value());
    CHECK((*w)->volume().mft_record_count() == count);
    CHECK((*w)->changes() == changes);
}

TEST_CASE("a $MFT run shorter than one record that points to zeros is a bad run", "[hardening]") {
    // With 512-byte clusters, a run of one cluster holds half of a record. In variant 0 the run holds
    // the second half, in variant 1 the first half with the header.
    const int variant = GENERATE(0, 1);
    auto dev = volume(512);
    const Run all = mft_run(*dev);
    u64 rs = 0;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        rs = (*vol)->record_size();
        REQUIRE((*vol)->cluster_size() == 512);
        REQUIRE(rs == 1024);
    }
    u64 c1 = clusters_before(*dev, "/many/file-0010.txt");
    if (c1 % 2 != (variant == 0 ? 1U : 0U)) {
        ++c1;
    }
    REQUIRE(all.length > c1 + 2);
    const u64 z = free_zero_clusters(*dev, 1);
    const RunList moved{Run{0, all.lcn, c1}, Run{c1, static_cast<i64>(z), 1},
                        Run{c1 + 1, all.lcn + static_cast<i64>(c1 + 1), all.length - c1 - 1}};
    set_mft_runs(*dev, moved, moved);
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    const auto bad = (*vol)->bad_mft_record_ranges();
    REQUIRE(bad.size() == 1);
    CHECK(bad.front().first == c1 * 512 / rs);
}

namespace {
// The /many directory, with the offsets in its index root value of the VCNs of the entries
// that have a child, and the VCNs.
struct ManyIndex {
    u64 number = 0;
    std::vector<std::size_t> at;
    std::vector<u64> vcns;
    std::vector<std::size_t> entries; // the offsets of the entries with a child
};

ManyIndex many_index(MemoryDevice& dev) {
    auto many = test::find_path(dev, "/many");
    REQUIRE(many.has_value());
    auto vol = Volume::open(dev);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(many->record());
    REQUIRE(rec.has_value());
    const auto* ir = rec->record.find(AttrType::index_root, u"$I30");
    REQUIRE(ir != nullptr);
    const Bytes& v = ir->value;
    ManyIndex m;
    m.number = many->record();
    std::size_t at = 16 + get<u32>(v, 16);
    while (at + 16 <= v.size()) {
        const u16 len = get<u16>(v, at + 8);
        const u16 flags = get<u16>(v, at + 12);
        if (len < 16 || at + len > v.size()) {
            break;
        }
        if ((flags & 1U) != 0) {
            m.at.push_back(at + len - 8);
            m.vcns.push_back(get<u64>(v, at + len - 8));
            m.entries.push_back(at);
        }
        if ((flags & 2U) != 0) {
            break;
        }
        at += len;
    }
    REQUIRE(m.at.size() >= 2);
    return m;
}

// Changes the index root value and the index bitmap of /many.
void edit_many(MemoryDevice& dev, const ManyIndex& m, const std::function<void(Bytes&)>& root,
               const std::function<void(Bytes&)>& bitmap) {
    auto w = VolumeWriter::open(dev);
    REQUIRE(w.has_value());
    auto rec = (*w)->load(m.number);
    REQUIRE(rec.has_value());
    for (auto& a : rec->attrs) {
        if (a.type == AttrType::index_root && root) {
            root(a.value);
        }
        if (a.type == AttrType::bitmap && bitmap) {
            REQUIRE(a.resident);
            bitmap(a.value);
        }
    }
    REQUIRE((*w)->store(*rec).has_value());
    REQUIRE((*w)->flush().has_value());
}

IndexWalk many_walk(MemoryDevice& dev, const ManyIndex& m) {
    auto vol = Volume::open(dev);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(m.number);
    REQUIRE(rec.has_value());
    return walk_index(**vol, rec->record, u"$I30");
}

bool many_complete(MemoryDevice& dev, const ManyIndex& m) {
    return many_walk(dev, m).complete;
}

// The byte offset on the device of an index block of /many.
u64 many_block_offset(MemoryDevice& dev, const ManyIndex& m, u64 vcn) {
    auto vol = Volume::open(dev);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(m.number);
    REQUIRE(rec.has_value());
    auto view = (*vol)->attribute(rec->record, AttrType::index_allocation, u"$I30");
    REQUIRE(view.has_value());
    const u64 cs = (*vol)->cluster_size();
    REQUIRE((*vol)->boot().index_block_size >= cs);
    for (const auto& r : view->runs) {
        if (!r.sparse() && vcn >= r.vcn && vcn < r.vcn + r.length) {
            return (static_cast<u64>(r.lcn) + vcn - r.vcn) * cs;
        }
    }
    FAIL("no block");
    return 0;
}

// Sets the last-entry flag on the first entry with a child of the root of /many. The walk then
// stops after the child of that entry, and does not reach the other children.
void end_root_early(MemoryDevice& dev, const ManyIndex& m) {
    edit_many(dev, m, [&](Bytes& v) { v[m.entries[0] + 12] |= std::byte{2}; }, {});
}
} // namespace

TEST_CASE("an index whose node points to a block twice is not complete", "[hardening]") {
    auto dev = volume();
    const auto m = many_index(*dev);
    REQUIRE(many_complete(*dev, m));
    // The first child pointer now points to the block of the second one. The bitmap bit of the
    // block that lost its pointer is clear, so only the second use of a block shows the loss.
    edit_many(
        *dev, m,
        [&](Bytes& v) {
            std::copy_n(v.begin() + static_cast<std::ptrdiff_t>(m.at[1]), 8,
                        v.begin() + static_cast<std::ptrdiff_t>(m.at[0]));
        },
        [&](Bytes& bits) {
            const u64 b = m.vcns[0];
            REQUIRE(b / 8 < bits.size());
            bits[b / 8] &= static_cast<std::byte>(~(1U << (b % 8)));
        });
    CHECK_FALSE(many_complete(*dev, m));
}

TEST_CASE("an index block in use that no node points to and that holds lost entries gives them as stale",
          "[hardening]") {
    auto dev = volume();
    const auto m = many_index(*dev);
    end_root_early(*dev, m);
    const auto walk = many_walk(*dev, m);
    CHECK(walk.complete);
    CHECK_FALSE(walk.stale.empty());
}

TEST_CASE("an index block in use that no node points to and that cannot be read makes the index incomplete",
          "[hardening]") {
    auto dev = volume();
    const auto m = many_index(*dev);
    end_root_early(*dev, m);
    // A torn write in each block that the walk does not reach.
    for (std::size_t i = 1; i < m.vcns.size(); ++i) {
        dev->data()[many_block_offset(*dev, m, m.vcns[i]) + 510] ^= std::byte{0xff};
    }
    CHECK_FALSE(many_complete(*dev, m));
}

TEST_CASE("an index block in use that no node points to and that holds only found entries keeps the index complete",
          "[hardening]") {
    auto dev = volume();
    const auto m = many_index(*dev);
    end_root_early(*dev, m);
    // Each block that the walk does not reach now holds a copy of the block that it reaches, as a
    // free block whose bit a driver left set can hold old entries.
    const u64 from = many_block_offset(*dev, m, m.vcns[0]);
    const u32 bs = 4096;
    for (std::size_t i = 1; i < m.vcns.size(); ++i) {
        const u64 to = many_block_offset(*dev, m, m.vcns[i]);
        std::copy_n(dev->data().begin() + static_cast<std::ptrdiff_t>(from), bs,
                    dev->data().begin() + static_cast<std::ptrdiff_t>(to));
        const u64 vcn = m.vcns[i];
        for (int k = 0; k < 8; ++k) {
            dev->data()[to + 0x10 + static_cast<u64>(k)] = static_cast<std::byte>((vcn >> (8 * k)) & 0xFFU);
        }
    }
    const auto walk = many_walk(*dev, m);
    CHECK(walk.complete);
    CHECK(walk.stale.empty());
}

TEST_CASE("an index block that no node points to and that holds old copies of found entries keeps the index complete",
          "[hardening]") {
    auto dev = volume();
    const auto m = many_index(*dev);
    end_root_early(*dev, m);
    // Each block that the walk does not reach holds a copy of the block that it reaches, with other
    // times in each entry, as Windows changes them after it frees a block.
    const u64 from = many_block_offset(*dev, m, m.vcns[0]);
    const u32 bs = 4096;
    Bytes copy(dev->data().begin() + static_cast<std::ptrdiff_t>(from),
               dev->data().begin() + static_cast<std::ptrdiff_t>(from + bs));
    REQUIRE(apply_fixups(copy).has_value());
    std::vector<std::string> problems;
    auto node = parse_index_block(copy, m.vcns[0], false, problems);
    REQUIRE(node.has_value());
    REQUIRE(problems.empty());
    // The entries start at 0x18 + the offset in the node header. Change the modification time of
    // each entry, at offset 0x10 of its key.
    const u32 first = get<u32>(copy, 0x18);
    u64 at = 0x18 + first;
    std::size_t changed = 0;
    while (at + 0x10 <= bs) {
        const u16 len = get<u16>(copy, at + 8);
        const u16 key_len = get<u16>(copy, at + 10);
        const u32 flags = get<u32>(copy, at + 12);
        if ((flags & 2U) != 0 || len == 0) {
            break;
        }
        REQUIRE(key_len >= 0x42);
        copy[at + 0x10 + 0x10] ^= std::byte{0x5a};
        ++changed;
        at += len;
    }
    REQUIRE(changed > 0);
    for (std::size_t i = 1; i < m.vcns.size(); ++i) {
        Bytes block = copy;
        const u64 vcn = m.vcns[i];
        for (int k = 0; k < 8; ++k) {
            block[0x10 + static_cast<u64>(k)] = static_cast<std::byte>((vcn >> (8 * k)) & 0xFFU);
        }
        REQUIRE(prepare_fixups(block).has_value());
        std::ranges::copy(block, dev->data().begin() + static_cast<std::ptrdiff_t>(many_block_offset(*dev, m, vcn)));
    }
    const auto walk = many_walk(*dev, m);
    CHECK(walk.complete);
    CHECK(walk.stale.empty());
}

TEST_CASE("a corrupt record whose name hiberfil.sys crosses the end of a sector counts as hibernated", "[hardening]") {
    auto dev = volume();
    u64 number = 0;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        NewFileSpec s;
        s.parent = FileRef(sysfile::root, sysfile::root);
        s.name = u"hiberfil.sys";
        auto made = (*w)->create_file(s);
        REQUIRE(made.has_value());
        number = made->ref.record();
        REQUIRE((*w)->flush().has_value());
    }
    // The offset of the name in the record, with the fixups applied.
    auto name_at = [&]() {
        Bytes raw = record_bytes(*dev, number);
        REQUIRE(apply_fixups(raw).has_value());
        const std::u16string n = u"hiberfil.sys";
        for (std::size_t i = 0; i + 24 <= raw.size(); ++i) {
            if (std::memcmp(raw.data() + i, n.data(), 24) == 0) {
                return i;
            }
        }
        FAIL("no name");
        return std::size_t{0};
    };
    const std::size_t p = name_at();
    // An $ATTRIBUTE_LIST before $FILE_NAME moves the name, so that it crosses byte 510.
    REQUIRE(p < 490);
    const std::size_t want = p + (490 - p + 7) / 8 * 8;
    REQUIRE(want - p >= 0x20);
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(number);
        REQUIRE(rec.has_value());
        Attribute al;
        al.type = AttrType::attribute_list;
        al.value = Bytes(want - p - 0x18, std::byte{0});
        al.instance = rec->next_instance++;
        rec->attrs.push_back(al);
        std::ranges::stable_sort(rec->attrs, [](const Attribute& a, const Attribute& b) { return a.type < b.type; });
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    const std::size_t q = name_at();
    REQUIRE(q < 510);
    REQUIRE(q + 24 > 510);
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        auto o = (*vol)->record_offset(number);
        REQUIRE(o.has_value());
        auto ro = (*vol)->record_offset(sysfile::root);
        REQUIRE(ro.has_value());
        // A torn write in the root record, and a broken FILE signature.
        dev->data()[*ro + 510] ^= std::byte{0xff};
        dev->data()[*o] ^= std::byte{0xff};
    }
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    CHECK(r->model.hibernated);
}

TEST_CASE("an index allocation with a run outside the volume does not become sparse", "[hardening]") {
    auto dev = volume();
    auto many = test::find_path(*dev, "/many");
    REQUIRE(many.has_value());
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(many->record());
        REQUIRE(rec.has_value());
        auto* ia = rec->find(AttrType::index_allocation, u"$I30");
        REQUIRE(ia != nullptr);
        REQUIRE_FALSE(ia->runs.empty());
        ia->runs.back().lcn = static_cast<i64>((*w)->volume().cluster_count() + 100);
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto r = repair_volume(*dev, {});
    INFO((r.has_value() ? std::string() : r.error().message));
    REQUIRE(r.has_value());
    CHECK(r->data_loss.ranges_zeroed == 0);
    // The index is rebuilt from the names of the files, so no name is lost.
    CHECK_FALSE(r->data_loss.any());
    CHECK(r->clean);
    CHECK(test::find_path(*dev, "/many/file-0003.txt").has_value());
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(many->record());
    REQUIRE(rec.has_value());
    if (const auto* ia = rec->record.find(AttrType::index_allocation, u"$I30"); ia != nullptr) {
        CHECK((ia->flags & attr_flags::sparse) == 0);
    }
}

TEST_CASE("found.000 is not made when every orphan goes back to its own directory", "[hardening]") {
    auto dev = volume();
    {
        // A torn write in the first block of the root index. The directories below a directory in
        // the root then cannot be reached, but their parents are valid.
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        auto root = (*vol)->read_record(sysfile::root);
        REQUIRE(root.has_value());
        const auto* ia = root->record.find(AttrType::index_allocation, u"$I30");
        REQUIRE(ia != nullptr);
        REQUIRE_FALSE(ia->runs.empty());
        dev->data()[static_cast<u64>(ia->runs.front().lcn) * (*vol)->cluster_size() + 510] ^= std::byte{0xff};
    }
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    REQUIRE_FALSE(before->model.orphans_to_lost_found.empty());
    auto r = repair_volume(*dev, {});
    INFO((r.has_value() ? std::string() : r.error().message));
    REQUIRE(r.has_value());
    CHECK(r->clean);
    CHECK_FALSE(test::find_path(*dev, "/found.000").has_value());
}

TEST_CASE("a $MFT run shorter than one record that points to the header of another record is a bad run",
          "[hardening]") {
    auto dev = volume(512);
    const Run all = mft_run(*dev);
    u64 rs = 0;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        rs = (*vol)->record_size();
        REQUIRE((*vol)->cluster_size() == 512);
        REQUIRE(rs == 1024);
    }
    // A run of one cluster that holds the first half of a record points to the first half of the
    // next record.
    u64 c1 = clusters_before(*dev, "/many/file-0010.txt");
    if (c1 % 2 != 0) {
        ++c1;
    }
    REQUIRE(all.length > c1 + 4);
    const RunList moved{Run{0, all.lcn, c1}, Run{c1, all.lcn + static_cast<i64>(c1 + 2), 1},
                        Run{c1 + 1, all.lcn + static_cast<i64>(c1 + 1), all.length - c1 - 1}};
    set_mft_runs(*dev, moved, moved);
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    const auto bad = (*vol)->bad_mft_record_ranges();
    REQUIRE(bad.size() == 1);
    CHECK(bad.front().first == c1 * 512 / rs);
}

TEST_CASE("a moved $MFT run is found also when the $MFT bitmap of record 0 reads as zeros", "[hardening]") {
    auto dev = volume();
    const Run all = mft_run(*dev);
    const u64 cut = clusters_before(*dev, "/many/file-0010.txt");
    const u64 z = free_zero_clusters(*dev, all.length - cut + 8);
    // Record 0: a run moved onto zeroed clusters. The mirror copy is good.
    const RunList moved{Run{0, all.lcn, cut}, Run{cut, static_cast<i64>(z), all.length - cut}};
    set_mft_runs(*dev, moved, {all});
    {
        // The $BITMAP of record 0 also reads as zeros.
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        const u64 cs = (*vol)->cluster_size();
        const u64 at = (*vol)->boot().mft_lcn * cs;
        Bytes raw(dev->data().begin() + static_cast<std::ptrdiff_t>(at),
                  dev->data().begin() + static_cast<std::ptrdiff_t>(at + (*vol)->record_size()));
        REQUIRE(apply_fixups(raw).has_value());
        auto parsed = parse_record(raw, 0, (*vol)->cluster_count());
        REQUIRE(parsed.has_value());
        auto* b = parsed->record.find(AttrType::bitmap);
        REQUIRE(b != nullptr);
        if (b->resident) {
            std::ranges::fill(b->value, std::byte{0});
        } else {
            const u64 len = runlist_clusters(b->runs);
            REQUIRE(len <= 8);
            b->runs = {Run{0, static_cast<i64>(z + all.length - cut), len}};
        }
        auto out = serialize_record(parsed->record, (*vol)->record_size());
        REQUIRE(out.has_value());
        std::ranges::copy(*out, dev->data().begin() + static_cast<std::ptrdiff_t>(at));
    }
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    CHECK((*vol)->used_mft_mirror());
}

TEST_CASE("the runs of a first piece are not cut when the attribute list gives another start for the next piece",
          "[hardening]") {
    auto dev = volume();
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    // The highest_vcn of the first extent is one cluster too high, and the list says that the
    // second extent starts 2 clusters before its real start.
    const u64 total = split_data(*dev, big->record(), 0, 1, 2);
    const u64 k = total / 2;
    auto r = repair_volume(*dev, {});
    INFO((r.has_value() ? std::string() : r.error().message));
    REQUIRE(r.has_value());
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(big->record());
    REQUIRE(rec.has_value());
    const auto* d = rec->record.find(AttrType::data);
    REQUIRE(d != nullptr);
    CHECK(runlist_clusters(d->runs) == k);
}

TEST_CASE("record 0 is not rewritten from the copy that lost to the mirror copy", "[hardening]") {
    auto dev = volume();
    const Run all = mft_run(*dev);
    const u64 c1 = clusters_before(*dev, "/many/file-0010.txt");
    REQUIRE(all.length > c1 + 4);
    const u64 len = all.length - c1;
    const u64 z = free_zero_clusters(*dev, len + 2);
    // Record 0: one large bad run. The mirror copy: two bad runs of one cluster, so it wins, and
    // the repair copies neither copy. The mirror copy also has a wrong record number, so the
    // check asks for a rewrite of record 0.
    const RunList primary{Run{0, all.lcn, c1}, Run{c1, static_cast<i64>(z + 2), len}};
    const RunList mirror{Run{0, all.lcn, c1}, Run{c1, static_cast<i64>(z), 1},
                         Run{c1 + 1, all.lcn + static_cast<i64>(c1 + 1), 1}, Run{c1 + 2, static_cast<i64>(z + 1), 1},
                         Run{c1 + 3, all.lcn + static_cast<i64>(c1 + 3), all.length - c1 - 3}};
    set_mft_runs(*dev, primary, mirror);
    u64 mirror_at = 0;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        REQUIRE((*vol)->used_mft_mirror());
        mirror_at = (*vol)->boot().mftmirr_lcn * (*vol)->cluster_size();
    }
    dev->data()[mirror_at + 0x2C] = std::byte{7};
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    REQUIRE(before->model.records_to_rewrite.contains(sysfile::mft));
    // The check says what to do when the repair does not correct record 0.
    CHECK(std::ranges::any_of(diagnose(*before),
                              [](const std::string& s) { return s.find("chkdsk /f") != std::string::npos; }));
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    INFO((r.has_value() ? std::string() : r.error().message));
    REQUIRE(r.has_value());
    auto vol = Volume::open(ov);
    REQUIRE(vol.has_value());
    CHECK((*vol)->mft_runs() == mirror);
    // The repair did not write record 0, so the line is a note, given once, and not an action.
    auto skipped = [](const std::string& s) { return s.find("record 0 was not rewritten") != std::string::npos; };
    CHECK(std::ranges::count_if(r->notes, skipped) == 1);
    CHECK(std::ranges::none_of(r->actions, skipped));
}

TEST_CASE("a restore of record 0 from the mirror copy does not write the old $MFT bitmap", "[hardening]") {
    auto dev = volume();
    const Run all = mft_run(*dev);
    const u64 cut = clusters_before(*dev, "/many/file-0010.txt");
    const u64 z = free_zero_clusters(*dev, all.length - cut + 8);
    auto a = test::find_path(*dev, "/many/file-0003.txt");
    auto b = test::find_path(*dev, "/many/file-0005.txt");
    REQUIRE(a.has_value());
    REQUIRE(b.has_value());
    u64 cs = 0;
    u64 rs = 0;
    u64 off_a = 0;
    u64 off_b = 0;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        cs = (*vol)->cluster_size();
        rs = (*vol)->record_size();
        off_a = *(*vol)->record_offset(a->record());
        off_b = *(*vol)->record_offset(b->record());
    }
    REQUIRE(off_a < (static_cast<u64>(all.lcn) + cut) * cs);
    REQUIRE(off_b < (static_cast<u64>(all.lcn) + cut) * cs);
    // Record 0: a run moved onto zeroed clusters, and a $BITMAP that points to a stale copy of the
    // bitmap. The mirror copy is good, so the repair restores record 0 from it.
    const RunList moved{Run{0, all.lcn, cut}, Run{cut, static_cast<i64>(z), all.length - cut}};
    set_mft_runs(*dev, moved, {all});
    {
        const u64 at = static_cast<u64>(all.lcn) * cs;
        Bytes raw(dev->data().begin() + static_cast<std::ptrdiff_t>(at),
                  dev->data().begin() + static_cast<std::ptrdiff_t>(at + rs));
        REQUIRE(apply_fixups(raw).has_value());
        auto parsed = parse_record(raw, 0, dev->size() / cs);
        REQUIRE(parsed.has_value());
        auto* bm = parsed->record.find(AttrType::bitmap);
        REQUIRE(bm != nullptr);
        REQUIRE_FALSE(bm->resident);
        const u64 len = runlist_clusters(bm->runs);
        REQUIRE(len <= 8);
        REQUIRE(bm->runs.size() == 1);
        // A stale copy of the $MFT bitmap, in which record b is free.
        const u64 from = static_cast<u64>(bm->runs.front().lcn) * cs;
        const u64 to = (z + all.length - cut) * cs;
        std::copy_n(dev->data().begin() + static_cast<std::ptrdiff_t>(from), static_cast<std::ptrdiff_t>(len * cs),
                    dev->data().begin() + static_cast<std::ptrdiff_t>(to));
        const u64 nb = b->record();
        dev->data()[to + nb / 8] &= ~static_cast<std::byte>(1U << (nb % 8));
        bm->runs = {Run{0, static_cast<i64>(z + all.length - cut), len}};
        auto out = serialize_record(parsed->record, static_cast<u32>(rs));
        REQUIRE(out.has_value());
        std::ranges::copy(*out, dev->data().begin() + static_cast<std::ptrdiff_t>(at));
    }
    // Record a is corrupt, so the repair frees it in the same pass. Record b cannot be read, so
    // the repair keeps its $MFT bitmap bit as it is. The repair must read and write the bitmap
    // through the copy of record 0 that the volume uses.
    dev->data()[off_a] ^= std::byte{0xff};
    BadClusterDevice bad(*dev, off_b, off_b + rs, true);
    auto r = repair_volume(bad, {});
    INFO((r.has_value() ? std::string() : r.error().message));
    REQUIRE(r.has_value());
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    CHECK_FALSE((*vol)->used_mft_mirror());
    auto r0 = (*vol)->read_record(sysfile::mft);
    REQUIRE(r0.has_value());
    auto bits = (*vol)->read_attribute(r0->record, AttrType::bitmap);
    REQUIRE(bits.has_value());
    const u64 n = b->record();
    REQUIRE(n / 8 < bits->size());
    CHECK((static_cast<u8>((*bits)[n / 8]) & (1U << (n % 8))) != 0);
    // The checker read the good bitmap too, so the rebuilt index keeps the entry of record b. Only
    // the name of the corrupt record a is lost.
    CHECK(r->data_loss.names_lost == 1);
    CHECK(test::find_path(*dev, "/many/file-0005.txt").has_value());
}

TEST_CASE("a deleted directory index is data loss while a record of the directory reads as zeros", "[hardening]") {
    auto dev = volume();
    auto many = test::find_path(*dev, "/many");
    auto f = test::find_path(*dev, "/many/file-0003.txt");
    REQUIRE(many.has_value());
    REQUIRE(f.has_value());
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(many->record());
        REQUIRE(rec.has_value());
        auto* ia = rec->find(AttrType::index_allocation, u"$I30");
        REQUIRE(ia != nullptr);
        REQUIRE_FALSE(ia->runs.empty());
        // No block of the index can be read.
        for (auto& run : ia->runs) {
            run.lcn = static_cast<i64>((*w)->volume().cluster_count() + 100 + run.vcn);
        }
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    {
        // The record of the file reads as zeros. The $MFT bitmap still marks it in use.
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        const u64 off = *(*vol)->record_offset(f->record());
        std::fill_n(dev->data().begin() + static_cast<std::ptrdiff_t>(off), (*vol)->record_size(), std::byte{0});
    }
    auto r = repair_volume(*dev, {});
    INFO((r.has_value() ? std::string() : r.error().message));
    REQUIRE(r.has_value());
    // The names in the blocks that cannot be read are not known, so the delete can lose a name.
    CHECK(r->data_loss.any());
}

TEST_CASE("a directory counts a record of zeros that a later pass of the repair finds", "[hardening]") {
    auto dev = volume();
    auto x = test::find_path(*dev, "/many/file-0003.txt");
    auto y = test::find_path(*dev, "/many/file-0005.txt");
    REQUIRE(x.has_value());
    REQUIRE(y.has_value());
    u64 off_y = 0;
    u64 rs = 0;
    {
        // Both records read as zeros. The $MFT bitmap still marks them in use.
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        rs = (*vol)->record_size();
        const u64 off_x = *(*vol)->record_offset(x->record());
        off_y = *(*vol)->record_offset(y->record());
        std::fill_n(dev->data().begin() + static_cast<std::ptrdiff_t>(off_x), rs, std::byte{0});
        std::fill_n(dev->data().begin() + static_cast<std::ptrdiff_t>(off_y), rs, std::byte{0});
    }
    // The first check cannot read record y, so the first pass keeps its entry. The later check reads
    // it as zeros, and the rebuild drops its entry. Both drops lose a file.
    FlakyDevice flaky(*dev, off_y, off_y + rs);
    RepairOptions opts;
    auto r = repair_volume(flaky, opts);
    INFO((r.has_value() ? std::string() : r.error().message));
    REQUIRE(r.has_value());
    CHECK(r->data_loss.names_lost == 2);
}

TEST_CASE("the $MFT bitmap of the mirror copy counts also when only the $BITMAP of record 0 is damaged",
          "[hardening]") {
    auto dev = volume();
    auto x = test::find_path(*dev, "/many/file-0003.txt");
    REQUIRE(x.has_value());
    const Run all = mft_run(*dev);
    const u64 z = free_zero_clusters(*dev, 8);
    u64 cs = 0;
    u64 rs = 0;
    u64 off_x = 0;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        cs = (*vol)->cluster_size();
        rs = (*vol)->record_size();
        off_x = *(*vol)->record_offset(x->record());
    }
    {
        // The $BITMAP of record 0 points to zeros. Its $DATA runs are the same as in the mirror copy.
        const u64 at = static_cast<u64>(all.lcn) * cs;
        Bytes raw(dev->data().begin() + static_cast<std::ptrdiff_t>(at),
                  dev->data().begin() + static_cast<std::ptrdiff_t>(at + rs));
        REQUIRE(apply_fixups(raw).has_value());
        auto parsed = parse_record(raw, 0, dev->size() / cs);
        REQUIRE(parsed.has_value());
        auto* bm = parsed->record.find(AttrType::bitmap);
        REQUIRE(bm != nullptr);
        REQUIRE_FALSE(bm->resident);
        const u64 len = runlist_clusters(bm->runs);
        REQUIRE(len <= 8);
        bm->runs = {Run{0, static_cast<i64>(z), len}};
        auto out = serialize_record(parsed->record, static_cast<u32>(rs));
        REQUIRE(out.has_value());
        std::ranges::copy(*out, dev->data().begin() + static_cast<std::ptrdiff_t>(at));
    }
    // The record of the file reads as zeros. The bitmap of the mirror copy marks it in use.
    std::fill_n(dev->data().begin() + static_cast<std::ptrdiff_t>(off_x), rs, std::byte{0});
    auto c = check_volume(*dev);
    REQUIRE(c.has_value());
    REQUIRE(x->record() < c->model.files.size());
    CHECK(c->model.files[x->record()].zeros_marked_used);
    auto r = repair_volume(*dev, {});
    INFO((r.has_value() ? std::string() : r.error().message));
    REQUIRE(r.has_value());
    CHECK(r->data_loss.names_lost == 1);
}

TEST_CASE("a record of zeros after the end of a short $MFT bitmap counts as in use", "[hardening]") {
    auto dev = volume();
    auto x = test::find_path(*dev, "/many/file-0003.txt");
    REQUIRE(x.has_value());
    REQUIRE(x->record() >= 32);
    u64 cs = 0;
    u64 rs = 0;
    u64 off_x = 0;
    u64 mirror = 0;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        cs = (*vol)->cluster_size();
        rs = (*vol)->record_size();
        off_x = *(*vol)->record_offset(x->record());
        mirror = (*vol)->boot().mftmirr_lcn * cs;
    }
    // The $BITMAP of both copies of record 0 holds only 4 bytes, so it ends before record x.
    for (const u64 at : {static_cast<u64>(mft_run(*dev).lcn) * cs, mirror}) {
        Bytes raw(dev->data().begin() + static_cast<std::ptrdiff_t>(at),
                  dev->data().begin() + static_cast<std::ptrdiff_t>(at + rs));
        REQUIRE(apply_fixups(raw).has_value());
        auto parsed = parse_record(raw, 0, dev->size() / cs);
        REQUIRE(parsed.has_value());
        auto* bm = parsed->record.find(AttrType::bitmap);
        REQUIRE(bm != nullptr);
        REQUIRE_FALSE(bm->resident);
        bm->data_size = 4;
        bm->initialized_size = 4;
        auto out = serialize_record(parsed->record, static_cast<u32>(rs));
        REQUIRE(out.has_value());
        std::ranges::copy(*out, dev->data().begin() + static_cast<std::ptrdiff_t>(at));
    }
    // The record of the file reads as zeros. No bit tells if it is in use.
    std::fill_n(dev->data().begin() + static_cast<std::ptrdiff_t>(off_x), rs, std::byte{0});
    auto c = check_volume(*dev);
    REQUIRE(c.has_value());
    REQUIRE(x->record() < c->model.files.size());
    CHECK(c->model.files[x->record()].zeros_marked_used);
}

TEST_CASE("a first piece is not made sparse when the attribute list gives another start for the next piece",
          "[hardening]") {
    auto dev = volume();
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    const u64 half = split_data(*dev, big->record(), 0, 0, 2) / 2;
    {
        // The run of the first piece is outside the volume. A hole needs the sizes of all pieces,
        // and the list does not agree with the next piece.
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto base = (*w)->load(big->record());
        REQUIRE(base.has_value());
        auto* d = base->find(AttrType::data);
        REQUIRE(d != nullptr);
        REQUIRE(d->runs.size() == 1);
        d->runs.front().lcn = static_cast<i64>((*w)->volume().cluster_count() + 100);
        REQUIRE((*w)->store(*base).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto r = repair_volume(*dev, {});
    INFO((r.has_value() ? std::string() : r.error().message));
    REQUIRE(r.has_value());
    for (const auto& x : r->actions) {
        UNSCOPED_INFO("action: " << x);
    }
    // The list is made again first. Only then the run outside the volume becomes a hole, which
    // ends where the second piece starts: the second piece keeps its data.
    CHECK(r->before.count(Code::attr_list_entry_dangling) == 1);
    CHECK(r->clean);
    CHECK(r->data_loss.ranges_zeroed == 1);
    CHECK(r->data_loss.attributes_deleted == 0);
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    auto base = (*vol)->read_record(big->record());
    REQUIRE(base.has_value());
    auto view = (*vol)->attribute(base->record, AttrType::data);
    REQUIRE(view.has_value());
    CHECK(view->first.highest_vcn + 1 == half);
}

TEST_CASE("a damaged $BITMAP of the mirror copy does not make a run of free zero records bad", "[hardening]") {
    auto dev = volume();
    const Run all = mft_run(*dev);
    REQUIRE(all.length >= 2);
    u64 cs = 0;
    u32 rs = 0;
    u64 mirror_at = 0;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        cs = (*vol)->cluster_size();
        rs = (*vol)->record_size();
        mirror_at = (*vol)->boot().mftmirr_lcn * cs;
    }
    // The last cluster of $MFT is a run of its own, and its free records were never written.
    const RunList split{Run{0, all.lcn, all.length - 1},
                        Run{all.length - 1, all.lcn + static_cast<i64>(all.length - 1), 1}};
    set_mft_runs(*dev, split, split);
    const u64 last = static_cast<u64>(all.lcn) + all.length - 1;
    std::fill_n(dev->data().begin() + static_cast<std::ptrdiff_t>(last * cs), cs, std::byte{0});
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        REQUIRE((*vol)->bad_mft_record_ranges().empty());
    }
    // Only the $BITMAP of the mirror copy is damaged: it points to clusters of 0xFF bytes.
    {
        Bytes raw(dev->data().begin() + static_cast<std::ptrdiff_t>(mirror_at),
                  dev->data().begin() + static_cast<std::ptrdiff_t>(mirror_at + rs));
        REQUIRE(apply_fixups(raw).has_value());
        auto parsed = parse_record(raw, 0, dev->size() / cs);
        REQUIRE(parsed.has_value());
        auto* bm = parsed->record.find(AttrType::bitmap);
        REQUIRE(bm != nullptr);
        REQUIRE_FALSE(bm->resident);
        const u64 len = runlist_clusters(bm->runs);
        REQUIRE(len <= 8);
        const u64 z = free_zero_clusters(*dev, len);
        std::fill_n(dev->data().begin() + static_cast<std::ptrdiff_t>(z * cs), len * cs, std::byte{0xFF});
        bm->runs = {Run{0, static_cast<i64>(z), len}};
        auto out = serialize_record(parsed->record, rs);
        REQUIRE(out.has_value());
        std::ranges::copy(*out, dev->data().begin() + static_cast<std::ptrdiff_t>(mirror_at));
    }
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        CHECK((*vol)->bad_mft_record_ranges().empty());
    }
    // The repair copies record 0 over the mirror copy, and the volume checks clean.
    auto r = repair_volume(*dev, {});
    INFO((r.has_value() ? std::string() : r.error().message));
    REQUIRE(r.has_value());
    auto after = check_volume(*dev);
    REQUIRE(after.has_value());
    INFO((after->findings.empty() ? std::string() : after->findings.front().message));
    CHECK(after->findings.empty());
}

TEST_CASE("the diagnosis of a cut $MFT does not say that the two copies of record 0 are damaged", "[hardening]") {
    auto dev = volume();
    const u64 cut = clusters_before(*dev, "/many/file-0039.txt");
    (void)cut_mft_runs(*dev, cut, false);
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    REQUIRE(std::ranges::any_of(r->findings, [](const Finding& f) {
        return f.code == Code::mft_system_record_bad &&
               f.message.find("is larger than the clusters it uses") != std::string::npos;
    }));
    const auto notes = diagnose(*r);
    CHECK(std::ranges::any_of(notes, [](const std::string& s) { return s.find("chkdsk /f") != std::string::npos; }));
    CHECK(std::ranges::none_of(
        notes, [](const std::string& s) { return s.find("two copies of $MFT record 0") != std::string::npos; }));
}

TEST_CASE("a free record of zeros that the $MFT bitmap marks in use does not block an index rebuild that loses no name",
          "[hardening]") {
    auto dev = volume();
    auto many = test::find_path(*dev, "/many");
    REQUIRE(many.has_value());
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        // A leak: a free record of zeros that the $MFT bitmap marks in use.
        const u32 rs = (*w)->volume().record_size();
        u64 leak = 0;
        for (u64 n = (*w)->volume().mft_record_count(); n-- > sysfile::first_user;) {
            if (!(*w)->mft_bit(n)) {
                leak = n;
                break;
            }
        }
        REQUIRE(leak != 0);
        (*w)->set_mft_bit(leak, true);
        const u64 off = *(*w)->volume().record_offset(leak);
        std::fill_n(dev->data().begin() + static_cast<std::ptrdiff_t>(off), rs, std::byte{0});
        // The index allocation of /many gets one more block, which no entry uses, in a run outside
        // the volume. The walk of the index reads every block that an entry uses.
        auto rec = (*w)->load(many->record());
        REQUIRE(rec.has_value());
        auto* ia = rec->find(AttrType::index_allocation, u"$I30");
        REQUIRE(ia != nullptr);
        REQUIRE_FALSE(ia->runs.empty());
        const u64 cs = (*w)->volume().cluster_size();
        const u64 bs = (*w)->volume().boot().index_block_size;
        REQUIRE(bs >= cs);
        const Run& tail = ia->runs.back();
        ia->runs.push_back(
            Run{tail.vcn + tail.length, static_cast<i64>((*w)->volume().cluster_count() + 100), bs / cs});
        ia->allocated_size += bs;
        ia->data_size += bs;
        ia->initialized_size += bs;
        ia->highest_vcn += bs / cs;
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    REQUIRE(before->count(Code::attr_runlist_out_of_volume) > 0);
    auto r = repair_volume(*dev, {});
    INFO((r.has_value() ? std::string() : r.error().message));
    REQUIRE(r.has_value());
    // The index is rebuilt from the names of the files. The leak holds no name, so no name is lost.
    CHECK_FALSE(r->data_loss.any());
    CHECK(r->clean);
    CHECK(test::find_path(*dev, "/many/file-0003.txt").has_value());
}

TEST_CASE("an old entry in a block that no node points to blocks the index rebuild when it names a record of zeros",
          "[hardening]") {
    auto dev = volume();
    auto many = test::find_path(*dev, "/many");
    auto lost = test::find_path(*dev, "/many/file-0007.txt");
    REQUIRE(many.has_value());
    REQUIRE(lost.has_value());
    u64 cs = 0;
    u64 bs = 0;
    // The index block that holds file-0007.txt, before its entry is removed.
    Bytes old_block;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        cs = (*vol)->cluster_size();
        bs = (*vol)->boot().index_block_size;
        REQUIRE(bs >= cs);
        auto rec = (*vol)->read_record(many->record());
        REQUIRE(rec.has_value());
        const auto* ia = rec->record.find(AttrType::index_allocation, u"$I30");
        REQUIRE(ia != nullptr);
        const std::u16string name = u"file-0007.txt";
        const auto* np = reinterpret_cast<const std::byte*>(name.data());
        const std::span<const std::byte> needle(np, name.size() * 2);
        for (const Run& run : ia->runs) {
            for (u64 c = 0; c + bs / cs <= run.length && old_block.empty(); c += bs / cs) {
                const auto at = dev->data().begin() + static_cast<std::ptrdiff_t>((static_cast<u64>(run.lcn) + c) * cs);
                const Bytes block(at, at + static_cast<std::ptrdiff_t>(bs));
                if (!std::ranges::search(block, needle).empty()) {
                    old_block = block;
                }
            }
        }
        REQUIRE_FALSE(old_block.empty());
    }
    // The directory loses the entry. The old block stays as a block that no node points to.
    REQUIRE(test::corrupt(*dev, "orphan-file").has_value());
    const u64 at = free_zero_clusters(*dev, bs / cs);
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(many->record());
        REQUIRE(rec.has_value());
        auto* ia = rec->find(AttrType::index_allocation, u"$I30");
        auto* bm = rec->find(AttrType::bitmap, u"$I30");
        REQUIRE(ia != nullptr);
        REQUIRE(bm != nullptr);
        REQUIRE(bm->resident);
        const u64 index = ia->data_size / bs;
        REQUIRE(index < bm->value.size() * 8);
        bm->value[index / 8] |= static_cast<std::byte>(1U << (index % 8));
        put<u64>(old_block, 0x10, index * (bs / cs));
        std::ranges::copy(old_block, dev->data().begin() + static_cast<std::ptrdiff_t>(at * cs));
        (*w)->set_cluster_bits(at, bs / cs, true);
        const Run tail = ia->runs.back(); // a copy: push_back can move the runs
        ia->runs.push_back(Run{tail.vcn + tail.length, static_cast<i64>(at), bs / cs});
        // One more block in a run outside the volume, which no entry uses: the repair deletes the
        // index allocation and rebuilds the index from the names of the files.
        ia->runs.push_back(
            Run{tail.vcn + tail.length + bs / cs, static_cast<i64>((*w)->volume().cluster_count() + 100), bs / cs});
        ia->allocated_size += 2 * bs;
        ia->data_size += 2 * bs;
        ia->initialized_size += 2 * bs;
        ia->highest_vcn += 2 * (bs / cs);
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    // file-0007.txt reads as zeros, and the $MFT bitmap still marks it in use. The old block
    // holds its only name.
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        const u64 off = *(*vol)->record_offset(lost->record());
        std::fill_n(dev->data().begin() + static_cast<std::ptrdiff_t>(off), (*vol)->record_size(), std::byte{0});
        auto rec = (*vol)->read_record(many->record());
        REQUIRE(rec.has_value());
        const auto walk = walk_index(**vol, rec->record, u"$I30");
        REQUIRE(walk.complete);
        REQUIRE(std::ranges::any_of(walk.stale,
                                    [&](const IndexEntry& e) { return e.file_ref().record() == lost->record(); }));
    }
    auto r = repair_volume(*dev, {});
    INFO((r.has_value() ? std::string() : r.error().message));
    REQUIRE(r.has_value());
    // The rebuild leaves out the only name of the record of zeros, so the repair counts a loss.
    CHECK(r->data_loss.any());
}

TEST_CASE("a resident $MFT bitmap is not written over record 0 when the volume uses the mirror copy and a run is bad",
          "[hardening]") {
    auto dev = volume();
    const Run all = mft_run(*dev);
    const u64 c1 = clusters_before(*dev, "/many/file-0039.txt");
    const u64 c2 = c1 + (all.length - c1) / 3;
    REQUIRE(c1 < c2);
    REQUIRE(c2 - c1 < all.length - c2);
    const u64 to = free_zero_clusters(*dev, c2 - c1);
    // Record 0: the third run is sparse. The mirror copy: the second run points to zeroed clusters.
    // The mirror copy has fewer bad clusters, so the volume uses it, and its bad run stays.
    const RunList primary{Run{0, all.lcn, c2}, Run{c2, -1, all.length - c2}};
    const RunList mirror{Run{0, all.lcn, c1}, Run{c1, static_cast<i64>(to), c2 - c1},
                         Run{c2, all.lcn + static_cast<i64>(c2), all.length - c2}};
    set_mft_runs(*dev, primary, mirror);
    u64 cs = 0;
    u32 rs = 0;
    u64 mft_at = 0;
    u64 mirror_at = 0;
    Bytes bits;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        REQUIRE((*vol)->used_mft_mirror());
        REQUIRE_FALSE((*vol)->bad_mft_record_ranges().empty());
        cs = (*vol)->cluster_size();
        rs = (*vol)->record_size();
        mft_at = (*vol)->boot().mft_lcn * cs;
        mirror_at = (*vol)->boot().mftmirr_lcn * cs;
        const auto b = (*vol)->mft_bitmap_bits();
        bits.assign(b.begin(), b.end());
    }
    // Both copies get a resident $BITMAP.
    for (const u64 at : {mft_at, mirror_at}) {
        Bytes raw(dev->data().begin() + static_cast<std::ptrdiff_t>(at),
                  dev->data().begin() + static_cast<std::ptrdiff_t>(at + rs));
        REQUIRE(apply_fixups(raw).has_value());
        auto parsed = parse_record(raw, 0, dev->size() / cs);
        REQUIRE(parsed.has_value());
        auto* bm = parsed->record.find(AttrType::bitmap);
        REQUIRE(bm != nullptr);
        bm->resident = true;
        bm->runs.clear();
        bm->value = bits;
        auto out = serialize_record(parsed->record, rs);
        REQUIRE(out.has_value());
        std::ranges::copy(*out, dev->data().begin() + static_cast<std::ptrdiff_t>(at));
    }
    const Bytes record0(dev->data().begin() + static_cast<std::ptrdiff_t>(mft_at),
                        dev->data().begin() + static_cast<std::ptrdiff_t>(mft_at + rs));
    SECTION("the writer refuses the write") {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        REQUIRE((*w)->volume().used_mft_mirror());
        u64 n = sysfile::first_user;
        while ((*w)->mft_bit(n)) {
            ++n;
        }
        (*w)->set_mft_bit(n, true);
        // The runs of the mirror copy are bad too, so record 0 must keep its own runs.
        CHECK_FALSE((*w)->flush().has_value());
        const Bytes after(dev->data().begin() + static_cast<std::ptrdiff_t>(mft_at),
                          dev->data().begin() + static_cast<std::ptrdiff_t>(mft_at + rs));
        CHECK(after == record0);
    }
    SECTION("the repair refuses before it writes") {
        const Bytes before = dev->data();
        auto r = repair_volume(*dev, {});
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().message.find("resident $MFT bitmap") != std::string::npos);
        CHECK(dev->data() == before);
    }
}

TEST_CASE("one DOS name pairs with only one Win32 name in a directory", "[hardening]") {
    FileInfo f;
    const FileRef dir(5, 5);
    f.names.push_back(NameLink{dir, FileNameSpace::win32, u"Long name one.txt", {}, 0});
    f.names.push_back(NameLink{dir, FileNameSpace::win32, u"Long name two.txt", {}, 0});
    f.names.push_back(NameLink{dir, FileNameSpace::dos, u"LONGNA~1.TXT", {}, 0});
    CHECK(correct_namespace(f, dir, FileNameSpace::win32, u"Long name one.txt") == FileNameSpace::win32);
    CHECK(correct_namespace(f, dir, FileNameSpace::win32, u"Long name two.txt") == FileNameSpace::posix);
    CHECK(correct_namespace(f, dir, FileNameSpace::dos, u"LONGNA~1.TXT") == FileNameSpace::dos);
    // A DOS name in another directory does not pair with these names.
    FileInfo g;
    g.names.push_back(NameLink{dir, FileNameSpace::win32, u"Long name one.txt", {}, 0});
    g.names.push_back(NameLink{FileRef(6, 6), FileNameSpace::dos, u"LONGNA~1.TXT", {}, 0});
    CHECK(correct_namespace(g, dir, FileNameSpace::win32, u"Long name one.txt") == FileNameSpace::posix);
}

TEST_CASE("a DOS name pairs first with the Win32 name that it was made from", "[hardening]") {
    FileInfo f;
    const FileRef dir(5, 5);
    // A damaged record: an earlier Win32 and DOS name that is not a valid 8.3 name, then the DOS
    // name, then the long name that the DOS name was made from.
    f.names.push_back(NameLink{dir, FileNameSpace::win32_and_dos, u"Other file.txt", {}, 0});
    f.names.push_back(NameLink{dir, FileNameSpace::dos, u"LONGNA~1.TXT", {}, 0});
    f.names.push_back(NameLink{dir, FileNameSpace::win32, u"Long name one.txt", {}, 0});
    CHECK(correct_namespace(f, dir, FileNameSpace::win32, u"Long name one.txt") == FileNameSpace::win32);
    CHECK(correct_namespace(f, dir, FileNameSpace::win32_and_dos, u"Other file.txt") == FileNameSpace::posix);
    // A DOS name that no name was made from pairs in the order of the record.
    FileInfo g;
    g.names.push_back(NameLink{dir, FileNameSpace::win32, u"First long name.txt", {}, 0});
    g.names.push_back(NameLink{dir, FileNameSpace::win32, u"Second long name.txt", {}, 0});
    g.names.push_back(NameLink{dir, FileNameSpace::dos, u"XYZ~1.TXT", {}, 0});
    CHECK(correct_namespace(g, dir, FileNameSpace::win32, u"First long name.txt") == FileNameSpace::win32);
    CHECK(correct_namespace(g, dir, FileNameSpace::win32, u"Second long name.txt") == FileNameSpace::posix);
}

TEST_CASE("a DOS name counts in the link count, as Windows counts it", "[hardening]") {
    auto dev = volume();
    auto f = test::find_path(*dev, "/docs/LongFileName.txt");
    REQUIRE(f.has_value());
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        auto rec = (*vol)->read_record(f->record());
        REQUIRE(rec.has_value());
        // A Win32 name and its DOS name: two $FILE_NAME attributes and two index entries.
        CHECK(rec->record.link_count == 2);
    }
    auto c = check_volume(*dev);
    REQUIRE(c.has_value());
    CHECK(c->count(Code::link_count_mismatch) == 0);
    // A link count that leaves out the DOS name is wrong, and the repair counts the DOS name.
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(f->record());
        REQUIRE(rec.has_value());
        rec->link_count = 1;
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto bad = check_volume(*dev);
    REQUIRE(bad.has_value());
    CHECK(bad->count(Code::link_count_mismatch) == 1);
    auto r = repair_volume(*dev, {});
    INFO((r.has_value() ? std::string() : r.error().message));
    REQUIRE(r.has_value());
    CHECK(r->clean);
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    auto after = (*vol)->read_record(f->record());
    REQUIRE(after.has_value());
    CHECK(after->record.link_count == 2);
}

TEST_CASE("a link count above the names on a record with an $ATTRIBUTE_LIST is cleanup, as on Windows", "[hardening]") {
    auto dev = volume();
    move_to_extension(*dev, "/docs/LongFileName.txt", AttrType::data);
    auto f = test::find_path(*dev, "/docs/LongFileName.txt");
    REQUIRE(f.has_value());
    auto set_links = [&](u16 links) {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(f->record());
        REQUIRE(rec.has_value());
        rec->link_count = links;
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    };
    // Windows keeps counts like this on real volumes. A check must not call the volume damaged.
    set_links(66);
    auto high = check_volume(*dev);
    REQUIRE(high.has_value());
    CHECK(high->count(Code::link_count_mismatch) == 0);
    CHECK(high->count(Code::link_count_above_names) == 1);
    CHECK(exit_code_for_check(*high) == exit_code::cleanup);
    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        auto rec = (*vol)->read_record(f->record());
        REQUIRE(rec.has_value());
        CHECK(rec->record.link_count == 2);
    }
    // A count below the names is still a minor finding.
    set_links(1);
    auto low = check_volume(*dev);
    REQUIRE(low.has_value());
    CHECK(low->count(Code::link_count_mismatch) == 1);
    CHECK(low->count(Code::link_count_above_names) == 0);
}

TEST_CASE("a directory whose record becomes found.000 counts as lost", "[hardening]") {
    auto dev = volume();
    auto many = test::find_path(*dev, "/many");
    REQUIRE(many.has_value());
    REQUIRE(test::corrupt(*dev, "torn-directory").has_value());
    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    auto found = test::find_path(*dev, "/found.000");
    REQUIRE(found.has_value());
    // The repair deletes the record of /many, and found.000 gets the same record.
    REQUIRE(found->record() == many->record());
    CHECK(r->data_loss.records_lost == 1);
    CHECK(r->data_loss.names_lost == 1);
}

TEST_CASE("a file whose record becomes found.000 counts as lost", "[hardening]") {
    auto dev = volume();
    auto big = test::find_path(*dev, "/docs/big.bin");
    auto orphan = test::find_path(*dev, "/many/file-0001.txt");
    REQUIRE(big.has_value());
    REQUIRE(orphan.has_value());
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(orphan->record());
        REQUIRE(rec.has_value());
        for (auto& a : rec->attrs) {
            if (a.type == AttrType::file_name) {
                auto fn = FileNameAttr::parse(a.value);
                REQUIRE(fn.has_value());
                fn->parent = FileRef((*w)->volume().mft_record_count() - 1, 77);
                a.value = fn->serialize();
            }
        }
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
        auto off = (*w)->volume().record_offset(big->record());
        REQUIRE(off.has_value());
        REQUIRE(dev->write(*off + 510, Bytes{std::byte{0xEF}, std::byte{0xBE}}).has_value());
    }
    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    auto found = test::find_path(*dev, "/found.000");
    REQUIRE(found.has_value());
    REQUIRE(found->record() == big->record());
    CHECK(r->data_loss.records_lost == 1);
    CHECK(r->data_loss.names_lost == 1);
}

TEST_CASE("an extension record that the repair deletes counts as lost", "[hardening]") {
    auto dev = volume();
    REQUIRE(test::corrupt(*dev, "extension-orphan").has_value());
    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    // The record holds a $DATA attribute. It can be the only copy of the data.
    CHECK(r->data_loss.records_lost == 1);
    CHECK(r->data_loss.names_lost == 0);
}

// The tests below are for the findings of the 2026-12-23 review (Y1 to Y7).

TEST_CASE("a new record does not go in a free record that cannot be read", "[hardening]") {
    auto dev = volume();
    u64 free_record = 0;
    u64 off = 0;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto ref = (*w)->allocate_record();
        REQUIRE(ref.has_value());
        free_record = ref->record();
        auto o = (*w)->volume().record_offset(free_record);
        REQUIRE(o.has_value());
        off = *o;
    }
    BadClusterDevice bad(*dev, off, off + 1024, true);
    auto w = VolumeWriter::open(bad);
    REQUIRE(w.has_value());
    auto ref = (*w)->allocate_record();
    REQUIRE(ref.has_value());
    CHECK(ref->record() != free_record);
}

TEST_CASE("a rewrite of a system record for its instance tags keeps a stream with a bad runlist", "[hardening]") {
    auto dev = volume();
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(sysfile::secure);
        REQUIRE(rec.has_value());
        // Two attributes with the same instance tag put the record in the rewrite set.
        REQUIRE(rec->attrs.size() >= 2);
        rec->attrs[1].instance = rec->attrs[0].instance;
        auto it = std::ranges::find_if(rec->attrs, [](const Attribute& a) { return a.name == u"$SDS"; });
        REQUIRE(it != rec->attrs.end());
        REQUIRE_FALSE(it->resident);
        it->runs.front().lcn = static_cast<i64>((*w)->volume().cluster_count() + 10);
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    CHECK(r->before.count(Code::attr_instance_duplicate) == 1);
    CHECK(r->after.count(Code::attr_instance_duplicate) == 0);
    CHECK(r->data_loss.attributes_deleted == 0);
    CHECK(std::ranges::none_of(r->actions,
                               [](const std::string& a) { return a.starts_with("Deleting corrupt attribute"); }));
    auto vol = Volume::open(ov);
    REQUIRE(vol.has_value());
    auto sec = (*vol)->read_record(sysfile::secure);
    REQUIRE(sec.has_value());
    CHECK(sec->record.find(AttrType::data, u"$SDS") != nullptr);
}

namespace {
// Gives the file at path extra DOS names in a directory that does not exist. The repair drops them
// and keeps the name of the file in its directory.
void add_lost_dos_names(MemoryDevice& dev, std::string_view path, unsigned count) {
    auto ref = test::find_path(dev, path);
    REQUIRE(ref.has_value());
    auto w = VolumeWriter::open(dev);
    REQUIRE(w.has_value());
    const auto lost = FileRef((*w)->volume().mft_record_count() - 1, 77);
    auto rec = (*w)->load(ref->record());
    REQUIRE(rec.has_value());
    auto it = std::ranges::find_if(rec->attrs, [](const Attribute& a) { return a.type == AttrType::file_name; });
    REQUIRE(it != rec->attrs.end());
    const Attribute name = *it;
    for (unsigned i = 0; i < count; ++i) {
        auto fn = FileNameAttr::parse(name.value);
        REQUIRE(fn.has_value());
        fn->parent = lost;
        fn->name = from_utf8(std::format("LOST{}~{}.TXT", ref->record() % 100, i + 1));
        fn->name_space = FileNameSpace::dos;
        Attribute dos = name;
        dos.value = fn->serialize();
        dos.instance = rec->next_instance++;
        rec->attrs.push_back(std::move(dos));
    }
    std::ranges::stable_sort(rec->attrs, [](const Attribute& x, const Attribute& y) {
        return x.type != y.type ? x.type < y.type : x.name < y.name;
    });
    rec->link_count = static_cast<u16>(rec->link_count + count);
    REQUIRE((*w)->store(*rec).has_value());
    REQUIRE((*w)->flush().has_value());
}
} // namespace

TEST_CASE("a repair with a findings cap of 1 ends clean when a code is over the cap", "[hardening]") {
    // The check keeps one finding of each code, and file_name_parent_invalid has 4. Before the
    // link count fix in recover_orphan, a pass changed them into 3 link_count_mismatch, and the
    // progress test that counted only the kept findings (1 before, 1 after) stopped the repair.
    // Now the repair ends in one pass, so this test does not reach that progress test.
    auto dev = volume();
    add_lost_dos_names(*dev, "/many/file-0001.txt", 2);
    add_lost_dos_names(*dev, "/many/file-0002.txt", 1);
    add_lost_dos_names(*dev, "/many/file-0003.txt", 1);
    RepairOptions opts;
    opts.check.max_findings_per_code = 1;
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, opts);
    REQUIRE(r.has_value());
    CHECK(r->before.count(Code::file_name_parent_invalid) == 4);
    CHECK(std::ranges::count_if(r->before.findings,
                                [](const Finding& f) { return f.code == Code::file_name_parent_invalid; }) == 1);
    CHECK(r->clean);
    CHECK(r->after.findings.empty());
}

TEST_CASE("an orphan that loses its DOS name gets the right link count in the same pass", "[hardening]") {
    // The DOS names are the only names with an invalid parent. The repair drops them, and the
    // link count must go down with them. If not, each dropped name is a link_count_mismatch, and
    // the next pass sees no progress.
    auto dev = volume();
    std::vector<u64> files;
    for (const char* path : {"/many/file-0001.txt", "/many/file-0002.txt", "/many/file-0003.txt"}) {
        add_lost_dos_names(*dev, path, 1);
        auto ref = test::find_path(*dev, path);
        REQUIRE(ref.has_value());
        files.push_back(ref->record());
    }
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    CHECK(r->before.count(Code::file_name_parent_invalid) == 3);
    CHECK(r->clean);
    CHECK(r->after.findings.empty());
    CHECK(r->passes == 1);
    auto vol = Volume::open(ov);
    REQUIRE(vol.has_value());
    for (u64 n : files) {
        auto rec = (*vol)->read_record(n);
        REQUIRE(rec.has_value());
        CHECK(rec->record.link_count == 1);
    }
}

TEST_CASE("a directory whose index blocks are dropped keeps a valid index when the rebuild is skipped", "[hardening]") {
    auto dev = volume();
    auto many = test::find_path(*dev, "/many");
    REQUIRE(many.has_value());
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(many->record());
        REQUIRE(rec.has_value());
        auto* alloc = rec->find(AttrType::index_allocation, u"$I30");
        REQUIRE(alloc != nullptr);
        REQUIRE(rec->find(AttrType::bitmap, u"$I30") != nullptr);
        // An index cannot get a hole, so the repair drops this attribute.
        alloc->runs.front().lcn = static_cast<i64>((*w)->volume().cluster_count() + 10);
        REQUIRE((*w)->store(*rec).has_value());
        // No free cluster for the new index blocks, so the rebuild in the pass is skipped.
        for (u64 c = 0; c < (*w)->volume().cluster_count(); ++c) {
            (*w)->set_cluster_bits(c, 1, true);
        }
        REQUIRE((*w)->flush().has_value());
    }
    RepairOptions opts;
    opts.max_passes = 1;
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, opts);
    REQUIRE(r.has_value());
    CHECK(std::ranges::any_of(r->actions, [](const std::string& a) { return a.starts_with("Did not rebuild index"); }));
    auto vol = Volume::open(ov);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(many->record());
    REQUIRE(rec.has_value());
    CHECK(rec->record.find(AttrType::index_allocation, u"$I30") == nullptr);
    CHECK(rec->record.find(AttrType::bitmap, u"$I30") == nullptr);
    auto walk = walk_index(**vol, rec->record, u"$I30");
    CHECK(walk.structure_ok);
    CHECK(walk.complete);
    CHECK(walk.findings.empty());
}

TEST_CASE("a directory cycle that the root cannot reach goes to found.000", "[hardening]") {
    // /deep/a goes into its own child /deep/a/b. Then a is in b, and b is in a. The parents are
    // valid directories, so no name has an invalid parent.
    auto dev = volume();
    auto a = test::find_path(*dev, "/deep/a");
    auto b = test::find_path(*dev, "/deep/a/b");
    REQUIRE(a.has_value());
    REQUIRE(b.has_value());
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(a->record());
        REQUIRE(rec.has_value());
        for (auto& at : rec->attrs) {
            if (at.type == AttrType::file_name) {
                auto fn = FileNameAttr::parse(at.value);
                REQUIRE(fn.has_value());
                fn->parent = *b;
                at.value = fn->serialize();
            }
        }
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    CHECK(r->after.findings.empty());
    // One directory of the cycle moves, and the other is under it again. Either one can move.
    auto moved_a = test::find_path(ov, "/found.000/a");
    auto moved_b = test::find_path(ov, "/found.000/b");
    CHECK(moved_a.has_value() != moved_b.has_value());
    if (moved_a) {
        CHECK(moved_a->record() == a->record());
        CHECK(test::find_path(ov, "/found.000/a/b/c/d/e/f/g/leaf.txt").has_value());
    } else if (moved_b) {
        CHECK(moved_b->record() == b->record());
        CHECK(test::find_path(ov, "/found.000/b/a").has_value());
        CHECK(test::find_path(ov, "/found.000/b/c/d/e/f/g/leaf.txt").has_value());
    }
}

TEST_CASE("a file whose own runs share clusters gets its own copy for the later run", "[hardening]") {
    auto dev = volume();
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(big.has_value());
    Bytes first_half;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(big->record());
        REQUIRE(rec.has_value());
        auto* d = rec->find(AttrType::data);
        REQUIRE(d != nullptr);
        REQUIRE_FALSE(d->resident);
        const u64 total = runlist_clusters(d->runs);
        REQUIRE(total >= 4);
        REQUIRE(total % 2 == 0);
        auto start = runlist_lookup(d->runs, 0);
        REQUIRE(start.has_value());
        // Both halves of the file point to the clusters of the first half.
        const u64 half = total / 2;
        d->runs = {Run{0, *start, half}, Run{half, *start, half}};
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
        auto data = dev->read_bytes(static_cast<u64>(*start) * (*w)->volume().cluster_size(),
                                    half * (*w)->volume().cluster_size());
        REQUIRE(data.has_value());
        first_half = *data;
    }
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    CHECK(r->before.count(Code::cluster_cross_linked) > 0);
    CHECK(r->after.count(Code::cluster_cross_linked) == 0);
    CHECK(r->clean);
    auto vol = Volume::open(ov);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(big->record());
    REQUIRE(rec.has_value());
    auto data = (*vol)->read_attribute(rec->record, AttrType::data, u"");
    REQUIRE(data.has_value());
    REQUIRE(data->size() >= 2 * first_half.size());
    // The later half is a copy of the first half: that is the data that it pointed to.
    CHECK(std::equal(first_half.begin(), first_half.end(), data->begin()));
    CHECK(std::equal(first_half.begin(), first_half.end(),
                     data->begin() + static_cast<std::ptrdiff_t>(first_half.size())));
}

TEST_CASE("a directory under a cycle of directories stays under it when the cycle moves to found.000", "[hardening]") {
    // /deep/a and /deep/a/b make a cycle, as above, and /docs goes into /deep/a. /docs has a lower
    // record number than the cycle, so the repair finds it first. It must break the cycle, not
    // move /docs.
    auto dev = volume();
    auto docs = test::find_path(*dev, "/docs");
    auto a = test::find_path(*dev, "/deep/a");
    auto b = test::find_path(*dev, "/deep/a/b");
    REQUIRE(docs.has_value());
    REQUIRE(a.has_value());
    REQUIRE(b.has_value());
    REQUIRE(docs->record() < a->record());
    auto set_parent = [&](u64 n, FileRef parent) {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(n);
        REQUIRE(rec.has_value());
        for (auto& at : rec->attrs) {
            if (at.type == AttrType::file_name) {
                auto fn = FileNameAttr::parse(at.value);
                REQUIRE(fn.has_value());
                fn->parent = parent;
                at.value = fn->serialize();
            }
        }
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    };
    set_parent(a->record(), *b);
    set_parent(docs->record(), *a);
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    CHECK(r->after.findings.empty());
    CHECK_FALSE(test::find_path(ov, "/found.000/docs").has_value());
    auto via_a = test::find_path(ov, "/found.000/a/docs/readme.txt");
    auto via_b = test::find_path(ov, "/found.000/b/a/docs/readme.txt");
    CHECK(via_a.has_value() != via_b.has_value());
}

// The tests below are for the findings of the 2026-12-24 review (Z1 to Z4).

TEST_CASE("a directory whose index blocks in an extension record are bad gets a valid index", "[hardening]") {
    // Z3 of the 2026-12-24 review. store_file updates the $ATTRIBUTE_LIST, so the repair can drop
    // the blocks from the extension record. The root in the base record must then not point to
    // them, and the rebuild gives back every name.
    auto dev = volume();
    auto many = test::find_path(*dev, "/many");
    REQUIRE(many.has_value());
    const auto names_before = [&] {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        auto rec = (*vol)->read_record(many->record());
        REQUIRE(rec.has_value());
        return walk_index(**vol, rec->record, u"$I30").entries.size();
    }();
    REQUIRE(names_before >= 40);
    const u64 ext = move_to_extension(*dev, many->record(), AttrType::index_allocation, u"$I30");
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(ext);
        REQUIRE(rec.has_value());
        auto* alloc = rec->find(AttrType::index_allocation, u"$I30");
        REQUIRE(alloc != nullptr);
        alloc->runs.front().lcn = static_cast<i64>((*w)->volume().cluster_count() + 10);
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    for (const auto& a : r->actions) {
        UNSCOPED_INFO(a);
    }
    CHECK(r->before.count(Code::attr_runlist_out_of_volume) == 1);
    CHECK(r->clean);
    CHECK(r->after.findings.empty());
    auto vol = Volume::open(ov);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(many->record());
    REQUIRE(rec.has_value());
    auto walk = walk_index(**vol, rec->record, u"$I30");
    CHECK(walk.structure_ok);
    CHECK(walk.complete);
    CHECK(walk.findings.empty());
    CHECK(walk.entries.size() == names_before);
}

TEST_CASE("a rewrite of a system record for its instance tags does not cut the attributes after a bad header",
          "[hardening]") {
    auto dev = volume();
    std::size_t sds_index = 0;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(sysfile::secure);
        REQUIRE(rec.has_value());
        REQUIRE(rec->attrs.size() >= 4);
        // Two attributes with the same instance tag put the record in the rewrite set.
        rec->attrs[1].instance = rec->attrs[0].instance;
        auto raw = serialize_record(*rec, static_cast<u32>((*w)->volume().record_size()));
        REQUIRE(raw.has_value());
        // Give $DATA $SDS a length that is not a multiple of 8: a bad attribute header. The
        // indexes $SDH and $SII are after it.
        const auto sds = std::ranges::find_if(rec->attrs, [](const Attribute& a) { return a.name == u"$SDS"; });
        REQUIRE(sds != rec->attrs.end());
        sds_index = static_cast<std::size_t>(sds - rec->attrs.begin());
        REQUIRE(sds_index + 1 < rec->attrs.size());
        std::size_t pos = get<u16>(*raw, 0x14);
        for (std::size_t i = 0; i < sds_index; ++i) {
            pos += get<u32>(*raw, pos + 4);
        }
        put<u32>(*raw, pos + 4, get<u32>(*raw, pos + 4) + 1);
        REQUIRE((*w)->write_raw_record(sysfile::secure, *raw).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    REQUIRE(before->count(Code::attr_instance_duplicate) == 1);
    REQUIRE(before->count(Code::attr_header_invalid) == 1);
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    CHECK(r->data_loss.attribute_tails_cut == 0);
    CHECK(std::ranges::none_of(r->actions,
                               [](const std::string& a) { return a.starts_with("Deleted the corrupt end"); }));
    auto vol = Volume::open(ov);
    REQUIRE(vol.has_value());
    auto raw = (*vol)->read_record_raw(sysfile::secure);
    REQUIRE(raw.has_value());
    REQUIRE(apply_fixups(*raw).has_value());
    auto p = parse_record(*raw, sysfile::secure, (*vol)->cluster_count());
    REQUIRE(p.has_value());
    // The attributes before the bad header are still there, and so is the bad one with the
    // indexes after it.
    CHECK(p->record.attrs.size() == sds_index);
    CHECK(std::ranges::any_of(p->findings, [](const Finding& f) { return f.code == Code::attr_header_invalid; }));
}

TEST_CASE("a rewrite of a system record for its instance tags keeps its $STANDARD_INFORMATION", "[hardening]") {
    auto dev = volume();
    Bytes si_before;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(sysfile::secure);
        REQUIRE(rec.has_value());
        REQUIRE(rec->attrs.size() >= 2);
        rec->attrs[1].instance = rec->attrs[0].instance;
        auto* si = rec->find(AttrType::standard_information);
        REQUIRE(si != nullptr);
        // Too short to parse: a file would get a new one.
        si->value.resize(16);
        si_before = si->value;
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    CHECK(r->before.count(Code::attr_instance_duplicate) == 1);
    CHECK(r->after.count(Code::attr_instance_duplicate) == 0);
    CHECK(r->data_loss.attributes_deleted == 0);
    auto vol = Volume::open(ov);
    REQUIRE(vol.has_value());
    auto sec = (*vol)->read_record(sysfile::secure);
    REQUIRE(sec.has_value());
    const auto* si = sec->record.find(AttrType::standard_information);
    REQUIRE(si != nullptr);
    CHECK(si->value == si_before);
}

TEST_CASE("the progress count of a repair includes the findings over the cap of a repairable code", "[hardening]") {
    // The pass loop stops when this count does not go down. With a cap of 1, a pass that repairs
    // 3 of 4 findings of a code keeps one finding of it both before and after. Only the
    // suppressed count shows the progress.
    auto finding = [](Code c, bool repairable) {
        Finding f;
        f.code = c;
        f.repairable = repairable;
        return f;
    };
    CheckResult before;
    before.findings = {finding(Code::file_name_parent_invalid, true), finding(Code::volume_dirty, false)};
    before.suppressed[Code::file_name_parent_invalid] = 3;
    // A code with no repairable kept finding does not count, also when it has suppressed ones.
    before.suppressed[Code::volume_dirty] = 5;
    CHECK(repairable_count(before) == 4);
    CheckResult after;
    after.findings = {finding(Code::file_name_parent_invalid, true)};
    CHECK(repairable_count(after) == 1);
    CHECK(repairable_count(after) < repairable_count(before));
}

TEST_CASE("a directory cycle whose names are in extension records goes to found.000", "[hardening]") {
    // As in the test above, but the names of /deep/a and /deep/a/b are in extension records. The
    // repair must move the name where it is: a base record with no name to move breaks nothing,
    // and the next pass finds the same cycle.
    auto dev = volume();
    auto a = test::find_path(*dev, "/deep/a");
    auto b = test::find_path(*dev, "/deep/a/b");
    REQUIRE(a.has_value());
    REQUIRE(b.has_value());
    const u64 a_ext = move_to_extension(*dev, a->record(), AttrType::file_name);
    move_to_extension(*dev, b->record(), AttrType::file_name);
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(a_ext);
        REQUIRE(rec.has_value());
        auto* at = rec->find(AttrType::file_name);
        REQUIRE(at != nullptr);
        auto fn = FileNameAttr::parse(at->value);
        REQUIRE(fn.has_value());
        fn->parent = *b;
        at->value = fn->serialize();
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    REQUIRE_FALSE(before->findings.empty());
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    CHECK(r->after.findings.empty());
    auto moved_a = test::find_path(ov, "/found.000/a");
    auto moved_b = test::find_path(ov, "/found.000/b");
    CHECK(moved_a.has_value() != moved_b.has_value());
    CHECK(test::find_path(ov, moved_a ? "/found.000/a/b/c/d/e/f/g/leaf.txt" : "/found.000/b/c/d/e/f/g/leaf.txt")
              .has_value());
}

TEST_CASE("the repair compares its model with the disk after each step in a debug build", "[hardening]") {
    // The tests find a model that does not match the disk (as in Z1 of the 2026-12-24 review) only
    // when this check is on. Every repair in the test suite then runs it.
#ifdef NDEBUG
    SKIP("a release build does not check the model");
#else
    CHECK(RepairOptions{}.verify_model);
#endif
}

// The tests below are for the findings of the third 2026-12-24 review (AA1 and AA2).

TEST_CASE("an orphan whose DOS name is in an extension record loses that name in found.000", "[hardening]") {
    auto dev = volume();
    auto file = test::find_path(*dev, "/docs/LongFileName.txt");
    REQUIRE(file.has_value());
    const u64 ext = move_to_extension(*dev, file->record(), AttrType::file_name);
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto base = (*w)->load(file->record());
        auto er = (*w)->load(ext);
        REQUIRE(base.has_value());
        REQUIRE(er.has_value());
        auto* bn = base->find(AttrType::file_name);
        auto* en = er->find(AttrType::file_name);
        REQUIRE(bn != nullptr);
        REQUIRE(en != nullptr);
        // Put the DOS name in the extension record: swap the values, not the attributes.
        if (FileNameAttr::parse(en->value)->name_space != FileNameSpace::dos) {
            std::swap(bn->value, en->value);
        }
        REQUIRE(FileNameAttr::parse(en->value)->name_space == FileNameSpace::dos);
        // Both names point to a directory that does not exist.
        const auto lost = FileRef((*w)->volume().mft_record_count() - 1, 77);
        for (auto* a : {bn, en}) {
            auto fn = FileNameAttr::parse(a->value);
            REQUIRE(fn.has_value());
            fn->parent = lost;
            a->value = fn->serialize();
        }
        REQUIRE((*w)->store(*base).has_value());
        REQUIRE((*w)->store(*er).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    CHECK(r->after.findings.empty());
    // store_file makes the attribute list again, so the DOS name can go, as Windows chkdsk drops
    // it. The Win32 name becomes a POSIX name, and the link count is 1.
    auto moved = test::find_path(ov, "/found.000/LongFileName.txt");
    REQUIRE(moved.has_value());
    CHECK(moved->record() == file->record());
    CHECK_FALSE(test::find_path(ov, "/found.000/LONGFI~1.TXT").has_value());
    auto vol = Volume::open(ov);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(file->record());
    REQUIRE(rec.has_value());
    CHECK(rec->record.link_count == 1);
}

TEST_CASE("a bit that marks a free reserved record (16 to 23) in use is found and cleared", "[hardening]") {
    // Windows chkdsk reports such a bit as "The master file table's (MFT) BITMAP attribute is
    // incorrect" (the Windows oracle on pull request #7, after parent-gone-mft-full).
    auto dev = volume();
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(20);
        REQUIRE(rec.has_value());
        REQUIRE_FALSE(rec->in_use());
        REQUIRE_FALSE((*w)->mft_bit(20));
        (*w)->set_mft_bit(20, true);
        REQUIRE((*w)->flush().has_value());
    }
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    CHECK(before->count(Code::mft_bitmap_mismatch_free) == 1);
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    CHECK(r->after.findings.empty());
    auto w = VolumeWriter::open(ov);
    REQUIRE(w.has_value());
    CHECK_FALSE((*w)->mft_bit(20));
    for (u64 n = 0; n < 16; ++n) {
        CHECK((*w)->mft_bit(n));
    }
}

TEST_CASE("a bit that marks a reserved record (16 to 23) of zeros in use is found and cleared", "[hardening]") {
    // A volume that Windows made has zeros in the records 16 to 23, not free FILE records. The
    // Windows oracle on pull request #7 still reported "The master file table's (MFT) BITMAP
    // attribute is incorrect" after parent-gone-mft-full, because these bits stayed set.
    auto dev = volume();
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        for (u64 n = 16; n < 24; ++n) {
            auto off = (*vol)->record_offset(n);
            REQUIRE(off.has_value());
            REQUIRE(dev->write(*off, Bytes((*vol)->record_size(), std::byte{0})).has_value());
        }
    }
    REQUIRE(check_volume(*dev)->findings.empty());
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        for (u64 n = 16; n < 24; ++n) {
            (*w)->set_mft_bit(n, true);
        }
        REQUIRE((*w)->flush().has_value());
    }
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    CHECK(before->count(Code::mft_bitmap_mismatch_free) == 8);
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    CHECK(r->after.findings.empty());
    auto w = VolumeWriter::open(ov);
    REQUIRE(w.has_value());
    for (u64 n = 0; n < 24; ++n) {
        CAPTURE(n);
        CHECK((*w)->mft_bit(n) == (n < 16));
    }
}

namespace {
// Writes rec as it is, also when the writer would refuse the change (for example a change to the
// attributes of a file with an $ATTRIBUTE_LIST). Tests use it to make the damage.
void write_as_is(MemoryDevice& dev, const MftRecord& rec) {
    auto w = VolumeWriter::open(dev);
    REQUIRE(w.has_value());
    auto raw = serialize_record(rec, (*w)->volume().record_size());
    REQUIRE(raw.has_value());
    REQUIRE((*w)->write_raw_record(rec.number, *raw).has_value());
    REQUIRE((*w)->flush().has_value());
}

MftRecord load_record(MemoryDevice& dev, u64 n) {
    auto w = VolumeWriter::open(dev);
    REQUIRE(w.has_value());
    auto rec = (*w)->load(n);
    REQUIRE(rec.has_value());
    return std::move(*rec);
}
} // namespace

TEST_CASE("an attribute that the attribute list does not name becomes listed", "[hardening]") {
    auto dev = volume();
    const u64 ext = move_to_extension(*dev, "/docs/notes.txt", AttrType::data);
    // ntfs-3g left such an attribute when it could not make the list larger.
    auto rec = load_record(*dev, ext);
    add_attribute(rec, resident(AttrType::data, Bytes(100, std::byte{0x5A}), u"extra"));
    write_as_is(*dev, rec);
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    CHECK(before->count(Code::attr_not_listed) == 1);

    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    CHECK_FALSE(r->data_loss.any());
    auto ref = test::find_path(*dev, "/docs/notes.txt");
    REQUIRE(ref.has_value());
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    auto base = (*vol)->read_record(ref->record());
    REQUIRE(base.has_value());
    auto extra = (*vol)->read_attribute(base->record, AttrType::data, u"extra");
    REQUIRE(extra.has_value());
    CHECK(*extra == Bytes(100, std::byte{0x5A}));
}

TEST_CASE("a list entry for an attribute that no record holds goes away", "[hardening]") {
    auto dev = volume();
    const u64 ext = move_to_extension(*dev, "/docs/notes.txt", AttrType::data);
    // Move the attribute back to the base record, and keep the list as it is.
    auto rec = load_record(*dev, ext);
    auto ref = test::find_path(*dev, "/docs/notes.txt");
    REQUIRE(ref.has_value());
    auto base = load_record(*dev, ref->record());
    Attribute data = rec.attrs.front();
    data.instance = base.next_instance++;
    add_attribute(base, data);
    write_as_is(*dev, base);
    rec.attrs.clear();
    rec.flags = 0;
    write_as_is(*dev, rec);
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    CHECK(before->count(Code::attr_list_entry_dangling) > 0);

    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    CHECK_FALSE(r->data_loss.any());
}

TEST_CASE("an orphan whose record is full gets its new name in an extension record", "[hardening]") {
    auto dev = volume();
    std::vector<u64> recs;
    for (const char* p : {"/many/file-0001.txt", "/many/file-0002.txt"}) {
        auto ref = test::find_path(*dev, p);
        REQUIRE(ref.has_value());
        recs.push_back(ref->record());
    }
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        const u32 rs = (*w)->volume().record_size();
        const auto lost = FileRef((*w)->volume().mft_record_count() - 1, 77);
        for (u64 n : recs) {
            auto rec = (*w)->load(n);
            REQUIRE(rec.has_value());
            for (auto& a : rec->attrs) {
                if (a.type == AttrType::file_name) {
                    auto fn = FileNameAttr::parse(a.value);
                    fn->parent = lost;
                    fn->name = u"dup";
                    fn->name_space = FileNameSpace::posix;
                    a.value = fn->serialize();
                }
            }
            // Fill the record, so that a longer name cannot fit.
            add_attribute(*rec, resident(AttrType::data, {}, u"pad"));
            auto raw = serialize_record(*rec, rs);
            REQUIRE(raw.has_value());
            const u32 free = rs - get<u32>(*raw, 0x18);
            rec->attrs.back().value.resize(free - 8);
            REQUIRE((*w)->store(*rec).has_value());
        }
        REQUIRE((*w)->flush().has_value());
    }
    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    CHECK_FALSE(r->data_loss.any());
    CHECK(test::find_path(*dev, "/found.000/dup").has_value());
    CHECK((test::find_path(*dev, std::format("/found.000/dup.{}", recs[0])).has_value() ||
           test::find_path(*dev, std::format("/found.000/dup.{}", recs[1])).has_value()));
}

TEST_CASE("a directory whose index root is in an extension record is rebuilt", "[hardening]") {
    auto dev = volume();
    move_to_extension(*dev, "/many", AttrType::index_root, u"$I30");
    REQUIRE(test::corrupt(*dev, "torn-index-block").has_value());
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    CHECK(before->count(Code::index_block_invalid) > 0);

    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    CHECK_FALSE(r->data_loss.any());
    for (int i : {0, 7, 39}) {
        CHECK(test::find_path(*dev, std::format("/many/file-{:04}.txt", i)).has_value());
    }
}

TEST_CASE("the $R index is rebuilt from the files that have a reparse point", "[hardening]") {
    auto dev = volume();
    auto ref = test::find_path(*dev, "/docs/readme.txt");
    REQUIRE(ref.has_value());
    auto rec = load_record(*dev, ref->record());
    Bytes reparse(8);
    put<u32>(reparse, 0, 0x8000'0017);
    add_attribute(rec, resident(AttrType::reparse_point, reparse));
    write_as_is(*dev, rec);
    {
        // A stale entry: a file that has no reparse point.
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto other = test::find_path(*dev, "/docs/notes.txt");
        REQUIRE(other.has_value());
        IndexEntry e;
        e.key = Bytes(12);
        put<u32>(e.key, 0, 0x8000'0017);
        put<u64>(e.key, 4, other->raw);
        IndexRootHeader h;
        h.collation = Collation::ntofs_ulongs;
        h.block_size = 4096;
        h.clusters_per_block = 1;
        REQUIRE((*w)->rebuild_index(26, u"$R", h, std::vector{e}).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    CHECK(before->count(Code::index_entry_target_free) == 1);
    CHECK(before->count(Code::extend_index_entry_missing) == 1);

    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    CHECK_FALSE(r->data_loss.any());
    // Review AC5: the rebuild kept the old header. The one above is the header of a $FILE_NAME
    // index (indexed type 0x30); a view index has 0.
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    auto rrec = (*vol)->read_record(26);
    REQUIRE(rrec.has_value());
    const auto walk = walk_index(**vol, rrec->record, u"$R");
    CHECK(walk.header.indexed_type == 0);
    CHECK(walk.header.collation == Collation::ntofs_ulongs);
    CHECK(walk.header.block_size == (*vol)->boot().index_block_size);
}

TEST_CASE("a later piece with stray compression flags gets the flags of the first piece", "[hardening]") {
    auto dev = volume();
    auto ref = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(ref.has_value());
    const u64 ext = move_to_extension(*dev, ref->record(), AttrType::data);
    {
        // Split $DATA in the extension record into two pieces: the base record gets the tail.
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto file = (*w)->load_file(ref->record());
        REQUIRE(file.has_value());
        REQUIRE(file->extensions.size() == 1);
        auto& e = file->extensions.front();
        auto* d = e.find(AttrType::data);
        REQUIRE(d != nullptr);
        REQUIRE(d->runs.size() == 1);
        const Run all = d->runs.front();
        const u64 k = 4;
        REQUIRE(all.length > k);
        Attribute tail = *d;
        tail.lowest_vcn = k;
        tail.highest_vcn = all.length - 1;
        tail.runs = {Run{k, all.lcn + static_cast<i64>(k), all.length - k}};
        tail.allocated_size = tail.data_size = tail.initialized_size = 0;
        d->runs = {Run{0, all.lcn, k}};
        d->highest_vcn = k - 1;
        tail.instance = file->base.next_instance++;
        file->base.attrs.push_back(tail);
        REQUIRE((*w)->store_file(*file).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto base = load_record(*dev, ref->record());
    auto* tail = base.find(AttrType::data);
    REQUIRE(tail != nullptr);
    REQUIRE(tail->lowest_vcn > 0);
    tail->flags = 0x20; // the flags that ntfs-3g left on a volume
    write_as_is(*dev, base);
    (void)ext;
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    CHECK(before->count(Code::attr_header_invalid) == 1);

    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    for (const auto& a : r->actions) {
        UNSCOPED_INFO("action: " << a);
    }
    for (const auto& f : r->after.findings) {
        UNSCOPED_INFO("after: " << code_name(f.code) << " " << f.message);
    }
    CHECK(r->clean);
    CHECK_FALSE(r->data_loss.any());
    auto after = load_record(*dev, ref->record());
    REQUIRE(after.find(AttrType::data) != nullptr);
    CHECK(after.find(AttrType::data)->flags == 0);
    CHECK(after.find(AttrType::data)->compression_unit == 0);
    CHECK(std::ranges::any_of(r->actions,
                              [](const std::string& a) { return a.starts_with("Corrected the compression"); }));
}

TEST_CASE("the serial number is known when $Volume is damaged", "[hardening]") {
    auto dev = volume();
    u64 serial = 0;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        serial = (*w)->volume().boot().serial;
        REQUIRE(serial != 0);
        REQUIRE((*w)->write_raw_record(sysfile::volume, Bytes((*w)->volume().record_size())).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    CHECK(r->count(Code::volume_info_missing) == 1);
    // The undo file of a repair holds this number, and undo compares it with the boot sector.
    CHECK(r->volume.serial == serial);
}

TEST_CASE("an index allocation with a very large data size is checked in a short time", "[hardening]") {
    auto dev = volume();
    auto ref = test::find_path(*dev, "/many");
    REQUIRE(ref.has_value());
    auto rec = load_record(*dev, ref->record());
    auto* ia = rec.find(AttrType::index_allocation, u"$I30");
    REQUIRE(ia != nullptr);
    ia->data_size |= u64{1} << 60; // one flipped bit
    write_as_is(*dev, rec);
    const auto start = std::chrono::steady_clock::now();
    auto r = check_volume(*dev);
    REQUIRE(r.has_value());
    CHECK_FALSE(r->findings.empty());
    CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(20));
}

namespace {
// Splits the non-resident attribute (type, name) of file number in two pieces: the base record
// keeps the first half of its clusters, and a new extension record holds the rest. The file must
// not have an attribute list yet. Gives the number of the extension record.
u64 split_attribute(MemoryDevice& dev, u64 number, AttrType type, std::u16string_view name) {
    auto w = VolumeWriter::open(dev);
    REQUIRE(w.has_value());
    auto base = (*w)->load(number);
    REQUIRE(base.has_value());
    REQUIRE(base->find(AttrType::attribute_list) == nullptr);
    auto* a = base->find(type, name);
    REQUIRE(a != nullptr);
    REQUIRE_FALSE(a->resident);
    const u64 total = runlist_clusters(a->runs);
    REQUIRE(total >= 2);
    const u64 k = total / 2;
    RunList head;
    RunList tail;
    for (const auto& r : a->runs) {
        if (r.vcn + r.length <= k) {
            head.push_back(r);
        } else if (r.vcn >= k) {
            tail.push_back(r);
        } else {
            const u64 cut = k - r.vcn;
            head.push_back(Run{r.vcn, r.lcn, cut});
            tail.push_back(Run{k, r.sparse() ? -1 : r.lcn + static_cast<i64>(cut), r.length - cut});
        }
    }
    auto er = (*w)->allocate_record();
    REQUIRE(er.has_value());
    MftRecord ext;
    ext.number = er->record();
    ext.sequence = er->sequence();
    ext.flags = record_flags::in_use;
    ext.base = base->ref();
    Attribute piece = *a;
    piece.lowest_vcn = k;
    piece.highest_vcn = total - 1;
    piece.runs = tail;
    piece.allocated_size = piece.data_size = piece.initialized_size = piece.compressed_size = 0;
    piece.instance = ext.next_instance++;
    ext.attrs.push_back(piece);
    a->runs = head;
    a->highest_vcn = k - 1;
    std::vector<AttrListEntry> list;
    for (const auto& b : base->attrs) {
        list.push_back({b.type, 0, b.resident ? 0 : b.lowest_vcn, base->ref(), b.instance, b.name});
    }
    list.push_back({piece.type, 0, k, ext.ref(), piece.instance, piece.name});
    std::ranges::stable_sort(list, [](const AttrListEntry& x, const AttrListEntry& y) {
        return std::tie(x.type, x.name, x.lowest_vcn) < std::tie(y.type, y.name, y.lowest_vcn);
    });
    Attribute al;
    al.type = AttrType::attribute_list;
    al.resident = true;
    al.value = serialize_attribute_list(list);
    al.instance = base->next_instance++;
    base->attrs.push_back(al);
    std::ranges::stable_sort(base->attrs, [](const Attribute& x, const Attribute& y) {
        return x.type != y.type ? x.type < y.type : x.name < y.name;
    });
    REQUIRE((*w)->store(ext).has_value());
    auto raw = serialize_record(*base, (*w)->volume().record_size());
    REQUIRE(raw.has_value());
    REQUIRE((*w)->write_raw_record(number, *raw).has_value());
    REQUIRE((*w)->flush().has_value());
    return ext.number;
}

u64 problems(const CheckResult& r) {
    return r.count_at_least(Severity::minor);
}

Bytes stream_value(int i) {
    return Bytes(150, static_cast<std::byte>(i));
}

std::u16string stream_name(int i) {
    const auto s = std::format("stream-{:03}", i);
    return {s.begin(), s.end()};
}
} // namespace

TEST_CASE("an attribute list that does not fit in its record is kept outside the record", "[hardening]") {
    auto dev = volume();
    auto ref = test::find_path(*dev, "/docs/notes.txt");
    REQUIRE(ref.has_value());
    constexpr int streams = 60; // 60 list entries of 48 bytes: more than a record holds
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto file = (*w)->load_file(ref->record());
        REQUIRE(file.has_value());
        for (int i = 0; i < streams; ++i) {
            add_attribute(file->base, resident(AttrType::data, stream_value(i), stream_name(i)));
        }
        REQUIRE((*w)->store_file(*file).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    auto read_all = [&](int count) {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        auto base = (*vol)->read_record(ref->record());
        REQUIRE(base.has_value());
        const auto* al = base->record.find(AttrType::attribute_list);
        REQUIRE(al != nullptr);
        CHECK_FALSE(al->resident);
        for (int i = 0; i < count; ++i) {
            auto v = (*vol)->read_attribute(base->record, AttrType::data, stream_name(i));
            REQUIRE(v.has_value());
            CHECK(*v == stream_value(i));
        }
    };
    read_all(streams);
    auto first = check_volume(*dev);
    REQUIRE(first.has_value());
    CHECK(problems(*first) == 0);

    // The damage: one more stream in an extension record, which the list does not name.
    u64 ext = 0;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto file = (*w)->load_file(ref->record());
        REQUIRE(file.has_value());
        REQUIRE_FALSE(file->extensions.empty());
        ext = file->extensions.back().number;
    }
    auto rec = load_record(*dev, ext);
    auto extra = resident(AttrType::data, stream_value(streams), stream_name(streams));
    extra.value.resize(16);
    add_attribute(rec, extra);
    write_as_is(*dev, rec);
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    CHECK(before->count(Code::attr_not_listed) == 1);

    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    CHECK_FALSE(r->data_loss.any());
    read_all(streams);
    auto after = check_volume(*dev);
    REQUIRE(after.has_value());
    CHECK(problems(*after) == 0);
}

TEST_CASE("an index whose allocation is in two records is rebuilt", "[hardening]") {
    auto dev = volume(4096, 16ULL << 20, 300);
    auto ref = test::find_path(*dev, "/many");
    REQUIRE(ref.has_value());
    auto count_entries = [&] {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        auto dir = (*vol)->read_record(ref->record());
        REQUIRE(dir.has_value());
        const auto walk = walk_index(**vol, dir->record, u"$I30");
        CHECK(walk.structure_ok);
        return walk.entries.size();
    };
    const auto entries = count_entries();
    REQUIRE(entries >= 300);
    split_attribute(*dev, ref->record(), AttrType::index_allocation, u"$I30");
    auto split = check_volume(*dev);
    REQUIRE(split.has_value());
    CHECK(problems(*split) == 0);
    REQUIRE(test::corrupt(*dev, "torn-index-block").has_value());
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    CHECK(before->count(Code::index_block_invalid) > 0);

    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    CHECK_FALSE(r->data_loss.any());
    for (int i : {0, 1, 150, 299}) {
        CHECK(test::find_path(*dev, std::format("/many/file-{:04}.txt", i)).has_value());
    }
    CHECK(count_entries() == entries);
    CHECK(std::ranges::any_of(r->actions, [](const std::string& a) { return a.starts_with("Rebuilt index $I30"); }));
}

TEST_CASE("an index rebuild takes new clusters when the old runs do not fit in a record", "[hardening]") {
    auto dev = volume();
    constexpr u64 reparse = 26;
    IndexRootHeader h;
    h.collation = Collation::ntofs_ulongs;
    h.block_size = 4096;
    h.clusters_per_block = 1;
    // 12000 entries of 32 bytes need about 100 index blocks.
    std::vector<IndexEntry> entries;
    for (u64 i = 0; i < 12000; ++i) {
        IndexEntry e;
        e.key = Bytes(12);
        put<u32>(e.key, 0, 0x8000'0017);
        put<u64>(e.key, 4, FileRef(100'000 + i, 1).raw);
        entries.push_back(std::move(e));
    }
    auto runs_of_r = [&] {
        auto rec = load_record(*dev, reparse);
        const auto* ia = rec.find(AttrType::index_allocation, u"$R");
        REQUIRE(ia != nullptr);
        return ia->runs;
    };
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        REQUIRE((*w)->rebuild_index(reparse, u"$R", h, entries).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    const u64 blocks = runlist_clusters(runs_of_r());
    REQUIRE(blocks >= 90);
    {
        // Give the index one run for each block: the runs take more than a quarter of a record.
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto spare = (*w)->allocate_clusters(2 * blocks);
        REQUIRE(spare.has_value());
        std::vector<i64> clusters;
        for (const auto& r : *spare) {
            for (u64 c = 0; c < r.length; ++c) {
                clusters.push_back(r.lcn + static_cast<i64>(c));
            }
        }
        auto rec = (*w)->load(reparse);
        REQUIRE(rec.has_value());
        auto* ia = rec->find(AttrType::index_allocation, u"$R");
        RunList one_each;
        for (u64 b = 0; b < blocks; ++b) {
            one_each.push_back(Run{b, clusters[2 * b], 1});
        }
        ia->runs = one_each;
        REQUIRE((*w)->store(*rec).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    REQUIRE(runs_of_r().size() == blocks);
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        REQUIRE((*w)->rebuild_index(reparse, u"$R", h, entries).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    // New clusters: a few runs, not one for each block.
    CHECK(runs_of_r().size() < 8);
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(reparse);
    REQUIRE(rec.has_value());
    const auto walk = walk_index(**vol, rec->record, u"$R");
    CHECK(walk.structure_ok);
    CHECK(walk.complete);
    CHECK(walk.entries.size() == entries.size());
}

TEST_CASE("an $R index larger than its record is rebuilt in index blocks", "[hardening]") {
    auto dev = volume(4096, 16ULL << 20, 300);
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        for (int i = 0; i < 300; ++i) {
            auto ref = test::find_path(*dev, std::format("/many/file-{:04}.txt", i));
            REQUIRE(ref.has_value());
            auto rec = (*w)->load(ref->record());
            REQUIRE(rec.has_value());
            Bytes value(8);
            put<u32>(value, 0, 0x8000'0017);
            add_attribute(*rec, resident(AttrType::reparse_point, value));
            REQUIRE((*w)->store(*rec).has_value());
        }
        REQUIRE((*w)->flush().has_value());
    }
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    CHECK(before->count(Code::extend_index_entry_missing) == 300);

    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    CHECK_FALSE(r->data_loss.any());
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(26);
    REQUIRE(rec.has_value());
    CHECK(rec->record.find(AttrType::index_allocation, u"$R") != nullptr);
    const auto walk = walk_index(**vol, rec->record, u"$R");
    CHECK(walk.structure_ok);
    CHECK(walk.blocks > 0);
    CHECK(walk.entries.size() == 300);
}

TEST_CASE("a directory whose index blocks in an extension record are dropped keeps a valid index when the "
          "rebuild is skipped",
          "[hardening]") {
    // As the Y4 test, with the blocks in an extension record: the root in the base record must
    // not point to the dropped blocks.
    auto dev = volume();
    auto many = test::find_path(*dev, "/many");
    REQUIRE(many.has_value());
    const u64 ext = move_to_extension(*dev, many->record(), AttrType::index_allocation, u"$I30");
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(ext);
        REQUIRE(rec.has_value());
        auto* alloc = rec->find(AttrType::index_allocation, u"$I30");
        REQUIRE(alloc != nullptr);
        alloc->runs.front().lcn = static_cast<i64>((*w)->volume().cluster_count() + 10);
        REQUIRE((*w)->store(*rec).has_value());
        // No free cluster for the new index blocks, so the rebuild in the pass is skipped.
        for (u64 c = 0; c < (*w)->volume().cluster_count(); ++c) {
            (*w)->set_cluster_bits(c, 1, true);
        }
        REQUIRE((*w)->flush().has_value());
    }
    RepairOptions opts;
    opts.max_passes = 1;
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, opts);
    REQUIRE(r.has_value());
    for (const auto& a : r->actions) {
        UNSCOPED_INFO(a);
    }
    CHECK(std::ranges::any_of(r->actions, [](const std::string& a) { return a.starts_with("Emptied index $I30"); }));
    auto vol = Volume::open(ov);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(many->record());
    REQUIRE(rec.has_value());
    CHECK((*vol)->attribute(rec->record, AttrType::index_allocation, u"$I30").has_value() == false);
    auto walk = walk_index(**vol, rec->record, u"$I30");
    CHECK(walk.structure_ok);
    CHECK(walk.complete);
    CHECK(walk.findings.empty());
}

TEST_CASE("a repair that grows $MFT does not shrink a $MFT bitmap that is longer than the records need",
          "[hardening]") {
    // Windows makes the $MFT bitmap longer than the records need (4104 bytes for 768 records).
    // grow_mft cut it to the length that the records need, and Windows chkdsk then reported that
    // the $MFT bitmap is incorrect.
    auto dev = volume();
    u64 len = 0;
    u64 records = 0;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto mft = (*w)->load(sysfile::mft);
        REQUIRE(mft.has_value());
        auto* bitmap = mft->find(AttrType::bitmap);
        REQUIRE(bitmap != nullptr);
        REQUIRE_FALSE(bitmap->resident);
        REQUIRE(bitmap->allocated_size > bitmap->data_size + 64);
        // Zero the bytes that the longer bitmap adds, as Windows does.
        const u64 cs = (*w)->volume().cluster_size();
        for (const auto& r : bitmap->runs) {
            REQUIRE(dev->write(static_cast<u64>(r.lcn) * cs + (r.vcn == 0 ? bitmap->data_size : 0),
                               Bytes(r.length * cs - (r.vcn == 0 ? bitmap->data_size : 0), std::byte{0}))
                        .has_value());
        }
        records = mft->find(AttrType::data)->data_size / (*w)->volume().record_size();
        len = bitmap->allocated_size;
        bitmap->data_size = bitmap->initialized_size = len;
        REQUIRE((*w)->store(*mft).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    REQUIRE(check_volume(*dev)->findings.empty());
    REQUIRE(test::corrupt(*dev, "parent-gone-mft-full").has_value());
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    CHECK(r->clean);
    auto vol = Volume::open(ov);
    REQUIRE(vol.has_value());
    auto mft = (*vol)->read_record(sysfile::mft);
    REQUIRE(mft.has_value());
    const auto* data = mft->record.find(AttrType::data);
    const auto* bitmap = mft->record.find(AttrType::bitmap);
    REQUIRE(data != nullptr);
    REQUIRE(bitmap != nullptr);
    // The repair grew $MFT, and the bitmap kept its length.
    CHECK(data->data_size / (*vol)->record_size() > records);
    CHECK(bitmap->data_size == len);
    CHECK(check_volume(ov)->findings.empty());
}

TEST_CASE("a name clash moves only the name that clashed, not a hard link in another directory", "[hardening]") {
    // Review AC1: the clash step moved every name of the file to found.000, so a hard link in
    // another directory, which had nothing wrong with it, was gone from that directory.
    auto dev = volume();
    auto a = test::find_path(*dev, "/many/file-0030.txt");
    auto b = test::find_path(*dev, "/many/file-0034.txt");
    REQUIRE(a.has_value());
    REQUIRE(b.has_value());
    // Give file a a second name in the root directory.
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto rec = (*w)->load(a->record());
        REQUIRE(rec.has_value());
        const auto* old = rec->find(AttrType::file_name);
        REQUIRE(old != nullptr);
        auto fn = FileNameAttr::parse(old->value);
        REQUIRE(fn.has_value());
        fn->parent = FileRef(sysfile::root, sysfile::root);
        fn->name = u"link-0030.txt";
        fn->name_space = FileNameSpace::posix;
        add_attribute(*rec, resident(AttrType::file_name, fn->serialize()));
        rec->link_count = static_cast<u16>(rec->link_count + 1);
        REQUIRE((*w)->store(*rec).has_value());
        auto root = (*w)->load(sysfile::root);
        REQUIRE(root.has_value());
        std::vector<IndexEntry> entries = walk_index((*w)->volume(), *root, u"$I30").entries;
        entries.push_back(make_file_name_entry(FileRef(a->record(), rec->sequence), fn->serialize()));
        const Collator coll(Collation::file_name, &(*w)->upcase());
        std::ranges::sort(entries, [&](const auto& x, const auto& y) { return coll.compare(x.key, y.key) < 0; });
        IndexRootHeader h;
        h.block_size = (*w)->volume().boot().index_block_size;
        h.clusters_per_block = 1;
        REQUIRE((*w)->rebuild_index(sysfile::root, u"$I30", h, entries).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    {
        auto r = check_volume(*dev);
        REQUIRE(r.has_value());
        for (const auto& f : r->findings) {
            UNSCOPED_INFO(f.message);
        }
        REQUIRE(r->findings.empty());
        REQUIRE(test::find_path(*dev, "/link-0030.txt").has_value());
    }
    // The same flip as in the test "a file whose name a flip makes the same as another name in its
    // directory goes to found.000": the name of a in /many becomes file-0034.txt.
    auto rec = load_record(*dev, a->record());
    for (auto& attr : rec.attrs) {
        if (attr.type != AttrType::file_name) {
            continue;
        }
        auto fn = FileNameAttr::parse(attr.value);
        REQUIRE(fn.has_value());
        if (fn->name == u"file-0030.txt") {
            fn->name = u"file-0034.txt";
            attr.value = fn->serialize();
        }
    }
    write_as_is(*dev, rec);
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    for (const auto& act : r->actions) {
        UNSCOPED_INFO(act);
    }
    CHECK(r->clean);
    CHECK(r->after.findings.empty());
    auto kept = test::find_path(ov, "/many/file-0034.txt");
    auto moved = test::find_path(ov, "/found.000/file-0034.txt");
    auto link = test::find_path(ov, "/link-0030.txt");
    REQUIRE(kept.has_value());
    REQUIRE(moved.has_value());
    REQUIRE(link.has_value());
    CHECK(kept->record() == b->record());
    CHECK(moved->record() == a->record());
    CHECK(link->record() == a->record());
}

TEST_CASE("store_file gives a new attribute list new clusters when another file shares the old ones", "[hardening]") {
    // Review AC2: store_file used the old clusters of a non-resident $ATTRIBUTE_LIST again when they
    // were large enough. When a flipped runlist points the list into the data of another file (a
    // cross-link), the new list was written over that data.
    auto dev = volume();
    auto ref = test::find_path(*dev, "/docs/notes.txt");
    auto big = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(ref.has_value());
    REQUIRE(big.has_value());
    // Give the file so many streams that its list is too large to be resident.
    std::vector<u64> extensions;
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto file = (*w)->load_file(ref->record());
        REQUIRE(file.has_value());
        for (int i = 0; i < 40; ++i) {
            Attribute a = resident(AttrType::data, Bytes(16, std::byte{1}), from_utf8(std::format("s{:02}", i)));
            a.instance = file->base.next_instance++;
            file->base.attrs.push_back(std::move(a));
        }
        REQUIRE((*w)->store_file(*file).has_value());
        REQUIRE((*w)->flush().has_value());
        for (const auto& e : file->extensions) {
            extensions.push_back(e.number);
        }
    }
    REQUIRE_FALSE(extensions.empty());
    auto base = load_record(*dev, ref->record());
    auto* list = base.find(AttrType::attribute_list);
    REQUIRE(list != nullptr);
    REQUIRE_FALSE(list->resident);
    const u64 need = runlist_clusters(list->runs);
    // Point the list at the first clusters of big.bin, as a flipped runlist would.
    auto big_rec = load_record(*dev, big->record());
    const auto* data = big_rec.find(AttrType::data);
    REQUIRE(data != nullptr);
    REQUIRE_FALSE(data->runs.empty());
    const Run first = data->runs.front();
    REQUIRE(first.length >= need);
    list->runs = {Run{0, first.lcn, need}};
    write_as_is(*dev, base);
    u32 cs = 0;
    Bytes before;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        cs = (*vol)->cluster_size();
        before.resize(need * cs);
        REQUIRE(dev->read(static_cast<u64>(first.lcn) * cs, before).has_value());
    }
    {
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        (*w)->keep_runs_of({ref->record()});
        auto file = (*w)->load_file(ref->record(), extensions);
        REQUIRE(file.has_value());
        REQUIRE((*w)->store_file(*file).has_value());
        // The clusters stay in use for big.bin.
        CHECK((*w)->cluster_bit(static_cast<u64>(first.lcn)));
        REQUIRE((*w)->flush().has_value());
    }
    Bytes after(need * cs);
    REQUIRE(dev->read(static_cast<u64>(first.lcn) * cs, after).has_value());
    CHECK(after == before);
    auto stored = load_record(*dev, ref->record());
    const auto* new_list = stored.find(AttrType::attribute_list);
    REQUIRE(new_list != nullptr);
    REQUIRE_FALSE(new_list->resident);
    CHECK(new_list->runs.front().lcn != first.lcn);
}

TEST_CASE("store_file does not move an attribute out of a system record", "[hardening]") {
    // Review AC3: store_file moved the largest attribute out of any record that was too full, also
    // out of $MFT, where the place of the new extension record then depends on the moved runs.
    const u64 n = GENERATE(sysfile::mft, sysfile::secure, sysfile::first_user - 1);
    auto dev = volume();
    auto w = VolumeWriter::open(*dev);
    REQUIRE(w.has_value());
    auto file = (*w)->load_file(n);
    if (!file || !file->base.in_use()) {
        SKIP("record " << n << " is not in use");
    }
    const u64 changes = (*w)->changes();
    Attribute pad = resident(AttrType::data, Bytes((*w)->volume().record_size() / 2, std::byte{1}), u"pad");
    pad.instance = file->base.next_instance++;
    file->base.attrs.push_back(pad);
    Attribute more = pad;
    more.name = u"pad2";
    more.instance = file->base.next_instance++;
    file->base.attrs.push_back(more);
    auto s = (*w)->store_file(*file);
    REQUIRE_FALSE(s.has_value());
    CHECK(s.error().code == Errc::unsupported);
    CHECK((*w)->changes() == changes);
}

TEST_CASE("a piece that overlaps another piece is found and not put in the rebuilt attribute list", "[hardening]") {
    // Review AC6: the rebuild dropped a piece only when the type, name and lowest VCN were all the
    // same as those of another piece. An old unlisted piece for VCNs that listed pieces hold was
    // listed too, and the file could then read those VCNs through it. The checker did not see
    // listed pieces that overlap either.
    const bool listed = GENERATE(false, true);
    auto dev = volume();
    auto ref = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(ref.has_value());
    Bytes original;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        auto rec = (*vol)->read_record(ref->record());
        REQUIRE(rec.has_value());
        auto data = (*vol)->read_attribute(rec->record, AttrType::data, u"");
        REQUIRE(data.has_value());
        original = std::move(*data);
    }
    const u64 ext = move_to_extension(*dev, ref->record(), AttrType::data);
    u64 length = 0;
    {
        // Split $DATA in the extension record into two listed pieces: the base record gets the tail.
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto file = (*w)->load_file(ref->record());
        REQUIRE(file.has_value());
        REQUIRE(file->extensions.size() == 1);
        auto& e = file->extensions.front();
        auto* d = e.find(AttrType::data);
        REQUIRE(d != nullptr);
        REQUIRE(d->runs.size() == 1);
        const Run all = d->runs.front();
        length = all.length;
        const u64 k = 4;
        REQUIRE(all.length > k + 2);
        Attribute tail = *d;
        tail.lowest_vcn = k;
        tail.highest_vcn = all.length - 1;
        tail.runs = {Run{k, all.lcn + static_cast<i64>(k), all.length - k}};
        tail.allocated_size = tail.data_size = tail.initialized_size = 0;
        d->runs = {Run{0, all.lcn, k}};
        d->highest_vcn = k - 1;
        tail.instance = file->base.next_instance++;
        file->base.attrs.push_back(tail);
        REQUIRE((*w)->store_file(*file).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    {
        // An old piece for VCN 2 to the end, in clusters of its own that hold other bytes. Unless
        // listed, the list does not name it.
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto e = (*w)->load(ext);
        REQUIRE(e.has_value());
        const auto* head = e->find(AttrType::data);
        REQUIRE(head != nullptr);
        auto fresh = (*w)->allocate_clusters(length - 2);
        REQUIRE(fresh.has_value());
        REQUIRE(fresh->size() == 1);
        const u64 cs = (*w)->volume().cluster_size();
        REQUIRE((*w)->write_stream(*fresh, 0, Bytes((length - 2) * cs, std::byte{0xEE})).has_value());
        Attribute old = *head;
        old.lowest_vcn = 2;
        old.highest_vcn = length - 1;
        old.runs = {Run{2, fresh->front().lcn, length - 2}};
        if (listed) {
            // store_file lists every attribute of the records.
            auto file = (*w)->load_file(ref->record());
            REQUIRE(file.has_value());
            REQUIRE(file->extensions.size() == 1);
            old.instance = file->extensions.front().next_instance++;
            file->extensions.front().attrs.push_back(old);
            REQUIRE((*w)->store_file(*file).has_value());
        } else {
            old.instance = e->next_instance++;
            e->attrs.push_back(old);
            auto raw = serialize_record(*e, static_cast<u32>((*w)->volume().record_size()));
            REQUIRE(raw.has_value());
            REQUIRE((*w)->write_raw_record(ext, *raw).has_value());
        }
        REQUIRE((*w)->flush().has_value());
    }
    auto before = check_volume(*dev);
    REQUIRE(before.has_value());
    for (const auto& f : before->findings) {
        UNSCOPED_INFO("before: " << f.message);
    }
    if (listed) {
        CHECK(std::ranges::count_if(before->findings, [](const Finding& f) {
                  return f.code == Code::attr_list_entry_dangling && f.message.contains("overlap");
              }) == 1);
    } else {
        CHECK(before->count(Code::attr_not_listed) == 1);
    }
    auto r = repair_volume(*dev, {});
    REQUIRE(r.has_value());
    for (const auto& a : r->actions) {
        UNSCOPED_INFO(a);
    }
    for (const auto& f : r->after.findings) {
        UNSCOPED_INFO("after: " << f.message);
    }
    CHECK(r->clean);
    CHECK(std::ranges::any_of(
        r->actions, [](const std::string& a) { return a.contains("another piece of the attribute holds VCNs 2 to"); }));
    auto vol = Volume::open(*dev);
    REQUIRE(vol.has_value());
    auto rec = (*vol)->read_record(ref->record());
    REQUIRE(rec.has_value());
    auto data = (*vol)->read_attribute(rec->record, AttrType::data, u"");
    REQUIRE(data.has_value());
    CHECK(*data == original);
}

namespace {
// The records that the $MFT bitmap of the writer marks in use.
std::vector<u64> records_in_use(VolumeWriter& w) {
    std::vector<u64> used;
    for (u64 n = 0; n < w.volume().mft_record_count(); ++n) {
        if (w.mft_bit(n)) {
            used.push_back(n);
        }
    }
    return used;
}
} // namespace

TEST_CASE("a store_file that fails gives back the records it took", "[hardening]") {
    // Review AC7: store_file took new extension records, and freed empty ones, before it knew that
    // all the attributes fit. A failure after that left the records taken, and the repair stopped.
    auto dev = volume();
    auto ref = test::find_path(*dev, "/docs/notes.txt");
    REQUIRE(ref.has_value());
    auto w = VolumeWriter::open(*dev);
    REQUIRE(w.has_value());
    const u32 rs = static_cast<u32>((*w)->volume().record_size());
    auto file = (*w)->load_file(ref->record());
    REQUIRE(file.has_value());
    // The first extension record is too full: one of its attributes moves to a new record. The
    // second one holds an attribute that no record can hold, so the store fails after that move.
    for (u32 size : {rs * 3 / 5, rs + 64}) {
        auto er = (*w)->allocate_record();
        REQUIRE(er.has_value());
        MftRecord e;
        e.number = er->record();
        e.sequence = er->sequence();
        e.flags = record_flags::in_use;
        e.base = file->base.ref();
        for (int k = 0; k < (size < rs ? 2 : 1); ++k) {
            Attribute a = resident(AttrType::data, Bytes(size, std::byte{1}), from_utf8(std::format("p{}", k)));
            a.instance = e.next_instance++;
            e.attrs.push_back(std::move(a));
        }
        file->extensions.push_back(std::move(e));
    }
    const auto used_before = records_in_use(**w);
    const u64 changes = (*w)->changes();
    auto s = (*w)->store_file(*file);
    REQUIRE_FALSE(s.has_value());
    CHECK((*w)->changes() == changes);
    CHECK(records_in_use(**w) == used_before);
}

TEST_CASE("a rebuild of an index in a listed file that does not fit writes nothing", "[hardening]") {
    // Review AC7: with an $ATTRIBUTE_LIST, rebuild_index wrote the index blocks before store_file
    // found that the records do not fit. Here the old index root is in an extension record, the
    // base record of the root directory is full, and the new root goes in the base record:
    // store_file does not move the attributes of a system record.
    auto dev = volume();
    const u64 ext = move_to_extension(*dev, sysfile::root, AttrType::index_root, u"$I30");
    {
        // The $FILE_NAME goes to the extension record too, so the file keeps a list after the rebuild.
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto file = (*w)->load_file(sysfile::root);
        REQUIRE(file.has_value());
        REQUIRE(file->extensions.size() == 1);
        REQUIRE(file->extensions.front().number == ext);
        auto it = std::ranges::find(file->base.attrs, AttrType::file_name, &Attribute::type);
        REQUIRE(it != file->base.attrs.end());
        Attribute fn = std::move(*it);
        file->base.attrs.erase(it);
        fn.instance = file->extensions.front().next_instance++;
        file->extensions.front().attrs.push_back(std::move(fn));
        REQUIRE((*w)->store_file(*file).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    {
        // Fill the base record of the root directory.
        auto rec = load_record(*dev, sysfile::root);
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        const u32 rs = static_cast<u32>((*w)->volume().record_size());
        rec.attrs.push_back(resident(AttrType::data, {}, u"pad"));
        rec.attrs.back().instance = rec.next_instance++;
        for (u32 size = rs; size > 0; size -= 8) {
            rec.attrs.back().value.assign(size, std::byte{1});
            if (serialize_record(rec, rs).has_value()) {
                break;
            }
        }
        REQUIRE_FALSE(rec.attrs.back().value.empty());
        write_as_is(*dev, rec);
    }
    auto w = VolumeWriter::open(*dev);
    REQUIRE(w.has_value());
    auto many = test::find_path(*dev, "/many");
    REQUIRE(many.has_value());
    auto dir = (*w)->load(many->record());
    REQUIRE(dir.has_value());
    const auto entries = walk_index((*w)->volume(), *dir, u"$I30").entries;
    REQUIRE(entries.size() > 30);
    IndexRootHeader h;
    h.block_size = (*w)->volume().boot().index_block_size;
    h.clusters_per_block = 1;
    const auto used_before = records_in_use(**w);
    const u64 changes = (*w)->changes();
    auto s = (*w)->rebuild_index(sysfile::root, u"$I30", h, entries);
    REQUIRE_FALSE(s.has_value());
    CHECK((*w)->changes() == changes);
    CHECK(records_in_use(**w) == used_before);
}

TEST_CASE("a later piece gets the sparse flag in the store that can move an attribute into its record", "[hardening]") {
    // Review AC8: rewrite_record loaded the records of the later pieces before store_record, and
    // stored those copies after it. When store_file moved an attribute into one of those records,
    // the old copy went over it, and the attribute was gone.
    auto dev = volume();
    auto ref = test::find_path(*dev, "/docs/big.bin");
    REQUIRE(ref.has_value());
    const u64 ext = move_to_extension(*dev, ref->record(), AttrType::data);
    const u64 k = 4;
    {
        // The base record gets the first piece (VCN 0 to k - 1), the extension record keeps the rest.
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        auto file = (*w)->load_file(ref->record());
        REQUIRE(file.has_value());
        REQUIRE(file->extensions.size() == 1);
        auto* d = file->extensions.front().find(AttrType::data);
        REQUIRE(d != nullptr);
        REQUIRE(d->runs.size() == 1);
        const Run all = d->runs.front();
        REQUIRE(all.length > k);
        Attribute head = *d;
        head.highest_vcn = k - 1;
        head.runs = {Run{0, all.lcn, k}};
        head.instance = file->base.next_instance++;
        d->lowest_vcn = k;
        d->runs = {Run{k, all.lcn + static_cast<i64>(k), all.length - k}};
        d->allocated_size = d->data_size = d->initialized_size = 0;
        file->base.attrs.push_back(head);
        // A second extension record with many small streams: the list is then too large to be
        // resident, so the store cannot make space by making it non-resident.
        auto er = (*w)->allocate_record();
        REQUIRE(er.has_value());
        MftRecord streams;
        streams.number = er->record();
        streams.sequence = er->sequence();
        streams.flags = record_flags::in_use;
        streams.base = file->base.ref();
        for (int i = 0; i < 20; ++i) {
            Attribute a = resident(AttrType::data, Bytes(8, std::byte{2}), from_utf8(std::format("s{:02}", i)));
            a.instance = streams.next_instance++;
            streams.attrs.push_back(std::move(a));
        }
        file->extensions.push_back(std::move(streams));
        REQUIRE((*w)->store_file(*file).has_value());
        REQUIRE((*w)->flush().has_value());
    }
    {
        // The run of the first piece points outside the volume, so the repair makes it a sparse
        // range. The sparse flag adds 8 bytes to its header, and the base record is full.
        auto w = VolumeWriter::open(*dev);
        REQUIRE(w.has_value());
        const u64 clusters = (*w)->volume().cluster_count();
        const u32 rs = static_cast<u32>((*w)->volume().record_size());
        auto rec = load_record(*dev, ref->record());
        auto* d = rec.find(AttrType::data);
        REQUIRE(d != nullptr);
        REQUIRE(d->lowest_vcn == 0);
        d->runs = {Run{0, static_cast<i64>(clusters + 100), k}};
        rec.attrs.push_back(resident(AttrType::data, {}, u"pad"));
        rec.attrs.back().instance = rec.next_instance++;
        REQUIRE_FALSE(rec.find(AttrType::attribute_list)->resident);
        // The largest pad with which the damaged record fits and the repaired one does not.
        bool found = false;
        for (u32 size = rs; size > 200 && !found; size -= 8) {
            rec.attrs.back().value.assign(size, std::byte{1});
            MftRecord repaired = rec;
            auto* rd = repaired.find(AttrType::data);
            rd->runs = {Run{0, -1, k}};
            rd->flags |= attr_flags::sparse;
            found = serialize_record(rec, rs).has_value() && !serialize_record(repaired, rs).has_value();
        }
        REQUIRE(found);
        std::ranges::stable_sort(rec.attrs, [](const Attribute& a, const Attribute& b) {
            return a.type != b.type ? a.type < b.type : a.name < b.name;
        });
        write_as_is(*dev, rec);
    }
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    for (const auto& a : r->actions) {
        UNSCOPED_INFO(a);
    }
    for (const auto& f : r->after.findings) {
        UNSCOPED_INFO("after: " << f.message);
    }
    CHECK(r->clean);
    auto w = VolumeWriter::open(ov);
    REQUIRE(w.has_value());
    auto file = (*w)->load_file(ref->record());
    REQUIRE(file.has_value());
    bool pad = file->base.find(AttrType::data, u"pad") != nullptr;
    bool sparse_tail = false;
    for (const auto& e : file->extensions) {
        pad = pad || e.find(AttrType::data, u"pad") != nullptr;
        for (const auto& a : e.attrs) {
            sparse_tail = sparse_tail || (a.type == AttrType::data && a.name.empty() && a.lowest_vcn == k &&
                                          (a.flags & attr_flags::sparse) != 0);
        }
    }
    CHECK(pad);
    CHECK(sparse_tail);
    (void)ext;
}

TEST_CASE("a flipped allocated size in the header of a user record is corrected", "[hardening]") {
    // Review AC9: fix_record_headers runs on all records, not only on system records. A user
    // record with one flipped header field is put right, and the file keeps its data.
    auto dev = volume();
    auto ref = test::find_path(*dev, "/docs/notes.txt");
    REQUIRE(ref.has_value());
    u32 rs = 0;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        rs = (*vol)->record_size();
    }
    Bytes flipped(4);
    put<u32>(flipped, 0, rs ^ 0x10);
    poke_record(*dev, ref->record(), 0x1C, flipped);
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    for (const auto& a : r->actions) {
        UNSCOPED_INFO(a);
    }
    CHECK(std::ranges::contains(r->actions,
                                std::format("Corrected the allocated size in the header of file record segment {} "
                                            "({} to {}).",
                                            ref->record(), rs ^ 0x10, rs)));
    CHECK(r->clean);
    CHECK_FALSE(r->data_loss.any());
    auto after = test::find_path(ov, "/docs/notes.txt");
    REQUIRE(after.has_value());
    CHECK(after->record() == ref->record());
}

TEST_CASE("the repair of a user file leaves the system records as they are", "[hardening]") {
    // Review AC9: each test of the flipped-field fixes is positive. Here a repair that has work to
    // do in a user file must not change the records of $MFTMirr, $LogFile, $AttrDef, $Boot,
    // $BadClus, $Secure and $UpCase.
    auto dev = volume();
    auto ref = test::find_path(*dev, "/docs/notes.txt");
    REQUIRE(ref.has_value());
    const std::vector<u64> system{sysfile::mftmirr, sysfile::logfile, sysfile::attrdef, sysfile::boot,
                                  sysfile::badclus, sysfile::secure,  sysfile::upcase};
    auto records = [&](Device& d) {
        auto vol = Volume::open(d);
        REQUIRE(vol.has_value());
        std::vector<Bytes> out;
        for (u64 n : system) {
            auto raw = (*vol)->read_record_raw(n);
            REQUIRE(raw.has_value());
            out.push_back(std::move(*raw));
        }
        return out;
    };
    const auto before = records(*dev);
    // A flipped link count in the user file: the repair rewrites that record.
    auto rec = load_record(*dev, ref->record());
    rec.link_count = static_cast<u16>(rec.link_count + 4);
    write_as_is(*dev, rec);
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    for (const auto& a : r->actions) {
        UNSCOPED_INFO(a);
    }
    REQUIRE_FALSE(r->actions.empty());
    CHECK(r->clean);
    CHECK(records(ov) == before);
}

TEST_CASE("two flipped fields in $AttrDef are both corrected", "[hardening]") {
    // Review AC9: each candidate of fix_record_headers changes one field. With the compression unit
    // and the initialized size of the $DATA of $AttrDef flipped, the first round corrected only the
    // compression unit (the check of the record does not read the table), and the repair ended
    // with $AttrDef still invalid. The fixes now run again after the check that follows a fix.
    auto dev = volume();
    u32 rs = 0;
    Bytes raw;
    {
        auto vol = Volume::open(*dev);
        REQUIRE(vol.has_value());
        rs = (*vol)->record_size();
        auto off = (*vol)->record_offset(sysfile::attrdef);
        REQUIRE(off.has_value());
        raw.resize(rs);
        REQUIRE(dev->read(*off, raw).has_value());
    }
    u64 at = get<u16>(raw, 0x14);
    u64 data = 0;
    while (at + 8 <= rs && get<u32>(raw, at) != 0xFFFF'FFFF) {
        if (get<u32>(raw, at) == static_cast<u32>(AttrType::data)) {
            data = at;
            break;
        }
        at += get<u32>(raw, at + 4);
    }
    REQUIRE(data != 0);
    REQUIRE(static_cast<u8>(raw[data + 8]) == 1); // non-resident
    const u64 size = get<u64>(raw, data + 0x38);
    poke_record(*dev, sysfile::attrdef, data + 0x22, Bytes{std::byte{0x80}}); // the compression unit
    Bytes init(8);
    put<u64>(init, 0, 0x200);
    poke_record(*dev, sysfile::attrdef, data + 0x38, init); // the initialized size
    OverlayDevice ov(*dev);
    auto r = repair_volume(ov, {});
    REQUIRE(r.has_value());
    for (const auto& a : r->actions) {
        UNSCOPED_INFO(a);
    }
    CHECK(std::ranges::contains(
        r->actions,
        std::string("Corrected the compression unit of an attribute of file record segment 4 (128 to 0).")));
    CHECK(std::ranges::contains(
        r->actions, std::format("Corrected the initialized size of the $DATA of $AttrDef (512 to {}).", size)));
    CHECK(r->clean);
    CHECK(r->after.findings.empty());
}
