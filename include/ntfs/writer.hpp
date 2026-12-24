// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#pragma once

#include "ntfs/index.hpp"
#include "ntfs/volume.hpp"

#include <set>
#include <utility>

namespace ntfs {

struct NewFile {
    FileRef ref;
    Bytes file_name; // the $FILE_NAME value, which is the key in the parent index
};

struct NewFileSpec {
    FileRef parent;
    std::u16string name;
    FileNameSpace name_space = FileNameSpace::win32_and_dos;
    bool directory = false;
    u32 file_attributes = file_attr::archive;
    u32 security_id = 0;
    u64 timestamp = 0; // a FILETIME; 0 is the current time
    Bytes data;
    bool sparse = false; // $DATA is one sparse run of data.size() bytes
};

// The records of one file: the base record and its extension records.
struct FileRecords {
    MftRecord base;
    std::vector<MftRecord> extensions;
};

// Changes an NTFS volume. All writes go to the device of open(). The repair opens the writer on
// an OverlayDevice, so nothing goes to the disk too early. The two bitmaps stay in memory until
// flush().
class VolumeWriter {
public:
    static Result<std::unique_ptr<VolumeWriter>> open(Device& dev);

    [[nodiscard]] Volume& volume() noexcept { return *vol_; }
    // Counts the changes: the writes to the device, and the changes to the bitmaps that are still
    // in effect. When a step fails and this count did not change, the step changed nothing.
    [[nodiscard]] u64 changes() const noexcept { return device_writes_ + bitmap_changes_; }
    // The records written since the last call, and clears the list.
    [[nodiscard]] std::set<u64> take_written_records() { return std::exchange(written_records_, {}); }
    [[nodiscard]] const Upcase& upcase() const noexcept { return vol_->upcase(); }

    [[nodiscard]] Result<MftRecord> load(u64 number);
    Status store(const MftRecord& rec);
    Status write_raw_record(u64 number, ByteSpan raw);
    // Loads the base record and the extension records that its $ATTRIBUTE_LIST names, and also the
    // records in extra (for example extension records that point to the base record, but that the
    // list does not name). A record that is not in use, or that is not an extension of this base
    // record, is left out.
    [[nodiscard]] Result<FileRecords> load_file(u64 base, std::span<const u64> extra = {});
    // Writes all the records of a file. An attribute that does not fit in its record moves to an
    // extension record (a new one when no extension record has space). The $ATTRIBUTE_LIST is made
    // again from the attributes that the records hold, so it always agrees with them. A file whose
    // attributes are all in the base record, and that had no list, gets no list. An extension
    // record that holds no attribute is freed.
    Status store_file(FileRecords& file);
    Status free_record(u64 number);
    [[nodiscard]] Result<FileRef> allocate_record();
    // Adds at least add_records free records to the end of the $MFT. It stores record 0.
    Status grow_mft(u64 add_records);
    // How many times grow_mft added records. A caller that keeps a model of record 0 makes it
    // again when this changes.
    [[nodiscard]] u64 mft_grows() const noexcept { return mft_grows_; }

    [[nodiscard]] bool mft_bit(u64 number) const noexcept;
    void set_mft_bit(u64 number, bool used);
    [[nodiscard]] bool cluster_bit(u64 lcn) const noexcept;
    void set_cluster_bits(u64 lcn, u64 len, bool used);
    void replace_cluster_bitmap(const std::vector<u64>& words);
    // Sets the clusters that the writer must never use, for example clusters that the checker saw in use.
    void reserve_clusters(const std::vector<u64>& words) { reserved_ = words; }
    [[nodiscard]] Result<RunList> allocate_clusters(u64 count);
    // The state of the cluster bitmap before a step allocates clusters that it can give back.
    struct ClusterMark {
        u64 changes = 0;
        bool dirty = false;
        u64 hint = 0;
    };
    [[nodiscard]] ClusterMark cluster_mark() const noexcept {
        return {bitmap_changes_, cluster_bitmap_dirty_, next_cluster_hint_};
    }
    // Frees the clusters of runs, which allocate_clusters gave after mark, and sets the change
    // count back to mark. Use it only when nothing that the step wrote refers to these clusters.
    void release_clusters(const ClusterMark& mark, std::span<const Run> runs);
    // Sets the records whose clusters another record also uses. rebuild_index gives such a record
    // new clusters, and keeps its old clusters in use for the other record.
    void keep_runs_of(std::set<u64> records) { shared_records_ = std::move(records); }

    Status write_stream(std::span<const Run> runs, u64 offset, ByteSpan data);

    // Replaces the index name in record number with a new B-tree of the sorted entries.
    Status rebuild_index(u64 number, std::u16string_view name, const IndexRootHeader& header,
                         std::span<const IndexEntry> sorted);

    [[nodiscard]] Result<NewFile> create_file(const NewFileSpec& spec);

    Status flush();

private:
    explicit VolumeWriter(Device& dev) : dev_(dev) {}
    Status load_bitmaps();
    Status check_attribute_set(const MftRecord& rec);

    Device& dev_;
    std::unique_ptr<Volume> vol_;
    u64 device_writes_ = 0;
    u64 mft_grows_ = 0;
    std::set<u64> written_records_;
    u64 bitmap_changes_ = 0;
    Bytes mft_bitmap_;
    Bytes cluster_bitmap_;
    RunList mftmirr_runs_;
    u64 mirror_records_ = 0;
    std::vector<u64> reserved_;
    std::set<u64> shared_records_;
    u64 next_cluster_hint_ = 0;
    bool mft_bitmap_dirty_ = false;
    bool cluster_bitmap_dirty_ = false;
};

} // namespace ntfs
