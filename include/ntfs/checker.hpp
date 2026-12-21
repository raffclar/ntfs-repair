// SPDX-License-Identifier: MIT
// Copyright (c) 2026 raffclar
#pragma once

#include "ntfs/attrs.hpp"
#include "ntfs/findings.hpp"
#include "ntfs/index.hpp"
#include "ntfs/logfile.hpp"
#include "ntfs/volume.hpp"

#include <functional>
#include <map>
#include <set>

namespace ntfs {

struct CheckOptions {
    unsigned threads = 0; // 0: one thread for each hardware thread
    bool surface_scan = false;
    std::size_t max_findings_per_code = 2000;
    std::function<void(Stage, u64 done, u64 total)> progress;
};

struct NameLink {
    FileRef parent;
    FileNameSpace name_space = FileNameSpace::win32_and_dos;
    std::u16string name;
    Bytes value; // the raw $FILE_NAME value (the index key)
    u64 in_record = 0;
};

enum class ExtentKind : u8 { data, index, system, logfile, bad };

struct Extent {
    u64 lcn = 0;
    u64 length = 0;
    ExtentKind kind = ExtentKind::data;
};

// unreadable: the $MFT bitmap marks the record used, but a read error stops the check from reading
// it. Its contents are not known, so the repair keeps it, its directory entries and its bitmap bit.
enum class RecordState : u8 { unused, in_use, corrupt, unreadable };

struct FileInfo {
    RecordState state = RecordState::unused;
    u16 flags = 0;
    u16 sequence = 0;
    u16 link_count = 0;
    FileRef base;
    bool has_std_info = false;
    bool has_i30_root = false;
    bool has_attr_list = false;
    bool attrs_complete = true;
    bool has_reparse = false;
    bool has_object_id = false;
    bool has_bad_attrs = false;     // attributes that the repair must remove
    bool zeros_marked_used = false; // the record reads as zeros, but the $MFT bitmap marks it in use
    u32 security_id = 0;
    u32 file_attributes = 0;
    u64 data_size = 0;
    std::vector<NameLink> names;
    std::vector<Extent> extents;
    std::vector<u64> extensions;

    [[nodiscard]] bool usable() const noexcept { return state == RecordState::in_use; }
    [[nodiscard]] bool is_base() const noexcept { return base.raw == 0; }
    [[nodiscard]] bool is_directory() const noexcept { return (flags & record_flags::directory) != 0; }
};

struct CheckStats {
    u64 total_clusters = 0;
    u64 cluster_size = 0;
    u64 free_clusters_bitmap = 0;
    u64 free_clusters_computed = 0;
    u64 records_total = 0;
    u64 records_in_use = 0;
    u64 files = 0;
    u64 directories = 0;
    u64 index_entries = 0;
    u64 file_clusters = 0;
    u64 index_clusters = 0;
    u64 system_clusters = 0;
    u64 logfile_clusters = 0;
    u64 bad_clusters = 0;
    u64 security_descriptors = 0;
    double seconds = 0;
};

// The data about the volume that the repair needs.
struct VolumeModel {
    std::vector<FileInfo> files;
    std::vector<u64> computed_bitmap; // one bit for each cluster, from the runs of all usable records
    std::set<u64> dirs_to_rebuild;
    std::set<u64> records_to_rewrite;    // a rewrite fixes their header or attribute problems
    std::set<u64> records_to_free;       // corrupt user records, and extension records without a base record
    std::set<u64> orphans_to_lost_found; // records without a valid parent directory
    std::set<u64> records_cross_linked;  // user records whose clusters another record uses too
    // Records with a name in a namespace that Windows does not accept (see correct_namespace()).
    std::set<u64> names_bad_namespace;
    // Base records whose $ATTRIBUTE_LIST does not agree with the attributes of the file. The repair
    // makes the list again from the attributes that the records hold.
    std::set<u64> attr_lists_to_rebuild;
    // The $R index of $Reparse does not agree with the files that have a reparse point.
    bool reparse_index_wrong = false;
    bool mft_bitmap_wrong = false;
    bool cluster_bitmap_wrong = false;
    bool mftmirr_wrong = false;
    bool boot_backup_wrong = false;
    bool boot_primary_wrong = false;
    bool security_indexes_wrong = false;
    // A corrupt record, or a record that did not parse to its end, can own clusters that the
    // checker cannot see. Then the bitmap repair only adds bits and never removes them.
    bool cluster_owners_unknown = false;
    bool hibernated = false; // hiberfil.sys says that Windows is hibernated (Fast Startup), or it cannot be read
    bool hibernation_proven = false; // hiberfil.sys starts with "hibr"; hibernated is not a guess
    // A file named hiberfil.sys is in the root (also when it cannot be read). The volume is then the
    // system volume of a Windows that can hibernate, and the state is not only a guess.
    bool hiberfil_found = false;
    // For each directory, its index entries that point to an unreadable record. A rebuild of the
    // index keeps them.
    std::map<u64, std::vector<IndexEntry>> entries_to_keep;
    // The names that a user can find: for each index entry that names a file, a hash of
    // (directory, name, record) and the record, sorted. The file can also be a record that cannot be read, that is
    // corrupt, or that reads as zeros while the $MFT bitmap marks it in use. A DOS name is not in the list: it is a
    // second name of a Win32 name. A repair compares this list before and after it writes.
    std::vector<std::pair<u64, u64>> names; // (hash, record)
    // The records of zeros that the $MFT bitmap marks in use and that an index entry names, also an
    // entry in a block that no node points to. Such a record held a file. A record of zeros that
    // no entry names is a leak, unless names_complete is false.
    std::set<u64> zero_records_named;
    // False when the check cannot know all names: an index that cannot be read in full, a record
    // that is corrupt or cannot be read, or a bad run of $MFT.
    bool names_complete = true;
    // For a security id that $SDS holds more than once, the offset of the entry to use (the one
    // that $SII gives, or else the first). A rebuild of $SII and $SDH uses only that entry.
    std::map<u32, u64> security_entry_offsets;
    std::set<u64> records_bad_security_id;
    std::set<u32> security_ids;
    u32 default_security_id = 0;
};

struct VolumeSummary {
    std::string label;
    u64 serial = 0;
    u8 major = 0;
    u8 minor = 0;
    u16 flags = 0;
    LogFileStatus log;
    BootSector boot;
};

struct CheckResult {
    std::vector<Finding> findings;
    std::map<Code, u64> suppressed; // the number of findings over the limit for each code
    CheckStats stats;
    VolumeSummary volume;
    VolumeModel model;
    bool completed = false;

    [[nodiscard]] Severity worst() const noexcept;
    [[nodiscard]] u64 count(Code c) const noexcept;
    [[nodiscard]] u64 count_at_least(Severity s) const noexcept;
};

[[nodiscard]] Result<CheckResult> check_volume(Device& dev, const CheckOptions& opts = {});

// The FileInfo that one parsed record gives: everything except the fields that need other records
// (extensions) or the $MFT bitmap (zeros_marked_used). The findings about the values of
// $STANDARD_INFORMATION and $FILE_NAME go to out when it is not null. The checker and the repair
// both use it, so that the repair's model of a record it wrote is the model the checker makes.
[[nodiscard]] FileInfo file_info_of(const RecordParse& parsed, u64 n, std::vector<Finding>* out);
// Adds what an extension record gives to the FileInfo of its base record: the names (moved out of
// ext), and the reparse point, object id, $I30 root and data size.
void merge_extension_info(FileInfo& base, FileInfo& ext);

struct IndexWalk {
    bool structure_ok = true;
    bool complete = true; // false when entries can be missing (a root or a block that cannot be read)
    IndexRootHeader header;
    std::vector<IndexEntry> entries; // in key order
    // The entries of blocks in use that no node points to, and that the walk did not find by name
    // and record. A driver can leave old entries in such a block, so they can be stale.
    std::vector<IndexEntry> stale;
    u64 blocks = 0;
    std::vector<Finding> findings;
};
[[nodiscard]] IndexWalk walk_index(Volume& vol, const MftRecord& rec, std::u16string_view name);

// The namespace that Windows accepts for a name of file f in the directory parent. A Win32 and DOS
// name must be a valid 8.3 name. A Win32 name needs a DOS name of the same file in the same
// directory. For a name that breaks a rule, gives the Win32 or the POSIX namespace. Else gives ns.
[[nodiscard]] FileNameSpace correct_namespace(const FileInfo& f, FileRef parent, FileNameSpace ns,
                                              std::u16string_view name);

} // namespace ntfs
