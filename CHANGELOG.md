# Changelog

All notable changes to this project are in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[semantic versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `repair --allow-data-loss`. Without it, a repair is refused when it frees records, deletes
  attributes, removes the attributes after a corrupt one in a record, makes a file smaller than its
  recorded size, fills ranges with zeros, leaves a directory entry out of a rebuilt index, or gives
  a file the default security. The report lists this data loss.
- `undo` accepts a range that a crash left half written, and checks the volume serial number.
  The undo file format is now version 3 (with a CRC for each 512-byte block of the device, also when
  the volume does not start on a sector boundary). `undo` still reads versions 1 and 2.
- `check` reads `$BadClus`, and the surface scan skips the clusters that it lists.
- New checks: `attr_not_listed` (an attribute in an extension record that `$ATTRIBUTE_LIST` does
  not list), `directory_hard_link`, `file_name_case_duplicate` (info), and
  `extend_index_entry_missing` (a reparse point or object id that `$R` or `$O` does not list). The
  `$R` and `$O` entries are checked for the sequence number. The repair makes the attribute list
  and `$R` again (see below); it does not change `$O`.
- The repair can change files that have an `$ATTRIBUTE_LIST`. It loads all the records of such a
  file, moves an attribute that does not fit to an extension record, and writes a new list from the
  attributes that the records hold. With this:
  - `attr_not_listed`, `attr_list_entry_dangling` and `attr_list_invalid` are repaired: the list is
    made again, as chkdsk does. A list entry that gives the wrong first VCN for a piece is now also
    found (`attr_list_entry_dangling`).
  - An index of a file with an attribute list can be rebuilt, also when its index allocation is in
    several pieces.
  - The name of a recovered orphan can be in an extension record, and a full record gets a new
    extension record for the name.
  - A rewritten record of such a file keeps its list correct.
- The repair rebuilds the `$R` index of `$Reparse` from the files that have a reparse point
  (`index_entry_target_free`, `index_entry_sequence_mismatch`, `extend_index_entry_missing` and
  the structure problems of `$R`).
- A later piece of an attribute with compression flags but no compression unit (ntfs-3g leaves
  these) gets the flags and the unit of the first piece. Before, the repair gave it the unit 4
  without a message.
- `partitions` and `--partition` find logical partitions in an MBR extended partition (numbers 5
  and up).
- `check` reports a Windows volume that is hibernated or that Fast Startup shut down
  (`volume_hibernated`), and `repair` refuses it: Windows writes its cached data back over a repair.
- New checks `file_name_dos_invalid` (minor), a name in the Win32 and DOS namespace that is not a
  valid 8.3 name, and `file_name_dos_missing` (minor), a Win32 name without a DOS name in the same
  directory. Windows chkdsk reports both. The repair moves such a name to the POSIX namespace (or to
  the Win32 namespace when the file has a DOS name), as ntfs-3g does for a long name.

### Changed

- The data-loss count of `repair` compares the volume before and after the repair. A name that
  a user could find in a directory before the repair and cannot find after it, and whose file no
  other name leads to, is in `names_lost`. A record that held a file (also a corrupt record, a
  record that cannot be read, or a record of zeros that a name points to) and is free after the
  repair is in `records_lost`. Each record that the repair deletes is also in `records_lost` (also
  an extension record that no base record lists), even when the repair uses that record again. These replace `records_freed`, `entries_dropped` and `entries_of_zero_records`
  in the JSON report.
- A link count above the number of names on a file with an `$ATTRIBUTE_LIST` is the new cleanup
  finding `link_count_above_names`, not `link_count_mismatch`. Windows keeps such counts on its
  own system volumes, and its `chkdsk` does not correct them. `repair` still lowers the count.
- `repair` refuses before it writes when the volume uses the `$MFTMirr` copy of record 0, a run of
  `$MFT` is bad and record 0 has a resident `$MFT` bitmap. Before, it stopped in a pass.
- A DOS name pairs first with the Win32 name that it was made from, then in the order of the
  record.

- The JSON report gives `arg0` and `arg1` for each finding (for example the cross-linked cluster
  and its first owner), so that a script does not have to read the message.

- A repair is refused when it leaves a problem that the volume did not have, more of a problem,
  or a worse one. `--force` overrides this. A failed check after the write returns exit code 3.
- A `--report` file that cannot be written returns exit code 3.
- The expected link count of a file now includes its DOS name, as Windows writes it: a file with a
  Win32 name and a separate DOS name has link count 2. Before, `check` reported
  `link_count_mismatch` on most files of a Windows volume with 8.3 names on.
- Findings over the `--max-findings` limit are the same for each `-j` value.
- An unclean `$LogFile` is now an `info` finding, so `check` returns 0 for it. Windows with Fast
  Startup leaves the log unclean on a healthy volume. A repair still needs `--discard-log`.
- A repair never clears the dirty flag, so Windows still checks the volume at the next start.
- A repair that writes returns 1 also when the check found only `info` findings.
- `undo --reapply` applies an undo file again. `--force` no longer does this.
- The repair warns when the undo file is on tmpfs, and stops when the folder of the undo file cannot
  be flushed.

### Fixed

- `check` could run for hours on an index allocation with a very large data size (one flipped
  bit). The walk now stops at the end of the index bitmap.
- When `$Volume` was damaged, the undo file held the serial number 0, and `undo` refused it
  without `--force`. The serial number comes from the boot sector now.
- A repair that deleted an attribute after it filled a range of it with zeros counted both. Now
  only the deleted attribute counts.
- Many repair and check problems that a full review found: a fragmented `$MFT` with an
  attribute list, attributes in extension records, `$MFTMirr` restores, the choice of the boot
  sector and the `$LogFile` restart page, runs that are not in the volume, GPT tables, the mount
  check of partitions, `found.000` names, and index and attribute list updates.
- `found.000` was left out of the root index when the repair made it in a record that was a
  deleted extension record. The repair then refused to write.
- A rewrite of a system file record (records 0 to 23) for its instance tags no longer drops,
  cuts or changes its attributes. A system record with a corrupt attribute header is not
  rewritten.
- A directory on a cycle whose names are in extension records now moves to `found.000`. A DOS
  name in an extension record is dropped there, as Windows chkdsk drops it.
- A directory whose `$I30` index blocks are in an extension record and must be dropped gets an
  empty index root in its base record, in the same write, and then a rebuilt index.
- A repair that must grow `$MFT` stopped in the debug and sanitizer builds, because the repair
  did not make its model of `$MFT` again.
- `check` reports, and `repair` clears, a `$MFT` bitmap bit that marks one of the free reserved
  records 16 to 23 in use, also when the record is zeros, as Windows leaves them. Windows chkdsk reports it as "The master file table's (MFT) BITMAP
  attribute is incorrect".
- A record whose header gives the wrong allocated size (one flipped bit) and is good otherwise
  gets the right size back. Before, the record counted as corrupt: for `$Extend` the repair moved
  `$Quota`, `$ObjId` and `$Reparse` to `found.000`.
- A record whose base record reference is flipped, so that it looks like an extension record that
  its base does not list, is no longer deleted when it holds `$STANDARD_INFORMATION` (only a base
  record holds it). The repair clears the reference. Before, a flip in `$Secure` deleted it.
- A flipped compression unit in a non-resident attribute of a system record (seen in `$AttrDef`)
  is corrected. The repair does not rewrite a system record, so before it left the volume as it
  was.
- A flipped initialized size in the `$DATA` of `$AttrDef` is set back to the data size when the
  whole table then reads as valid. Before, the rest of the table read as zeros, and the repair
  wrote nothing.
- A flipped value length of a resident `$STANDARD_INFORMATION` is corrected: the value has one of
  two fixed lengths, and the attribute length gives which one. Before, a flip in `$Secure` left it
  with no `$STANDARD_INFORMATION`, and the repair wrote nothing.
- A flipped length of a resident attribute is set from its name and value when the record is then
  clean. Before, a flip in the `$FILE_NAME` of `$BadClus` broke the walk of its attributes, lost
  its `$Bad` stream, and the repair wrote nothing.
- When two files in a directory have the same name (a flipped bit in one name), the index rebuild
  keeps one entry, and the next pass now moves the other file to `found.000`. Before, the pass put
  it back in the directory, the rebuild dropped it again, and the repair left an orphan.
- The files in `$Extend` no longer move to `found.000` when the repair cannot use `$Extend`.
  Windows looks for them in `$Extend`. The repair log says so.
- The `$MFTMirr` repair copied a `$MFT` record of the records 1 to 3 over its clean mirror copy
  when the `$MFT` copy parsed but had a bad attribute value (a bit flip in the name of
  `$LogFile`). The root index then lost the name. When only the mirror copy is clean, the repair
  now restores the record from it, but only when both copies have the same LSN and sequence
  number. An older mirror copy no longer goes over a newer record.
- When a flipped name makes two files in a folder have the same name, only that name moves to
  `found.000`. Before, all the names of the file moved, also hard links in other folders. The file
  that the old index lists with the name now keeps it, not always the file with the lower record
  number.
- `store_file` gives a new non-resident `$ATTRIBUTE_LIST` new clusters when another file shares the
  old ones (a cross-link), and it does not move attributes out of a system record (records 0 to
  15). Before, it could write the list over the data of the other file, and move a `$DATA` piece of
  `$MFT` to an extension record.
- The `$R` rebuild makes a new index header (a view index, with the boot index block size). Before,
  it kept the old header, which was the header of a `$FILE_NAME` index when the old root was lost.
- The rebuilt attribute list leaves out a piece whose VCNs overlap those of a kept piece, and the
  check finds listed pieces that overlap. Before, both pieces were listed, and the file could read
  wrong data.
- `store_file` decides where every attribute goes before it writes, and a failure gives back the
  records and clusters that it took. An index rebuild in a file with an `$ATTRIBUTE_LIST` stores the
  records before it writes the index blocks. Before, such a failure left changes behind, and the
  whole repair stopped.
- A later piece of an attribute that becomes sparse gets the sparse flag in the same store as the
  first piece. Before, an old copy of its record was written after the store, and the repair
  stopped when the store had moved an attribute into that record.
- The fixes of flipped record fields run again after the check that follows a fix, so two flipped
  fields in `$AttrDef` are both corrected.
- A repair that grew `$MFT` cut the `$MFT` bitmap to the length that the records need. Windows
  makes it longer (4104 bytes for 768 records), and Windows chkdsk then reported the bitmap as
  incorrect. The bitmap now keeps its length.

## [0.1.0] - 2026-12-19

### Added

- `check`: a read-only check of NTFS 3.x volumes in six stages, like Windows chkdsk: boot
  sectors and system files, file records, names and indexes, security, clusters, and an optional
  surface scan. Exit codes are the same as the codes of chkdsk.
- `repair`: repairs on a copy-on-write overlay, checked again before anything is written, with
  an undo file that is flushed to disk before the first write. `--dry-run` shows the repair only.
- `undo`: restores the bytes that a repair changed, and refuses when the volume changed after
  the repair.
- `info` and `partitions`: volume geometry, and MBR and GPT partition lists.
- Text output in the style of chkdsk, and a JSON report (`--json`, `--report`).
- A diagnosis of known damage patterns, for example the damage of the Linux ntfs3 driver.
- Linux (block devices and images) and Windows (volumes and images) support.
- Tests: unit tests, volume tests in seven geometries, 23 kinds of injected damage, image
  fixtures from mkntfs and from a test formatter, fuzz targets, Valgrind and ntfs-3g checks.
- GitHub Actions: builds and tests on Linux and Windows, release archives with build
  provenance attestations.

[Unreleased]: https://github.com/raffclar/ntfs-repair/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/raffclar/ntfs-repair/releases/tag/v0.1.0
