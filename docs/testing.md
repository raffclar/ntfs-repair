# Testing

## What do the tests cover

| Layer | Tests |
| --- | --- |
| Byte helpers, UTF-16, CRC-32, upcase collation | `tests/unit/test_bytes.cpp` |
| Runlists (mapping pairs) | `test_runlist.cpp`: decode, malformed input, random round trips |
| Update sequence arrays (fixups) | `test_fixup.cpp`: round trip, torn sectors, bad headers |
| Boot sector | `test_boot.cpp` |
| File records and attributes | `test_record.cpp`: every record of a volume parses and serializes to the same bytes |
| Index B-trees | `test_index.cpp`: 0 to 6000 entries build into balanced trees that walk back in order |
| Devices, overlay | `test_device.cpp` |
| Undo journal | `test_journal.cpp`: undo restores every byte|
| Whole volumes | `test_volume.cpp`: seven geometries check clean, empty and filled. `$MFT` growth |
| Damage and repair | `test_corruption.cpp`: every kind of damage that `ntfs-fixture kinds` lists, can repair, and is checked by a second checker run |
| Image fixtures | `test_fixtures.cpp`: every base and case in `tests/fixtures/manifest.json` |
| Robustness | `test_robustness.cpp`: A check to make sure random damage never crashes and a repair does not cause damage |
| Fuzz regressions | `fuzz/regressions/*`, Checks for input issues with various volume types and situations |
| Command line | `tests/cli/cli_test.cmake`: Tests for the CLI; exit codes, dry run, repair, undo |

Tests tagged `[slow]` have the CTest label `slow`. The Valgrind run leaves them out.

## Damage

`ntfs-fixture kinds` lists all the different types of damage.

They include:

* Linux ntfs3 driver damage ("Inode is not in use", missing directory records, a lost parent)
* Torn writes in records and index blocks
* Bitmap errors in both directions
* Boot sector and `$MFTMirr` damage
* Link counts, instance tags, unsorted indexes, unknown security IDs
* An empty `$SII`
* Cross-linked clusters
* Unclean `$LogFile`
* Runlists outside the volume

## Fuzzing

The `fuzz` preset builds four libFuzzer targets with Clang:

| Target | Input |
| --- | --- |
| `fuzz_record` | One MFT record (1 KiB and 4 KiB) |
| `fuzz_index` | An index root value and an index block |
| `fuzz_runlist` | Mapping pairs; a decoded runlist must encode and decode to the same runs|
| `fuzz_parsers` | The first byte selects the parser: the boot sector, the partition table, `$LogFile`, the security descriptors and `$SDS`, the attribute list, `$UpCase` |
| `fuzz_volume` | Patches to a filled volume, then a check and a repair. A repair is checked to ensure it is actually repair |

```sh
cmake --preset fuzz -DCMAKE_CXX_COMPILER=clang++ && cmake --build --preset fuzz
build/fuzz/tests/ntfs-fixture fuzz-seeds corpus
build/fuzz/fuzz/fuzz_volume -max_total_time=600 -jobs=8 -workers=8 corpus/fuzz_volume
```

libFuzzer writes each input that fails to the current folder (`crash-*`, `leak-*`, `timeout-*`). Copy it into `fuzz/regressions/<target>/` and give it a name that states what it found. Then each build replays it (`ctest -L fuzz`).

## Oracles

As this extremely data-sensitive, Oracles are used to check this tool.

They are two independent NTFS repair tools in our CI:

- **ntfs-3g** (`scripts/ntfs3g-interop.sh`): `ntfsfix -n`, `ntfsls -R` and `ntfsinfo` must accept
  every base image and every damaged case after our repair.
- **The Windows chkdsk** (`scripts/windows/chkdsk-oracle.ps1`): each image goes into a VHD.
  - After our repair, read-only `chkdsk` and `chkdsk /f` on a writable copy must find no problem.
  - On each damaged case, read-only `chkdsk` must give the exit code in
    `scripts/windows/chkdsk-expected.json`. When you add a kind of damage, add its exit code there.
    For the kinds in `fix_damaged`, the logs also have `chkdsk /f` on a writable copy of the damaged
    case. Do not mount other damaged cases writable: the mount itself can stop or repair the volume.
  - The script formats two volumes with Windows and fills them (8.3 names on and off, hard links,
    streams, compressed and sparse files, reparse points, files with an `$ATTRIBUTE_LIST`, a USN
    journal, quotas, ACLs and EFS). Windows `chkdsk`, `ntfs-repair check` on the VHD and
    `ntfs-repair check` on the mounted volume (`\\.\X:`) must all find no problem on them. Each
    fill step must work (`fill_may_fail` in `chkdsk-expected.json` lists the exceptions), and
    `ntfs-fixture attr-lists` must show an `$ATTRIBUTE_LIST` on the file with many names, the file
    with many streams and the fragmented file (a sparse file with more than 100 runs).
  - The 4 KiB volume also gets the test tree, made by Windows. The script applies each kind of
    damage to it (`ntfs-fixture corrupt`). Windows `chkdsk` must give the exit code in
    `chkdsk-expected.json`, `check` and `repair` must give the exit codes of the same damage on
    `fmt-4k-tree`, and after our repair Windows `chkdsk` must find no problem when that case is clean
    after the repair. One kind needs the layout of our formatter and is skipped; `windows_skip` in
    `chkdsk-expected.json` lists it. Any other skip fails the job, and so does a listed kind that applies.
    A kind in `windows_may_skip` depends on where Windows put the records: it can apply or not, and
    when it applies, it must pass.

## Mount check

`scripts/mount-check.sh <build dir>` runs in the CI interop job. It needs root (sudo), so run it
only on a CI runner or a test machine. It puts a test volume in an MBR disk image, attaches the image
to a loop device and mounts the partition. A repair of the partition, the loop device and the image
file must stop with "is mounted". With `kpartx` installed, it does the same for a device-mapper
device on the loop device. After the unmount, the repair must start.

## Valgrind

To ensure this tool can run stable for long periods, valgrind is used to check for memory allocation bugs.

`scripts/valgrind-memcheck.sh build/valgrind` runs on:

* Unit tests (without `[slow]`)
* Fuzz regressions
* Command line under memcheck

Any valgrind failures will fail the CI.
