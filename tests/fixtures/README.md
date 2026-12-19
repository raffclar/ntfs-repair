# NTFS image fixtures

These files are small, real NTFS volumes.

Our the tests check them, repair them and compare the result with what `manifest.json` says.

## What is in this folder

| Path | Content |
| --- | --- |
| `manifest.json` | Every base image and damaged case, with its SHA-256 and the expected result |
| `bases/*.img.zst` | Whole volumes, compressed with zstd |
| `cases/*.xor.zst` | Damaged volumes, stored as the XOR of the damaged image and its base, compressed |

A base image is 6 to 32 MiB of volume, but about 10 KB as a file. Two things make it small:
most of a new volume is zeros, and the compressor uses the default `$UpCase` table as a
dictionary (every NTFS volume holds a 128 KiB `$UpCase` table that LZ compression does badly).
A damaged case changes a few sectors, so its XOR delta is almost all zeros and packs to about
300 bytes.

## Where do the bases come from

| Base | Origin |
| --- | --- |
| `fmt-*-tree` | The test formatter in `src/core/format.cpp`, in four geometries, then the test tree |
| `mkntfs-*-tree` | `mkntfs` from ntfs-3g, then the test tree (the `$MFT` grows from 27 records) |

The test tree has: a directory with about 300 files (a multi-level index), a 200 KiB file, a
hard link, an alternate data stream, a long name with a DOS short name, a Unicode name, a sparse
file, a directory eight levels deep and an empty directory.

To add volumes made by Windows, format a small VHD in Windows, copy the volume out with
`ntfs-fixture from-vhd`, and add it with `ntfs-fixture add-base`.

## How do I see a fixture

```sh
ntfs-fixture list tests/fixtures
ntfs-fixture materialize tests/fixtures fmt-4k-tree--ntfs3-damage /tmp/bad.img
ntfs-chkdsk check /tmp/bad.img
ntfs-fixture to-vhd /tmp/bad.img /tmp/bad.vhd     # for Windows: Mount-DiskImage, then chkdsk
```

`ntfs-fixture` is built with the tests, in `build/<preset>/tests/`.

## How do I make them again

```sh
build/gcc-debug/tests/ntfs-fixture regenerate tests/fixtures
scripts/make-mkntfs-fixtures.sh build/gcc-debug/tests/ntfs-fixture   # needs mkntfs
```

`regenerate` rebuilds the formatter bases and every damaged case, and keeps bases from other
tools. The kinds of damage are in `tests/support/support.cpp` (`corruption_kinds`), and the
expected result of each kind is in `tests/support/expectations.hpp`. Run
`ntfs-fixture kinds` for the list.

When you change the formatter or the damage code, run `regenerate` and commit the new files.
The SHA-256 values in the manifest make sure that a test never uses a fixture that changed by
accident.
