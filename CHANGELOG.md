# Changelog

All notable changes to this project are in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[semantic versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/raffclar/ntfs-chkdsk/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/raffclar/ntfs-chkdsk/releases/tag/v0.1.0
