# ntfs-chkdsk

A cross-platform Windows and Linux tool for checking and repairing NTFS volumes.

It mirrors `chkdsk` and `chkdsk /f`, and does three additional things for extra safety:

- It never writes to the volume before it checks the repaired volume in memory. It refuses a repair that leaves any problem worse, or that deletes data, unless you allow it. A repair that fixes some problems, leaves others and makes nothing worse is written, and returns exit code 3. This is extra safety against a bad repair.
- It writes an undo file before it change bytes, so if everything goes horribly wrong you can put the volume back the way it was (assuming you haven't remounted with writes enabled).
- It reports the damage patterns it's seeing and has some extra handling for Linux NTFS driver issues.

> [!WARNING]
> This is version 0.1! Ideally you should make a copy of a volume before you repair it.

Quick example:
```text
ntfs-chkdsk check /dev/sdb1
ntfs-chkdsk repair --dry-run /dev/sdb1 
ntfs-chkdsk repair /dev/sdb1
```

## Contents

- [Install](#install)
- [Usage](#usage)
- [Exit codes](#exit-codes)
- [What does it check](#what-does-it-check)
- [Bad repair defenses](#bad-repair-defenses)
- [Build from source](#build-from-source)
- [Tests](#tests)
- [Releases and versions](#releases-and-versions)
- [Licence](#licence)

## Install

The Linux binary needs glibc 2.38 or later (for example Debian 13, Ubuntu 24.04 or Fedora 39). On
an older system, build from source.

Download the archive for your system from the [releases page](https://github.com/raffclar/ntfs-chkdsk/releases). Every release is built and signed on GitHub.
To check that a file came from this repository's release workflow:

```sh
gh attestation verify ntfs-chkdsk-0.1.0-linux-x64.tar.gz --repo raffclar/ntfs-chkdsk \
  --signer-workflow raffclar/ntfs-chkdsk/.github/workflows/release.yml --source-ref refs/heads/main
```

Without `--signer-workflow` and `--source-ref`, the command also accepts a file that another
workflow or branch of the repository attested.

## Usage

```text
ntfs-chkdsk check   <target>    Check a volume; never writes (like chkdsk)
ntfs-chkdsk repair  <target>    Repair a volume (like chkdsk /f)
ntfs-chkdsk undo    <target> --undo-file <file>
ntfs-chkdsk info    <target>    Show the boot sector and $MFT geometry
ntfs-chkdsk partitions <disk>   List the partitions of a disk or a disk image
```

The target must be an image file, a Linux block device (`/dev/sdb1`) or a Windows volume (`\\.\E:`).
For a whole-disk image or device, select the volume with `--partition N` or `--offset BYTES`.
Logical partitions in an MBR extended partition have the numbers 5 and up, as on Linux.

Quick example on Linux:
```sh
# Check an unmounted partition.
sudo ntfs-chkdsk check /dev/sdb1

# Show what a repair would do before actually doing the repair
sudo ntfs-chkdsk repair --dry-run /dev/sdb1

# Repair the damage. You must confirm, or give --yes. It will also create an undo file which goes to the current directory. Make sure you keep that undo file
sudo ntfs-chkdsk repair --undo-file sdb1.undo /dev/sdb1

# You can put back the bytes that the repair changed using the undo file
sudo ntfs-chkdsk undo --undo-file sdb1.undo /dev/sdb1

# Machine-readable output for scripts.
ntfs-chkdsk check --json volume.img > report.json
```

On Windows, you will need to run as an administrator. Use a prompt like so: `ntfs-chkdsk check \\.\E:`.

> [!WARNING]
> A repair will lock and dismount the volume first. If Windows cannot lock it, the repair will terminate.

Other options: 

* `-v` shows informational findings and their codes
* `-j N` sets the worker threads
* `--scan-clusters` reads every cluster to find bad sectors (like `chkdsk /r`, but it only reports them)
* `--report FILE` also writes the JSON report to a file

### Options that need extreme care

- `--discard-log`: when `$LogFile` holds transactions that Windows did not apply, a repair
  stops. Windows applies them when it mounts the volume, so mount it in Windows once if you can.
  This option throws the transactions away, which is also what the `ntfsfix` does as well but be extremely 
  careful if you believe there are valuable uncommitted changes.
  Only the Windows system volume has `hiberfil.sys`. On a data volume of a Windows that used Fast
  Startup or hibernation, the transactions in the log are the only sign that Windows still uses the
  volume. Do not use this option on such a volume: start Windows and shut it down fully first.
- `--not-hibernated` (repair): repair when the check cannot tell if Windows is hibernated,
  because the root index cannot be read in full and a record that cannot be read can be
  `hiberfil.sys`. Use it only when you know that the volume is not the system volume of a Windows
  that can hibernate. When the check finds `hiberfil.sys` (a record with that name, or a corrupt record
  that a root entry with that name and its sequence number points to), the repair stops also with
  this option: the volume is a system volume. Start Windows and
  shut it down fully first, or delete `hiberfil.sys` in Windows with `powercfg /h off`.
- `--force` (repair): write the repair even if the check after the repair finds a problem that the
  volume did not have before, more of a problem, or a worse one, or if that check cannot complete.
- `--allow-data-loss` (repair): write a repair that deletes data. Without it, the tool refuses a
  repair that frees file records, deletes attributes, removes the attributes after a corrupt one in
  a record, makes a file smaller than its recorded size, fills ranges with zeros, leaves a
  directory entry out of a rebuilt index (two entries with the same name), or gives a file the
  default security because its security descriptor is lost.
  The report lists what the repair deletes, so run `repair --dry-run` first and read it.
- `--reapply` (undo): apply an undo file that was applied already.
- `--no-lock` (repair, undo): write to an image file on a file system that cannot lock files (for
  example NFS without lockd). The tool then cannot see if another program uses the image.
- `--force` (undo): restore even when the volume changed after the repair, or when its serial number or
  size is not the one in the undo file; this will undoubtedly cause corrupted data
  if you have written to the same files that the undo changes.

## Exit codes

The codes are the same as the codes of
[Windows chkdsk](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/chkdsk).

| Code | Meaning |
| --- | --- |
| 0 | No problems were found. |
| 1 | Problems were found and fixed. |
| 2 | Only cleanup was necessary (for example free space marked as in use), or the cleanup was done. |
| 3 | Problems remain: the check found errors, or a repair could not fix all of them, or the volume could not be checked. A repair that the tool refuses (see [Bad repair defenses](#bad-repair-defenses)) and a `--report` file that cannot be written also return 3. A dry run returns 3 when it finds errors. |
| 64 | The command line is not correct, or a repair or undo needs `--yes` because no terminal can ask for the required confirmation. |

## What does it check

The stages follow the stages of Windows chkdsk.

| Stage | Checks |
| --- | --- |
| 0. Boot sector and system files | Primary and backup boot sectors, `$MFTMirr`, `$Volume` (dirty flag, version), `$LogFile` (clean or not), `$AttrDef`, `$UpCase` |
| 1. File records | Update sequence (torn writes), record headers, attribute headers, instance tags, runlists, sizes, `$ATTRIBUTE_LIST` and extension records, the `$MFT` bitmap |
| 2. Names and indexes | Every `$I30` B-tree (order, depth, down pointers, the `$BITMAP` of index blocks), every index entry against the record that it points to, records that no directory lists, link counts, directories that the root cannot reach, `$Extend` view indexes |
| 3. Security | `$Secure`: the `$SDS` stream and its mirror copy, the `$SII` and `$SDH` indexes, security ids that are not in `$Secure` |
| 4. Clusters | Cross-linked clusters, `$Bitmap` against the clusters that files use, `$BadClus` |
| 5. Surface scan | Optional (`--scan-clusters`): reads every cluster |

A repair rebuilds directory indexes from the file records, frees records that are damaged beyond
repair, recovers files that no directory lists into `found.000` (as chkdsk does), corrects link
counts, instance tags, security ids, both bitmaps, `$MFTMirr` and the boot sectors, and rebuilds
`$SII` and `$SDH`. It gives each file that shares cross-linked clusters its own copy of the data.

## Bad repair defenses

1. The tool will ensure the volume is unmounted. On Linux it refuses a mounted volume (it
   reads `/proc/self/mountinfo`, loop devices and partitions included) and opens block devices with `O_EXCL`.
   On Windows it locks and dismounts the volume ([FSCTL_LOCK_VOLUME](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_lock_volume)).
   For an image file on Linux, it takes an `fcntl` lock and a `flock` lock, and refuses when another
   program holds one. On Windows, it opens an image file without write sharing, so Windows refuses
   the repair while another program has the file open for a write. Windows has no mount check for an
   image file, so make sure that no program (for example a virtual machine) uses it.
2. It checks the volume.
3. It repairs a copy-on-write overlay in memory, and checks the overlay again after each pass
   (at most four passes, and it stops when a pass makes no progress).
4. It writes nothing if the repaired overlay has a problem that the volume did not have, more of
   a problem, or a worse one, or if the check of the overlay cannot complete (`--force` overrides this). It writes nothing if the repair deletes
   data (`--allow-data-loss` overrides this).
5. It writes the undo file (the old bytes of every range that will change, with CRC-32
   checksums) and flushes it to disk. Only then does it write to the volume.
6. `undo` restores the old bytes only when every range still holds the bytes that the repair
   wrote, so it cannot damage a volume that changed after the repair. A range that a crash left
   half written is also accepted: each 512-byte block must hold the old bytes or the new bytes.
   `undo` also checks that the volume serial number is the one in the undo file.

## Build from source

You need CMake 3.28 or later, Ninja, [vcpkg](https://github.com/microsoft/vcpkg), and a C++26 compiler: GCC 14 or Clang 23 (both tested),
or a current MSVC (Visual Studio 2022 or later; CI builds with the compiler of the `windows-2025` runner).

```sh
export VCPKG_ROOT=~/vcpkg              # a clone of microsoft/vcpkg
cmake --preset gcc-release             # Linux; on Windows use msvc-release
cmake --build --preset gcc-release
ctest --preset gcc-release
```

```sh
git ls-files -z -- '*.cpp' '*.hpp' | xargs -0 clang-format -i
```

## Tests

[docs/testing.md](docs/testing.md) has the details.

## Releases and versions

The project uses [semantic versioning](https://semver.org). All releases are built on GitHub for signing by GitHub.

Each commit subject starts with a type. The types of the commits after the last release give the
next version:

| Type | Use it for | Next release |
|---|---|---|
| `bug: ` | A correction | Increments PATCH |
| `feat: ` | A new function or a change in behaviour | Increments MINOR |
| `misc: ` | Tests, CI, documents and formatting | No change |
| `bug!: `, `feat!: ` | A change that is not compatible with the previous release | Increments MAJOR |

CI fails a push or a pull request with a commit (or a pull request title) that has no type. Give
a revert the type of the change that it makes (for example `bug: Revert "..."`). The title check
and the commit check of a pull request use the script and the skip file of the base branch, so a
pull request cannot change them. A pull request that changes the rules (for example adds a type)
is checked with the old rules: merge the new rules first, then use them in a later pull request. In a squash merge, the
merge dialog can still change the commit title after the check passed: keep the type there, because
only the check on main finds that mistake. If a commit with no type gets onto main, add 12 or more
characters of its SHA to `scripts/commit-types-skip.txt`, so that it does not block the next
release.
`scripts/commit-types.sh next` shows the next version.

### How to make a release

1. On main, set the next version in `CMakeLists.txt` and `vcpkg.json`, and add its section to
   `CHANGELOG.md`. Merge this change. A merge into main does not make a release.
2. When CI has passed on that commit, and it is still the tip of main, move the `release` branch
   to it: `git push origin main:release`.
3. The Release workflow checks that the commit is the tip of main and of `release`, that it passed
   CI, and that the commit types give the version in the files. Then it builds, attests, creates
   the tag `vX.Y.Z` and publishes the release. A merge into main before the workflow starts stops
   it: move `release` to the new tip. If the publish job fails after it created the tag or the
   draft release, re-run the failed jobs of that run; it uses the tag that points to the commit and
   the draft. The run keeps the build files for 7 days. After that, re-run all jobs of the run, so
   that it builds them again: the verify job accepts a tag that points to the commit when its
   release is not published, also when main moved after the commit. A release that is published
   already cannot change, and the job stops with an error. GitHub allows a re-run for about 30 days.
   After that, an admin deletes the draft release and the tag, and then moves `release` to the
   tip of main again.

The release steps always come from main: GitHub takes a `workflow_run` workflow from the default
branch. The rulesets in `.github/rulesets` let only an admin move `release` (fast-forward only)
and let only GitHub Actions and admins create `v*` tags. They also refuse a push that changes
`.github/workflows` or `.github/actions`, except by an admin, so the workflows change only on
main. Import them in the repository settings (Rules, Rulesets, Import a ruleset).

The repository settings must also have:

- An environment `release`, with "Deployment branches and tags" set to the branch `main` only
  (a `workflow_run` job runs on the default branch), and a required reviewer if releases need an
  approval. Without the environment, GitHub makes one with no protection.
- Immutable releases turned on (Settings, General, Releases), so that a published release and its
  files cannot change.

`workflows.json` is a push ruleset. GitHub may offer push rulesets only for some repositories (for
example private or internal ones). Without it, a person who can push a branch can run a changed
workflow on that branch, but not the release workflow, which always comes from main.

## Licence

ntfs-chkdsk is under the [MIT licence](LICENSE).

The dependencies have their own permissive licences: CLI11 (BSD-3-Clause), nlohmann-json (MIT).
The tests use Catch2 (BSL-1.0) and zstd (BSD-3-Clause).
