# ntfs-repair

A cross-platform Windows and Linux tool for checking and repairing NTFS volumes.

It mirrors `chkdsk` and `chkdsk /f`, and does three additional things for extra safety:

- It never writes to the volume before it checks the repaired volume in memory. It refuses a repair that leaves any problem worse, or that deletes data, unless you allow it. A repair that fixes some problems, leaves others and makes nothing worse is written, and returns exit code 3. This is extra safety against a bad repair.
- It writes an undo file before it change bytes, so if everything goes horribly wrong you can put the volume back the way it was (assuming you haven't remounted with writes enabled).
- It reports the damage patterns it's seeing and has some extra handling for Linux NTFS driver issues.

> [!WARNING]
> This is version 0.1! Ideally you should make a copy of a volume before you repair it.

Quick example:
```text
ntfs-repair check /dev/sdb1
ntfs-repair repair --dry-run /dev/sdb1 
ntfs-repair repair /dev/sdb1
```

## Contents

- [Install](#install)
- [Usage](#usage)
- [Exit codes](#exit-codes)
- [How does it work](#how-does-it-work)
- [Development](#development)
- [Licence](#licence)

## Install

The Linux binary needs glibc 2.38 or later (for example Debian 13, Ubuntu 24.04 or Fedora 39). On
an older system, build from source.

Download the archive for your system from the [releases page](https://github.com/raffclar/ntfs-repair/releases). Every release is built and signed on GitHub.
To check that a file came from this repository's release workflow:

```sh
gh attestation verify ntfs-repair-0.1.0-linux-x64.tar.gz --repo raffclar/ntfs-repair \
  --signer-workflow raffclar/ntfs-repair/.github/workflows/release.yml --source-ref refs/heads/main
```

Without `--signer-workflow` and `--source-ref`, the command also accepts a file that another
workflow or branch of the repository attested.

## Usage

```text
ntfs-repair check   <target>    Check a volume; never writes (like chkdsk)
ntfs-repair repair  <target>    Repair a volume (like chkdsk /f)
ntfs-repair undo    <target> --undo-file <file>
ntfs-repair info    <target>    Show the boot sector and $MFT geometry
ntfs-repair partitions <disk>   List the partitions of a disk or a disk image
```

The target must be an image file, a Linux block device (`/dev/sdb1`) or a Windows volume (`\\.\E:`).
For a whole-disk image or device, select the volume with `--partition N` or `--offset BYTES`.
Logical partitions in an MBR extended partition have the numbers 5 and up, as on Linux.

Quick example on Linux:
```sh
# Check an unmounted partition.
sudo ntfs-repair check /dev/sdb1

# Show what a repair would do before actually doing the repair
sudo ntfs-repair repair --dry-run /dev/sdb1

# Repair the damage. You must confirm, or give --yes. It will also create an undo file which goes to the current directory. Make sure you keep that undo file
sudo ntfs-repair repair --undo-file sdb1.undo /dev/sdb1

# You can put back the bytes that the repair changed using the undo file
sudo ntfs-repair undo --undo-file sdb1.undo /dev/sdb1

# Machine-readable output for scripts.
ntfs-repair check --json volume.img > report.json
```

On Windows, you will need to run as an administrator. Use a prompt like so: `ntfs-repair check \\.\E:`.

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
| 3 | Problems remain: the check found errors, or a repair could not fix all of them, or the volume could not be checked. A repair that the tool refuses (see [Bad repair defenses](docs/repair-defenses.md)) and a `--report` file that cannot be written also return 3. A dry run returns 3 when it finds errors. |
| 64 | The command line is not correct, or a repair or undo needs `--yes` because no terminal can ask for the required confirmation. |

## How does it work

- [docs/checks.md](docs/checks.md): what each stage checks, and what a repair changes
- [docs/repair-defenses.md](docs/repair-defenses.md): how the tool keeps a repair from damaging a volume

## Development

- [docs/building.md](docs/building.md): how to build from source
- [docs/testing.md](docs/testing.md): the tests
- [docs/releases.md](docs/releases.md): commit types, versions and how to make a release

## Licence

ntfs-repair is under the [MIT licence](LICENSE).

The dependencies have their own permissive licences: CLI11 (BSD-3-Clause), nlohmann-json (MIT).
The tests use Catch2 (BSL-1.0) and zstd (BSD-3-Clause).
