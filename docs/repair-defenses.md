# Bad repair defenses

1. The tool will ensure the volume is unmounted. On Linux it refuses a mounted volume (it
   reads `/proc/self/mountinfo`, loop devices and partitions included) and opens block devices with `O_EXCL`.
   On Windows it locks and dismounts the volume ([FSCTL_LOCK_VOLUME](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_lock_volume)).
   For an image file on Linux, it takes an `fcntl` lock and a `flock` lock, and refuses when another
   program holds one. On Windows, it opens an image file without write sharing, so Windows refuses
   the repair while another program has the file open for a write. Windows has no mount check for an
   image file, so make sure that no program (for example a virtual machine) uses it.
2. It checks the volume.
3. It repairs a copy-on-write overlay in memory, and checks the overlay again after each pass
   (at most four passes, and it stops when a pass makes no progress). After each store of a
   record, the repair reads its model of that file again from the disk, as the checker makes it.
   The debug and sanitizer builds also compare that model with the disk after each step, and stop
   the repair on a difference, so that the tests find a model that does not match the disk.
4. It writes nothing if the repaired overlay has a problem that the volume did not have, more of
   a problem, or a worse one, or if the check of the overlay cannot complete (`--force` overrides this). It writes nothing if the repair deletes
   data (`--allow-data-loss` overrides this).
5. It writes the undo file (the old bytes of every range that will change, with CRC-32
   checksums) and flushes it to disk. Only then does it write to the volume.
6. `undo` restores the old bytes only when every range still holds the bytes that the repair
   wrote, so it cannot damage a volume that changed after the repair. A range that a crash left
   half written is also accepted: each 512-byte block must hold the old bytes or the new bytes.
   `undo` also checks that the volume serial number is the one in the undo file.
