#!/usr/bin/env bash
# Checks that a repair refuses a volume that is mounted. The script puts an NTFS volume in an
# MBR disk image, attaches the image to a loop device with its partitions, and mounts the
# partition. Then a repair of the loop device, of the partition and of the image file must stop
# with "is mounted". After the unmount, the same repair must start. An image file with a loop
# device, and an image file that ntfs-3g mounts directly, must also stop the repair.
# It needs root (sudo) for losetup and mount. Use it only on a CI runner or a test machine.
# Usage: scripts/mount-check.sh <build dir>
set -euo pipefail
export PATH="$PATH:/usr/sbin:/sbin"

build=$(realpath "${1:?usage: mount-check.sh <build dir>}")
root=$(cd "$(dirname "$0")/.." && pwd)
chkdsk="$build/ntfs-chkdsk"
work=$(mktemp -d)
loop=""
mnt="$work/mnt"

# Each step runs even when one fails, so that the loop device is always detached.
cleanup() {
    set +e
    mountpoint -q "$mnt" && sudo umount "$mnt"
    [[ -n $loop ]] && sudo kpartx -d "$loop" >/dev/null 2>&1
    [[ -n $loop ]] && sudo losetup -d "$loop"
    rm -rf "$work"
}
trap cleanup EXIT

# The volume starts at 1 MiB, as a partition tool puts it.
"$build/tests/ntfs-fixture" materialize "$root/tests/fixtures" fmt-4k-tree "$work/vol.img"
vol_sectors=$(($(stat -c %s "$work/vol.img") / 512))
disk="$work/disk.img"
truncate -s $(((2048 + vol_sectors + 2048) * 512)) "$disk"
echo "start=2048, size=$vol_sectors, type=7" | sfdisk --quiet "$disk"
dd if="$work/vol.img" of="$disk" bs=512 seek=2048 conv=notrunc status=none

loop=$(sudo losetup --find --show --partscan "$disk")
part="${loop}p1"
for _ in $(seq 50); do [[ -b $part ]] && break; sleep 0.1; done
[[ -b $part ]] || { echo "FAIL  $part did not appear"; exit 1; }
mkdir "$mnt"
sudo mount -t ntfs-3g -o ro "$part" "$mnt"
before=$(sha256sum "$disk" | cut -d' ' -f1)

failures=0
# The repair must exit 3 and name the mount, so that the refusal is the mount check and not an
# open that failed for another reason (for example O_EXCL).
expect_refused() {
    expect_refused_with "is mounted at $mnt" "$@"
}
expect_refused_with() {
    local text=$1 what=$2
    shift 2
    local status=0
    sudo "$chkdsk" repair --yes --no-progress --undo-file "$work/u-$RANDOM.undo" "$@" >"$work/out" 2>&1 || status=$?
    if [[ $status == 3 ]] && grep -qF "$text" "$work/out"; then
        echo "ok    $what"
    else
        echo "FAIL  $what (exit $status)"
        cat "$work/out"
        failures=$((failures + 1))
    fi
}
expect_refused "the partition that is mounted" "$part"
expect_refused "the loop device whose partition is mounted" "$loop"
expect_refused "the loop device with --partition 1" --partition 1 "$loop"
expect_refused "the image file behind the loop device" "$disk"
expect_refused "the image file with --partition 1" --partition 1 "$disk"

after=$(sha256sum "$disk" | cut -d' ' -f1)
if [[ $before != "$after" ]]; then
    echo "FAIL  the image changed while it was mounted"
    failures=$((failures + 1))
fi

sudo umount "$mnt"

# A device-mapper device on the loop device (as kpartx, LVM or dm-crypt make) holds it. A mount
# of the mapper device must also stop a repair of the loop device and of the image file.
if command -v kpartx >/dev/null; then
    sudo kpartx -a "$loop"
    mapper="/dev/mapper/$(basename "$loop")p1"
    for _ in $(seq 50); do [[ -b $mapper ]] && break; sleep 0.1; done
    sudo mount -t ntfs-3g -o ro "$mapper" "$mnt"
    expect_refused "the loop device under a mounted device-mapper device" "$loop"
    expect_refused "the image file under a mounted device-mapper device" "$disk"
    sudo umount "$mnt"
    sudo kpartx -d "$loop"
else
    echo "skip  device-mapper (kpartx is not installed)"
fi

# A control: after the unmount, the mount check must let the repair start.
status=0
sudo "$chkdsk" repair --yes --no-progress --undo-file "$work/control.undo" "$part" >"$work/out" 2>&1 || status=$?
if grep -q "is mounted" "$work/out" || ((status > 2)); then
    echo "FAIL  the repair of the unmounted partition (exit $status)"
    cat "$work/out"
    failures=$((failures + 1))
else
    echo "ok    the unmounted partition is repaired (exit $status)"
fi

# A loop device on the image can be mounted in another mount namespace. So the loop device alone
# stops a repair of the image file.
expect_refused_with "a loop device uses the image" "the image file with a loop device and no mount" "$disk"
sudo losetup -d "$loop"
loop=""

# ntfs-3g can mount the image file itself (FUSE, with no loop device). The source of the mount
# is the image, so the repair must stop.
sudo mount -t ntfs-3g -o ro "$work/vol.img" "$mnt"
expect_refused "the image file that ntfs-3g mounts directly" "$work/vol.img"
sudo umount "$mnt"

[[ $failures == 0 ]] || { echo "$failures mount check(s) failed"; exit 1; }
