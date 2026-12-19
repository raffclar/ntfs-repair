#!/usr/bin/env bash
# Makes the mkntfs fixture bases. Needs mkntfs (Debian package ntfs-3g) and a build of ntfs-fixture.
# The images are plain files: this script never touches a real disk.
set -euo pipefail
export PATH="$PATH:/usr/sbin:/sbin"

fixture=${1:?usage: make-mkntfs-fixtures.sh <ntfs-fixture binary> [fixtures dir]}
dir=${2:-"$(dirname "$0")/../tests/fixtures"}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

version=$(mkntfs --version 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n1)

make_base() {
    local name=$1 size_mib=$2 cluster=$3 many=$4 cases=${5:-}
    local img="$work/$name.img"
    truncate -s "${size_mib}M" "$img"
    # -F: the target is a file. -Q: quick format. -T: fixed times, so the image is reproducible.
    mkntfs -F -Q -q -T -s 512 -p 0 -H 0 -S 0 -c "$cluster" -L mkntfs-fixture "$img" >/dev/null
    "$fixture" populate --many "$many" "$img" "$work/$name.filled.img"
    "$fixture" add-base "$dir" "$name" "$work/$name.filled.img" \
        --origin "mkntfs $version" \
        --description "mkntfs $version, ${size_mib} MiB, $cluster-byte clusters, then the test tree from ntfs-fixture" \
        ${cases:+--damage-cases}
}

# mkntfs makes a $MFT of 27 records; populate grows it, which tests that code too.
make_base mkntfs-4k-tree 8 4096 150 yes
make_base mkntfs-1k-tree 8 1024 60
"$fixture" regenerate "$dir"
