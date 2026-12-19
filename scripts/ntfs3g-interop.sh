#!/usr/bin/env bash
# Checks that ntfs-3g (an independent NTFS implementation) accepts our images:
# every fixture base, and every damaged case after ntfs-chkdsk repaired it.
# Usage: scripts/ntfs3g-interop.sh <build dir>
set -euo pipefail
export PATH="$PATH:/usr/sbin:/sbin"

build=${1:?usage: ntfs3g-interop.sh <build dir>}
root=$(cd "$(dirname "$0")/.." && pwd)
fixture="$build/tests/ntfs-fixture"
chkdsk="$build/ntfs-chkdsk"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

ntfs3g_accepts() {
    local img=$1
    ntfsfix -n "$img" >"$work/log" 2>&1 || { cat "$work/log"; return 1; }
    ntfsls -R -p / "$img" >/dev/null 2>"$work/log" || { cat "$work/log"; return 1; }
    ntfsinfo -m "$img" >/dev/null 2>"$work/log" || { cat "$work/log"; return 1; }
}

while read -r kind name; do
    img="$work/$name.img"
    "$fixture" materialize "$root/tests/fixtures" "$name" "$img"
    if [[ $kind == case ]]; then
        status=0
        "$chkdsk" repair --yes --quiet --no-progress --discard-log --undo-file "$work/$name.undo" "$img" || status=$?
        # Exit 3 means "not every problem was fixed"; such cases are allowed to stay damaged.
        [[ $status == 3 ]] && { echo "skip  $name (not fully repairable)"; continue; }
    fi
    if ntfs3g_accepts "$img"; then
        echo "ok    $name"
    else
        echo "FAIL  $name"
        failures=$((failures + 1))
    fi
    rm -f "$img"
done < <("$fixture" list "$root/tests/fixtures")

[[ $failures == 0 ]] || { echo "$failures image(s) rejected by ntfs-3g"; exit 1; }
