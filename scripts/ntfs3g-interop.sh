#!/usr/bin/env bash
# Checks that ntfs-3g (an independent NTFS implementation) accepts our images:
# every fixture base, and every damaged case after ntfs-repair repaired it.
# Usage: scripts/ntfs3g-interop.sh <build dir>
set -euo pipefail
export PATH="$PATH:/usr/sbin:/sbin"

build=${1:?usage: ntfs3g-interop.sh <build dir>}
root=$(cd "$(dirname "$0")/.." && pwd)
fixture="$build/tests/ntfs-fixture"
chkdsk="$build/ntfs-repair"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

# A repair never clears the dirty flag, and a repair that discards the log sets it, so that
# Windows checks the volume again. ntfs-3g refuses a dirty volume, so for such a volume skip
# ntfsfix and use --force.
ntfs3g_accepts() {
    local img=$1 dirty=${2:-false}
    local force=()
    if [[ $dirty == true ]]; then
        force=(--force)
    else
        ntfsfix -n "$img" >"$work/log" 2>&1 || { cat "$work/log"; return 1; }
    fi
    ntfsls "${force[@]}" -R -p / "$img" >/dev/null 2>"$work/log" || { cat "$work/log"; return 1; }
    ntfsinfo "${force[@]}" -m "$img" >/dev/null 2>"$work/log" || { cat "$work/log"; return 1; }
}

manifest="$root/tests/fixtures/manifest.json"
# Read the list first: in "done < <(...)" a failure of the list would give 0 images and a pass.
list=$("$fixture" list "$root/tests/fixtures")
[[ -n $list ]] || { echo "the manifest lists no images"; exit 1; }
count=0
while read -r kind name; do
    count=$((count + 1))
    img="$work/$name.img"
    dirty=false
    "$fixture" materialize "$root/tests/fixtures" "$name" "$img"
    if [[ $kind == case ]]; then
        expect=$(jq -c --arg n "$name" '.cases[] | select(.name == $n) | .expect' "$manifest")
        dirty=$(jq -r .needs_discard_log <<<"$expect")
        args=(repair --yes --quiet --no-progress --allow-data-loss --undo-file "$work/$name.undo")
        [[ $dirty == true ]] && args+=(--discard-log)
        status=0
        "$chkdsk" "${args[@]}" "$img" || status=$?
        if ((status > 3)); then
            echo "FAIL  $name (ntfs-repair exit $status)"
            failures=$((failures + 1))
            continue
        fi
        if [[ $(jq -r .clean_after_repair <<<"$expect") != true ]]; then
            echo "skip  $name (the manifest does not expect a clean volume after the repair)"
            continue
        fi
        if ((status == 3)); then
            echo "FAIL  $name (the repair left problems, but the manifest expects a clean volume)"
            failures=$((failures + 1))
            continue
        fi
        # The manifest expects a clean volume, so the check after the repair must exit with 0. Exit
        # 3 also means that the volume could not be checked.
        rc=0
        json=$("$chkdsk" check --json -v "$img") || rc=$?
        if ((rc != 0)); then
            echo "FAIL  $name (the check after the repair exited with $rc, but the manifest expects a clean volume)"
            failures=$((failures + 1))
            continue
        fi
        if jq -e 'any(.. | objects | select(has("code")); .code == "volume_dirty")' >/dev/null <<<"$json"; then
            dirty=true
        fi
    fi
    if ntfs3g_accepts "$img" "$dirty"; then
        echo "ok    $name"
    else
        echo "FAIL  $name"
        failures=$((failures + 1))
    fi
    rm -f "$img"
done <<<"$list"
echo "$count images"

[[ $failures == 0 ]] || { echo "$failures image(s) rejected by ntfs-3g"; exit 1; }
