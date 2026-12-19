#!/usr/bin/env bash
# Runs the test programs and the CLI under Valgrind memcheck. Any leak or memory error fails.
# Usage: scripts/valgrind-memcheck.sh <build dir>   (configure it with the "valgrind" preset)
set -euo pipefail

build=${1:?usage: valgrind-memcheck.sh <build dir>}
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

vg=(valgrind --quiet --error-exitcode=99 --leak-check=full --show-leak-kinds=definite,indirect,possible
    --errors-for-leak-kinds=definite,indirect,possible --track-origins=yes --num-callers=40
    --suppressions="$root/scripts/valgrind.supp")

echo "::group::unit tests (without [slow])"
"${vg[@]}" "$build/tests/ntfschk-tests" "~[slow]" --reporter compact
echo "::endgroup::"

for t in fuzz_record fuzz_index fuzz_runlist fuzz_volume fuzz_parsers; do
    echo "::group::fuzz regressions: $t"
    "${vg[@]}" "$build/tests/replay_$t" "$root/fuzz/regressions/$t"
    echo "::endgroup::"
done

echo "::group::CLI on fixtures"
"$build/tests/ntfs-fixture" materialize "$root/tests/fixtures" fmt-4k-tree "$work/clean.img"
"$build/tests/ntfs-fixture" materialize "$root/tests/fixtures" fmt-4k-tree--ntfs3-damage "$work/bad.img"
before=$(sha256sum "$work/bad.img" | cut -d' ' -f1)
"${vg[@]}" "$build/ntfs-chkdsk" check --no-progress "$work/clean.img"
expect_exit() {
    local want=$1
    shift
    local status=0
    "$@" >/dev/null || status=$?
    [[ $status == "$want" ]] || { echo "expected exit $want, got $status: $*"; exit 1; }
}
expect_exit 3 "${vg[@]}" "$build/ntfs-chkdsk" check --no-progress --json "$work/bad.img"
expect_exit 1 "${vg[@]}" "$build/ntfs-chkdsk" repair --yes --no-progress --undo-file "$work/bad.undo" "$work/bad.img"
expect_exit 0 "${vg[@]}" "$build/ntfs-chkdsk" check --no-progress "$work/bad.img"
expect_exit 0 "${vg[@]}" "$build/ntfs-chkdsk" undo --yes --undo-file "$work/bad.undo" "$work/bad.img"
after=$(sha256sum "$work/bad.img" | cut -d' ' -f1)
[[ $before == "$after" ]] || { echo "undo did not restore the original bytes"; exit 1; }
echo "::endgroup::"
echo "memcheck: no errors"
