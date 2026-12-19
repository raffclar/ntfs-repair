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

for t in fuzz_record fuzz_index fuzz_runlist fuzz_volume; do
    echo "::group::fuzz regressions: $t"
    "${vg[@]}" "$build/tests/replay_$t" "$root/fuzz/regressions/$t"
    echo "::endgroup::"
done

echo "::group::CLI on fixtures"
"$build/tests/ntfs-fixture" materialize "$root/tests/fixtures" fmt-4k-tree "$work/clean.img"
"$build/tests/ntfs-fixture" materialize "$root/tests/fixtures" fmt-4k-tree--ntfs3-damage "$work/bad.img"
"${vg[@]}" "$build/ntfs-chkdsk" check --no-progress "$work/clean.img"
status=0
"${vg[@]}" "$build/ntfs-chkdsk" check --no-progress --json "$work/bad.img" >/dev/null || status=$?
[[ $status == 3 ]] || { echo "expected exit 3, got $status"; exit 1; }
"${vg[@]}" "$build/ntfs-chkdsk" repair --yes --no-progress --undo-file "$work/bad.undo" "$work/bad.img" >/dev/null || status=$?
"${vg[@]}" "$build/ntfs-chkdsk" undo --yes --undo-file "$work/bad.undo" "$work/bad.img"
echo "::endgroup::"
echo "memcheck: no errors"
