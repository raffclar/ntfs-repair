#!/usr/bin/env bash
# Tests scripts/commit-types.sh in a new git repository.
# Usage: commit_types_test.sh <path of commit-types.sh> <work directory>
set -euo pipefail

script=$1
work=$2
rm -rf "$work"
mkdir -p "$work/scripts"
cp "$script" "$work/scripts/commit-types.sh"
cd "$work"
g() { git -c user.name=test -c user.email=test@example.invalid -c core.hooksPath=/dev/null "$@"; }
g init -q -b main
g commit -q --allow-empty -m "misc: Start"
base=$(git rev-parse HEAD)
g commit -q --allow-empty -m "a subject without a type"
bad=$(git rev-parse HEAD)
g commit -q --allow-empty -m "bug: Correct a thing"

fail() {
    echo "FAIL: $*" >&2
    exit 1
}
run_check() { bash scripts/commit-types.sh check "$base..HEAD" >out.txt 2>&1; }

run_check && fail "check passes with a commit that has no type"
grep -q "add ${bad:0:12} to commit-types-skip.txt" out.txt || fail "check does not give the SHA to skip"

echo "${bad:0:12} a squash merge" >scripts/commit-types-skip.txt
run_check || fail "check fails with the commit in the skip file: $(cat out.txt)"

echo "  ${bad^^}" >scripts/commit-types-skip.txt
run_check || fail "check fails with an indented full SHA in upper case: $(cat out.txt)"

echo "${bad:0:7}" >scripts/commit-types-skip.txt
run_check && fail "check accepts a SHA of 7 characters"
grep -q "warning" out.txt || fail "no warning for a SHA of 7 characters"

# A SHA that names no commit (a typo).
echo "0123456789abcdef0123" >scripts/commit-types-skip.txt
run_check && fail "check accepts a SHA that names no commit"
grep -q "warning" out.txt || fail "no warning for a SHA that names no commit"

# A skip entry skips only its own commit, not a commit whose SHA starts with the same characters.
echo "${base:0:12}" >scripts/commit-types-skip.txt
run_check && fail "an entry for another commit skips the bad commit"

echo "${bad:0:12}" >scripts/commit-types-skip.txt
[[ $(bash scripts/commit-types.sh next) == 0.0.1 ]] || fail "next is not 0.0.1"
echo "All commit-types tests passed"
