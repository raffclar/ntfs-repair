#!/usr/bin/env bash
# Tests scripts/commit-types.sh in a new git repository.
# Usage: commit_types_test.sh <path of commit-types.sh> <work directory>
set -euo pipefail

script=$1
work=$2
# The global and system git configuration (for example commit.gpgsign) must not change the test.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
# A git hook that runs the tests sets GIT_DIR and other variables. Then git would write to that
# repository, not to the test repository.
# shellcheck disable=SC2046
unset $(git rev-parse --local-env-vars)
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

# A skip entry for another commit does not skip the bad commit.
echo "${base:0:12}" >scripts/commit-types-skip.txt
run_check && fail "an entry for another commit skips the bad commit"

# A tag with a name like a SHA comes first in rev-parse. An entry with that name must not skip the
# commit of the tag.
g tag 0123456789ab "$bad"
echo "0123456789ab" >scripts/commit-types-skip.txt
run_check && fail "an entry with the name of a tag skips the commit of the tag"
grep -q "warning" out.txt || fail "no warning for an entry with the name of a tag"
g tag -d 0123456789ab >/dev/null

echo "${bad:0:12}" >scripts/commit-types-skip.txt
[[ $(bash scripts/commit-types.sh next) == 0.0.1 ]] || fail "next is not 0.0.1"
echo "All commit-types tests passed"
