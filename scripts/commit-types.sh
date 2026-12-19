#!/usr/bin/env bash
# Check the commit types, and find the next version from them.
#
# Each commit subject starts with one of these types:
#   bug:   a correction. The next release increments PATCH.
#   feat:  a new function or a change in behaviour. The next release increments MINOR.
#   misc:  tests, CI, documents and formatting. This type does not change the version.
# Put "!" after bug or feat (for example "feat!: ") for a change that is not compatible with the
# previous release (a removed option, a changed exit code or report format). The next release then
# increments MAJOR. "misc!" is not valid: misc never changes the version.
#
# scripts/commit-types-skip.txt lists commits (full SHA, one on each line) that have no valid type
# but are on main already. check and bump ignore them, so that one bad subject (for example from a
# squash merge) cannot block every later release.
#
# Usage:
#   commit-types.sh check <range>    Fail when a commit subject in <range> has no valid type.
#   commit-types.sh subject <text>   Fail when <text> (for example a pull request title) has no type.
#   commit-types.sh bump <range>     Print major, minor, patch or none for the commits in <range>.
#   commit-types.sh next [<ref>]     Print the next version for <ref> (default HEAD), from the last
#                                    release tag vX.Y.Z before <ref>, or from 0.0.0 with no tag.
set -euo pipefail
# Without this, a failure inside $(...) does not stop the script.
shopt -s inherit_errexit

readonly type_re='^((bug|feat)(!)?|misc): [^ ]'
readonly skip_file="$(dirname "$0")/commit-types-skip.txt"

# The commits as "SHA subject" lines, without the commits in the skip file. A failure of git log
# stops the script (set -e), so a bad range cannot check zero commits and pass.
subjects() {
    local out skip=""
    out=$(git log --no-merges --format='%H %s' "$@")
    [[ -f $skip_file ]] && skip=$(grep -Eo '^[0-9a-f]{40}' "$skip_file" || true)
    if [[ -n $skip ]]; then
        grep -vF -f <(printf '%s\n' "$skip") <<<"$out" || true
    elif [[ -n $out ]]; then
        printf '%s\n' "$out"
    fi
}

check() {
    local bad=0 sha subject list
    list=$(subjects "$@")
    while read -r sha subject; do
        [[ -n $sha ]] || continue
        if [[ ! "$subject" =~ $type_re ]]; then
            echo "::error::${sha:0:12} \"$subject\" has no type. Start the subject with bug: , feat: or misc: ."
            if [[ "$subject" =~ ^[^\ ]+\ -\  ]]; then
                echo "  The subject starts with a branch prefix (a prepare-commit-msg hook can add it). Remove it."
            elif [[ "$subject" == Revert* ]]; then
                echo "  Give a revert the type of the change that it makes, for example: bug: Revert \"...\"."
            elif [[ "$subject" == misc!* ]]; then
                echo "  misc never changes the version, so it cannot have \"!\"."
            fi
            bad=1
        fi
    done <<<"$list"
    return "$bad"
}

bump() {
    local level=none sha subject list
    list=$(subjects "$@")
    while read -r sha subject; do
        [[ -n $sha ]] || continue
        [[ "$subject" =~ $type_re ]] || {
            echo "${sha:0:12} has no type: $subject. Add its SHA to $skip_file to skip it." >&2
            return 1
        }
        if [[ -n "${BASH_REMATCH[3]}" ]]; then
            level=major
        elif [[ "${BASH_REMATCH[2]}" == feat && "$level" != major ]]; then
            level=minor
        elif [[ "${BASH_REMATCH[2]}" == bug && "$level" == none ]]; then
            level=patch
        fi
    done <<<"$list"
    echo "$level"
}

# The last release tag (no pre-release) that <ref> contains. A tag on <ref> itself is not counted,
# so that the release job can check the tag that it releases.
last_tag() {
    local ref=$1
    comm -23 <(git tag --merged "$ref" --list 'v*' | sort) <(git tag --points-at "$ref" --list 'v*' | sort) |
        grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -n 1 || true
}

next() {
    local ref=${1:-HEAD} tag level major minor patch
    tag=$(last_tag "$ref")
    if [[ -n "$tag" ]]; then
        IFS=. read -r major minor patch <<<"${tag#v}"
        level=$(bump "$tag..$ref")
    else
        major=0 minor=0 patch=0
        level=$(bump "$ref")
    fi
    case "$level" in
    major) echo "$((major + 1)).0.0" ;;
    minor) echo "$major.$((minor + 1)).0" ;;
    patch) echo "$major.$minor.$((patch + 1))" ;;
    none)
        echo "no bug or feat commit after ${tag:-the first commit}, so there is nothing to release" >&2
        return 1
        ;;
    esac
}

case "${1:-}" in
check) shift; check "$@" ;;
subject)
    [[ "${2:-}" =~ $type_re ]] || { echo "::error::\"${2:-}\" has no type. Start it with bug: , feat: or misc: ."; exit 1; }
    ;;
bump) shift; bump "$@" ;;
next) shift; next "$@" ;;
*) sed -n '2,/^set /p' "$0" | sed '$d; s/^# \{0,1\}//' >&2; exit 2 ;;
esac
