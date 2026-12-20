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
# scripts/commit-types-skip.txt lists commits (a SHA of 12 to 40 characters at the start of each
# line, then an optional comment; a line that starts with # is a comment) that have no valid type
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
    local out line word full shas=()
    out=$(git log --no-merges --format='%H %s' "$@")
    if [[ -f $skip_file ]]; then
        while IFS= read -r line || [[ -n $line ]]; do
            read -r word _ <<<"$line" # this also removes the indentation
            [[ -z $word || $word == \#* ]] && continue
            word=${word,,}
            # A short SHA can match a later commit too, so use 12 characters or more, and use
            # the full SHA of the commit that it names. A tag or a branch with a name like a SHA
            # comes first in rev-parse, so the full SHA must start with the word.
            if [[ $word =~ ^[0-9a-f]{12,40}$ ]] && full=$(git rev-parse -q --verify "$word^{commit}") &&
                [[ $full == "$word"* ]]; then
                shas+=("$full")
            else
                echo "::warning::${skip_file##*/}: \"$line\" does not start with 12 to 40 characters of the SHA of a" \
                    "commit, so it is ignored." >&2
            fi
        done <"$skip_file"
    fi
    printf '%s\n' "$out" | awk -v list="${shas[*]}" '
        BEGIN { n = split(list, p, " "); for (i = 1; i <= n; i++) skip[p[i]] = 1 }
        NF && !($1 in skip)'
}

# Prints a hint for a subject (or a pull request title) that has no valid type.
hint() {
    if [[ "$1" =~ ^[^\ ]+\ -\  ]]; then
        echo "  The subject starts with a branch prefix (a prepare-commit-msg hook can add it). Remove it."
    elif [[ "$1" == Revert* ]]; then
        echo "  Give a revert the type of the change that it makes, for example: bug: Revert \"...\"."
    elif [[ "$1" == misc!* ]]; then
        echo "  misc never changes the version, so it cannot have \"!\"."
    fi
}

check() {
    local bad=0 sha subject list
    list=$(subjects "$@")
    while read -r sha subject; do
        [[ -n $sha ]] || continue
        if [[ ! "$subject" =~ $type_re ]]; then
            echo "::error::${sha:0:12} \"$subject\" has no type. Start the subject with bug: , feat: or misc: ."
            echo "  If the commit is on main already, add ${sha:0:12} to ${skip_file##*/}."
            hint "$subject"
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
    if [[ ! "${2:-}" =~ $type_re ]]; then
        echo "::error::\"${2:-}\" has no type. Start it with bug: , feat: or misc: ."
        hint "${2:-}"
        exit 1
    fi
    ;;
bump) shift; bump "$@" ;;
next) shift; next "$@" ;;
*) sed -n '2,/^set /p' "$0" | sed '$d; s/^# \{0,1\}//' >&2; exit 2 ;;
esac
