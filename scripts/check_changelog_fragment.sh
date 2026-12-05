#!/usr/bin/env bash
#
# check_changelog_fragment.sh — a pull request that changes production code must
# also add a changelog fragment.
#
# Usage: scripts/check_changelog_fragment.sh BASE HEAD
#
# The author writes the release note in the pull request, as one file under
# changelog.d/. The release bump folds those files into CHANGELOG.md
# (scripts/release_versions.py, docs/release.md), so a change that ships without
# one has no entry in the release. changelog.d/README.md has the format.
#
# Production paths. The diff BASE...HEAD touches production when any path in it,
# on either side of a rename and including a deletion, starts with one of:
#
#   crates/*/src/      one directory level for the crate, as in crates/sysknife-brain/src/
#   crates/*/proto/    the protobuf schema that build.rs compiles into the wire types
#   crates/*/build.rs  the build script itself, matched as the whole path
#   apps/*/src/        the same as crates/*/src/, for apps/
#   packages/          everything under it
#   packaging/         everything under it
#
# One exception inside packages/: a packages/*/package.json whose only change is
# its "version" line is the release bump, and it is not production.
#
# Tests, docs, scripts, workflows and Cargo manifests are not production, so a
# change that stays outside the list needs no fragment. The list is the
# `production` array below: change it there and in changelog.d/README.md.
#
# A fragment is added when the diff holds a new file changelog.d/<name>.md, one
# directory level deep. changelog.d/README.md is not a fragment, and neither is a
# file that git reports as renamed: a rename adds no entry. Every added fragment
# is read at HEAD and must be valid whether or not production changed, because the
# release bump refuses a fragment it cannot fold. The grammar lives in
# `release_versions.py fragment`, which the bump uses too, so the two cannot
# disagree about what a fragment is.
#
# Exit codes:
#   0  nothing is owed: no production path changed, or a valid fragment is added
#   1  refused: production changed with no fragment, or an added fragment is invalid
#   2  could not check: a bad argument, a ref that does not resolve, no merge
#      base (a shallow clone), or git or the fragment parser failed. A check that
#      cannot ask must not pass.
#
# The `docs-and-hygiene` job in .github/workflows/ci.yml runs this on pull_request
# events only; tests/release/changelog-fragments.test.sh pins the behaviour.
set -euo pipefail

if [ "$#" -ne 2 ]; then
    printf 'usage: %s BASE HEAD\n' "${0##*/}" >&2
    exit 2
fi
base="$1"
head="$2"

production=(
    '^crates/[^/]+/src/'
    '^crates/[^/]+/proto/'
    '^crates/[^/]+/build\.rs$'
    '^apps/[^/]+/src/'
    '^packages/'
    '^packaging/'
)
fragment_pattern='^changelog\.d/[^/]+\.md$'
readme='changelog.d/README.md'

parser="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/release_versions.py"

print_template() {
    cat >&2 <<'EOF'

Add one file for this pull request, named for the change:

    changelog.d/<short-slug>.md

with the section on the first line and the entry below it:

    Fixed

    - **One sentence naming what the user sees.** ({pr}) What was wrong, what
      the change does, and the issue it closes.

The section is one of Added, Changed, Fixed, Security. Write ({pr}) as shown: the
release bump replaces it with the link to this pull request. A change with
nothing for a user to read adds a fragment whose body is `none: <reason>`:

    Changed

    none: internal rename, nothing a user can see

changelog.d/README.md has the full format.
EOF
}

for ref in "$base" "$head"; do
    case "$ref" in
        '' | -*)
            printf 'changelog-fragment: %q is not a ref; nothing was checked\n' "$ref" >&2
            exit 2
            ;;
    esac
    if ! git rev-parse --verify --quiet "$ref^{commit}" >/dev/null; then
        printf 'changelog-fragment: cannot resolve %s to a commit; nothing was checked\n' "$ref" >&2
        printf 'Fetch it first (git fetch origin), or pass another ref.\n' >&2
        exit 2
    fi
done
base_sha="$(git rev-parse --verify "$base^{commit}")"
head_sha="$(git rev-parse --verify "$head^{commit}")"
range="$(git rev-parse --short "$base_sha")...$(git rev-parse --short "$head_sha")"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# Every path the change touches. --no-renames lists both sides of a rename, so a
# production file moved out of the tree still counts, and a deleted one does too.
if ! git diff --no-renames --name-only -z "$base_sha...$head_sha" >"$tmp/touched"; then
    printf 'changelog-fragment: git diff %s failed; nothing was checked\n' "$range" >&2
    exit 2
fi
mapfile -d '' -t touched <"$tmp/touched"

# The files the change adds. Renames stay on here: a renamed fragment has status
# R and is not an addition.
if ! git diff --name-status -z --find-renames --diff-filter=A "$base_sha...$head_sha" >"$tmp/added"; then
    printf 'changelog-fragment: git diff %s failed; nothing was checked\n' "$range" >&2
    exit 2
fi
mapfile -d '' -t added_tokens <"$tmp/added"
if [ $((${#added_tokens[@]} % 2)) -ne 0 ]; then
    printf 'changelog-fragment: unexpected git diff output for %s; nothing was checked\n' "$range" >&2
    exit 2
fi

if [ "${#touched[@]}" -eq 0 ]; then
    printf 'changelog-fragment: %s changes no file; nothing to require\n' "$range"
    exit 0
fi

# A package manifest whose only change is its "version" line is the release
# bump, which a user cannot see and which cannot carry a fragment: the bump
# writes the version, and the fragments are already folded into CHANGELOG.md.
manifest_pattern='^packages/[^/]+/package\.json$'

# version_line_only PATH: true when the diff of PATH changes nothing but a
# "version" line. A manifest that is new or deleted has other lines, so it counts,
# and so does a change of file mode: its diff has no line at all, the here-string
# below hands grep one empty line, and an empty line is not a version line.
version_line_only() {
    local patch changed
    if ! patch="$(git diff -U0 --no-renames "$base_sha...$head_sha" -- "$1")"; then
        printf 'changelog-fragment: git diff %s failed on %s; nothing was checked\n' "$range" "$1" >&2
        exit 2
    fi
    changed="$(grep -E '^[-+]' <<<"$patch" | grep -vE '^(\+\+\+|---) ' || true)"
    ! grep -qvE '^[-+][[:space:]]*"version":[[:space:]]*"[^"]*",?$' <<<"$changed"
}

production_touched=()
for path in "${touched[@]}"; do
    for pattern in "${production[@]}"; do
        if [[ $path =~ $pattern ]]; then
            if [[ $path =~ $manifest_pattern ]] && version_line_only "$path"; then
                break
            fi
            production_touched+=("$path")
            break
        fi
    done
done

fragments=()
for ((i = 0; i < ${#added_tokens[@]}; i += 2)); do
    status="${added_tokens[i]}"
    path="${added_tokens[i + 1]}"
    if [ "$status" != A ]; then
        printf 'changelog-fragment: unexpected status %s for %s; nothing was checked\n' "$status" "$path" >&2
        exit 2
    fi
    if [[ $path =~ $fragment_pattern ]] && [ "$path" != "$readme" ]; then
        fragments+=("$path")
    fi
done

problems=0
for path in "${fragments[@]}"; do
    if ! git show "$head_sha:$path" >"$tmp/fragment"; then
        printf 'changelog-fragment: cannot read %s at %s; nothing was checked\n' "$path" "$head" >&2
        exit 2
    fi
    parse_rc=0
    message="$(python3 "$parser" fragment <"$tmp/fragment" 2>&1)" || parse_rc=$?
    case "$parse_rc" in
        0) ;;
        3)
            printf 'changelog-fragment: %s: %s\n' "$path" "$message" >&2
            problems=$((problems + 1))
            ;;
        *)
            printf 'changelog-fragment: the fragment parser failed on %s (exit %s); nothing was checked\n' \
                "$path" "$parse_rc" >&2
            printf '%s\n' "$message" >&2
            exit 2
            ;;
    esac
done

if [ "$problems" -ne 0 ]; then
    print_template
    printf '\nchangelog-fragment: %s of %s fragment(s) in %s cannot be folded into a release.\n' \
        "$problems" "${#fragments[@]}" "$range" >&2
    exit 1
fi

if [ "${#production_touched[@]}" -gt 0 ] && [ "${#fragments[@]}" -eq 0 ]; then
    printf 'changelog-fragment: %s touches production code and adds no changelog.d/*.md fragment.\n' "$range" >&2
    printf 'Production paths touched:\n' >&2
    printf '    %s\n' "${production_touched[@]:0:5}" >&2
    if [ "${#production_touched[@]}" -gt 5 ]; then
        printf '    and %s more\n' $((${#production_touched[@]} - 5)) >&2
    fi
    print_template
    exit 1
fi

if [ "${#fragments[@]}" -gt 0 ]; then
    printf 'changelog-fragment: %s adds %s valid fragment(s): %s\n' "$range" "${#fragments[@]}" "${fragments[*]}"
else
    printf 'changelog-fragment: %s touches no production path; no fragment required\n' "$range"
fi
