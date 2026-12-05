#!/usr/bin/env bash
# Changelog fragments (lacs-project/sysknife#876): the pull request check and
# the release assembly.
#
# A pull request that changes production code adds changelog.d/<slug>.md.
# scripts/check_changelog_fragment.sh refuses one that does not, and
# scripts/release_versions.py folds the fragments into the new release section
# when the version is bumped. Every case builds its own fixture repository, so a
# failing case names what broke and the cases cannot see each other's state.
#
# Each case runs in a subshell and ends the subshell itself through `fail`.
# `set -e` is off inside an `if` condition, so a bare failing command in a case
# would otherwise let the case go on and pass.
set -euo pipefail

# A git hook exports these, and every fixture git call below would then act on
# the real repository instead of the fixture.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_COMMON_DIR

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

fail() {
    printf 'assertion failed: %s\n' "$*" >&2
    exit 1
}

# ---------------------------------------------------------------------------
# Fixtures for the pull request check
# ---------------------------------------------------------------------------

# One variable per case: the fixture directory.
fx=""

g() {
    git -C "$fx" "$@" || fail "git $* failed in the fixture"
}

make_check_fixture() {
    fx="$1"
    local path
    mkdir -p "$fx"
    for path in scripts/check_changelog_fragment.sh scripts/release_versions.py changelog.d/README.md; do
        mkdir -p "$fx/$(dirname "$path")"
        cp "$repo_root/$path" "$fx/$path" || fail "cannot copy $path into the fixture"
    done
    for path in crates/sysknife-x/src/lib.rs crates/sysknife-x/tests/it.rs crates/sysknife-x/Cargo.toml \
        crates/sysknife-x/build.rs crates/sysknife-x/proto/x/v1/x.proto \
        apps/sysknife-cli/src/main.rs apps/sysknife-cli/tests/t.rs packages/setup/index.js \
        packaging/sysknife.service tests/e2e/story.sh docs/guide.md .github/workflows/ci.yml; do
        mkdir -p "$fx/$(dirname "$path")"
        printf 'baseline\n' >"$fx/$path"
    done
    printf 'Fixed\n\n- **Old entry.** ({pr}) Already in the tree.\n' >"$fx/changelog.d/old-fragment.md"
    git -C "$fx" init -q -b main || fail "git init failed"
    git -C "$fx" config user.name "Fragment fixture"
    git -C "$fx" config user.email "fragment-fixture@example.invalid"
    git -C "$fx" config commit.gpgsign false
    g add .
    g commit -q -m "fixture baseline"
    g checkout -q -b pr
}

# change PATH: edit a file, creating it when it is new.
change() {
    mkdir -p "$fx/$(dirname "$1")"
    printf '// edit\n' >>"$fx/$1"
}

commit() {
    g add -A
    g commit -q -m "${1:-change}"
}

# fragment NAME CONTENT: write changelog.d/NAME.
fragment() {
    printf '%s' "$2" >"$fx/changelog.d/$1"
}

valid_fragment=$'Fixed\n\n- **Something the user sees.** ({pr}) The cause and the fix.\n'

run_check() {
    rc=0
    out="$(cd "$fx" && bash scripts/check_changelog_fragment.sh "$@" 2>&1)" || rc=$?
}

expect_rc() {
    [ "$rc" = "$1" ] || fail "expected exit $1, got $rc: $out"
}

expect_out() {
    grep -Fq -- "$1" <<<"$out" || fail "output lacks '$1': $out"
}

# ---------------------------------------------------------------------------
# The check: when a fragment is required
# ---------------------------------------------------------------------------

case_check_refuses_a_production_change_without_a_fragment() {
    make_check_fixture "$scratch/c-refuse"
    change crates/sysknife-x/src/lib.rs
    commit "fix: change production code"
    run_check main pr
    expect_rc 1
    expect_out 'changelog.d/'
    # The refusal carries the template, so a contributor can copy it.
    expect_out '({pr})'
    expect_out 'none: <reason>'
    expect_out 'Added, Changed, Fixed, Security'
}

case_check_passes_a_production_change_with_a_fragment() {
    make_check_fixture "$scratch/c-pass"
    change crates/sysknife-x/src/lib.rs
    fragment fix-thing.md "$valid_fragment"
    commit "fix: change production code (#1)"
    run_check main pr
    expect_rc 0
    expect_out 'changelog.d/fix-thing.md'
}

case_check_passes_a_tests_only_change() {
    make_check_fixture "$scratch/c-tests-only"
    change crates/sysknife-x/tests/it.rs
    change crates/sysknife-x/Cargo.toml
    change apps/sysknife-cli/tests/t.rs
    change tests/e2e/story.sh
    change docs/guide.md
    change .github/workflows/ci.yml
    change scripts/release_versions.py
    commit "test: more cases"
    run_check main pr
    expect_rc 0
}

production_alone() {
    make_check_fixture "$scratch/c-${FUNCNAME[1]}"
    change "$1"
    commit "change $1"
    run_check main pr
    expect_rc 1
    expect_out "$1"
}

case_check_requires_a_fragment_for_crates_src() {
    production_alone crates/sysknife-x/src/lib.rs
}

case_check_requires_a_fragment_for_apps_src() {
    production_alone apps/sysknife-cli/src/main.rs
}

case_check_requires_a_fragment_for_packages() {
    production_alone packages/setup/index.js
}

case_check_requires_a_fragment_for_packaging() {
    production_alone packaging/sysknife.service
}

# crates/sysknife-proto/build.rs compiles proto/sysknife/v1/sysknife.proto into
# the wire types the daemon, the CLI and the desktop app share. Neither file sits
# under src/, and an edit to either changes what ships.
case_check_requires_a_fragment_for_a_proto_file() {
    production_alone crates/sysknife-x/proto/x/v1/x.proto
}

case_check_requires_a_fragment_for_a_build_script() {
    production_alone crates/sysknife-x/build.rs
}

case_check_requires_a_fragment_for_a_new_production_file() {
    production_alone crates/sysknife-x/src/new_module.rs
}

case_check_counts_a_deleted_production_file() {
    make_check_fixture "$scratch/c-deleted"
    g rm -q crates/sysknife-x/src/lib.rs
    commit "refactor: delete a module"
    run_check main pr
    expect_rc 1
    expect_out 'crates/sysknife-x/src/lib.rs'
}

case_check_counts_a_production_file_renamed_out_of_the_tree() {
    make_check_fixture "$scratch/c-renamed-out"
    g mv crates/sysknife-x/src/lib.rs docs/lib.rs.txt
    commit "refactor: move a module out of the crate"
    run_check main pr
    expect_rc 1
    expect_out 'crates/sysknife-x/src/lib.rs'
}

# The release bump writes the new version into packages/setup/package.json, and
# that file sits under packages/. On 2026-11-30 the check refused the release
# pull request for v0.31.0 because of that one line, and every later release
# would have hit it. A manifest whose only change is its "version" line is not a
# change a user can see; any other change to the manifest still is.
make_manifest_fixture() {
    make_check_fixture "$1"
    g checkout -q main
    printf '{\n  "name": "sysknife-setup",\n  "version": "0.30.5",\n  "bin": "index.js",\n  "dependencies": {\n    "left": "1.0.0"\n  }\n}\n' \
        >"$fx/packages/setup/package.json"
    g add -A
    g commit -q -m "add the package manifest"
    g checkout -q pr
    g reset -q --hard main
}

bump_manifest_version() {
    sed -i 's/"version": "0.30.5"/"version": "0.31.0"/' "$fx/packages/setup/package.json"
    grep -Fq '"version": "0.31.0"' "$fx/packages/setup/package.json" || fail "the version bump did not apply"
}

case_check_passes_a_version_only_bump_of_a_package_manifest() {
    make_manifest_fixture "$scratch/c-manifest-version"
    bump_manifest_version
    commit "release: v0.31.0"
    run_check main pr
    expect_rc 0
    expect_out 'touches no production path'
}

case_check_counts_a_manifest_change_beyond_its_version() {
    make_manifest_fixture "$scratch/c-manifest-bin"
    bump_manifest_version
    sed -i 's/"bin": "index.js"/"bin": "cli.js"/' "$fx/packages/setup/package.json"
    commit "fix: point the bin at another file"
    run_check main pr
    expect_rc 1
    expect_out 'packages/setup/package.json'
}

case_check_counts_a_manifest_dependency_change() {
    make_manifest_fixture "$scratch/c-manifest-dependency"
    sed -i 's/"left": "1.0.0"/"left": "2.0.0"/' "$fx/packages/setup/package.json"
    commit "chore: bump a dependency"
    run_check main pr
    expect_rc 1
    expect_out 'packages/setup/package.json'
}

case_check_counts_a_version_bump_beside_another_package_file() {
    make_manifest_fixture "$scratch/c-manifest-beside"
    bump_manifest_version
    change packages/setup/index.js
    commit "fix: change the wizard and bump the version"
    run_check main pr
    expect_rc 1
    expect_out 'packages/setup/index.js'
    ! grep -Fq 'packages/setup/package.json' <<<"$out" || fail "the version-only manifest is listed as a production change: $out"
}

case_check_counts_a_manifest_whose_diff_shows_no_line() {
    make_manifest_fixture "$scratch/c-manifest-mode"
    chmod +x "$fx/packages/setup/package.json"
    commit "chore: change the file mode"
    grep -Fq 'mode change' < <(git -C "$fx" diff --summary main pr -- packages/setup/package.json) \
        || fail "the fixture did not change the mode of the manifest"
    [ -z "$(git -C "$fx" diff -U0 main pr -- packages/setup/package.json | grep -E '^[-+][^-+]' || true)" ] \
        || fail "the fixture changed a line of the manifest, so it does not exercise the empty-diff path"
    run_check main pr
    expect_rc 1
    expect_out 'packages/setup/package.json'
}

case_check_counts_a_manifest_that_is_deleted() {
    make_manifest_fixture "$scratch/c-manifest-deleted"
    g rm -q packages/setup/package.json
    commit "refactor: remove the package"
    run_check main pr
    expect_rc 1
    expect_out 'packages/setup/package.json'
}

case_check_counts_a_manifest_that_is_new() {
    make_check_fixture "$scratch/c-manifest-new"
    printf '{\n  "version": "0.31.0"\n}\n' >"$fx/packages/setup/package.json"
    commit "feat: add a manifest"
    run_check main pr
    expect_rc 1
    expect_out 'packages/setup/package.json'
}

case_check_counts_a_version_line_that_carries_another_key() {
    make_manifest_fixture "$scratch/c-manifest-two-keys"
    sed -i 's/"version": "0.30.5",/"version": "0.31.0", "main": "cli.js",/' "$fx/packages/setup/package.json"
    grep -Fq '"main": "cli.js"' "$fx/packages/setup/package.json" || fail "the fixture did not add the key"
    commit "fix: bump the version and add an entry point on one line"
    run_check main pr
    expect_rc 1
    expect_out 'packages/setup/package.json'
}

# ---------------------------------------------------------------------------
# The check: the range starts at the merge base
# ---------------------------------------------------------------------------

# CI passes the tip of the base branch (github.event.pull_request.base.sha), and
# main has usually moved on since the pull request branched. The check diffs
# from the merge base, so what main did after the branch is not the pull
# request's change.
case_check_ignores_production_changes_main_made_after_the_branch() {
    make_check_fixture "$scratch/c-base-moved"
    change docs/guide.md
    commit "docs: reword the guide"
    g checkout -q main
    change crates/sysknife-x/src/lib.rs
    fragment base-fix.md "$valid_fragment"
    commit "fix: a production change that lands on main first (#2)"
    run_check main pr
    expect_rc 0
    expect_out 'touches no production path'
}

# A release on main folds every fragment into CHANGELOG.md and deletes the
# files. A branch cut before the release still holds them, and they are not
# fragments it adds.
case_check_does_not_count_a_fragment_main_removed_after_the_branch() {
    make_check_fixture "$scratch/c-base-folded"
    change crates/sysknife-x/src/lib.rs
    commit "fix: a production change with no fragment"
    g checkout -q main
    g rm -q changelog.d/old-fragment.md
    g commit -q -m "release: fold the fragments"
    run_check main pr
    expect_rc 1
    expect_out 'adds no changelog.d/*.md fragment'
}

# ---------------------------------------------------------------------------
# The check: what counts as an added fragment
# ---------------------------------------------------------------------------

case_check_does_not_count_a_renamed_fragment_as_added() {
    make_check_fixture "$scratch/c-renamed-fragment"
    g mv changelog.d/old-fragment.md changelog.d/renamed-fragment.md
    change crates/sysknife-x/src/lib.rs
    commit "fix: production change beside a renamed fragment"
    run_check main pr
    expect_rc 1
}

case_check_does_not_count_the_readme_as_a_fragment() {
    make_check_fixture "$scratch/c-readme"
    g checkout -q main
    g rm -q changelog.d/README.md
    g commit -q -m "baseline without a README"
    g checkout -q -B pr
    fragment README.md "$valid_fragment"
    change crates/sysknife-x/src/lib.rs
    commit "fix: production change and a README"
    run_check main pr
    expect_rc 1
}

case_check_does_not_count_a_file_that_is_not_markdown() {
    make_check_fixture "$scratch/c-not-markdown"
    fragment note.txt "$valid_fragment"
    change crates/sysknife-x/src/lib.rs
    commit "fix: production change and a text file"
    run_check main pr
    expect_rc 1
}

case_check_does_not_count_a_fragment_in_a_subdirectory() {
    make_check_fixture "$scratch/c-nested"
    mkdir -p "$fx/changelog.d/sub"
    printf '%s' "$valid_fragment" >"$fx/changelog.d/sub/nested.md"
    change crates/sysknife-x/src/lib.rs
    commit "fix: production change and a nested file"
    run_check main pr
    expect_rc 1
}

# ---------------------------------------------------------------------------
# The check: what a fragment must say
# ---------------------------------------------------------------------------

case_check_refuses_an_unknown_section_name() {
    make_check_fixture "$scratch/c-section"
    fragment bad-section.md $'Bugfix\n\n- **Title.** ({pr}) Body.\n'
    change crates/sysknife-x/src/lib.rs
    commit "fix: production change"
    run_check main pr
    expect_rc 1
    expect_out 'changelog.d/bad-section.md'
    expect_out 'Bugfix'
}

case_check_refuses_a_fragment_with_no_section_line() {
    make_check_fixture "$scratch/c-no-section"
    fragment no-section.md $'- **Title.** ({pr}) Body.\n'
    change crates/sysknife-x/src/lib.rs
    commit "fix: production change"
    run_check main pr
    expect_rc 1
    expect_out 'changelog.d/no-section.md'
}

case_check_refuses_an_empty_fragment() {
    make_check_fixture "$scratch/c-empty"
    fragment empty.md ''
    change crates/sysknife-x/src/lib.rs
    commit "fix: production change"
    run_check main pr
    expect_rc 1
    expect_out 'changelog.d/empty.md'
}

case_check_refuses_an_empty_body() {
    make_check_fixture "$scratch/c-empty-body"
    fragment empty-body.md $'Fixed\n\n\n'
    change crates/sysknife-x/src/lib.rs
    commit "fix: production change"
    run_check main pr
    expect_rc 1
    expect_out 'changelog.d/empty-body.md'
    expect_out 'body is empty'
}

case_check_refuses_none_without_a_reason() {
    make_check_fixture "$scratch/c-none-bare"
    fragment none-bare.md $'Changed\n\nnone:\n'
    change crates/sysknife-x/src/lib.rs
    commit "refactor: production change"
    run_check main pr
    expect_rc 1
    expect_out 'changelog.d/none-bare.md'
    expect_out 'needs a reason'
}

case_check_accepts_none_with_a_reason() {
    make_check_fixture "$scratch/c-none-reason"
    fragment none-reason.md $'Changed\n\nnone: internal rename, nothing a user can see\n'
    change crates/sysknife-x/src/lib.rs
    commit "refactor: production change"
    run_check main pr
    expect_rc 0
}

case_check_refuses_an_entry_that_names_no_pull_request() {
    make_check_fixture "$scratch/c-no-pr"
    fragment no-pr.md $'Fixed\n\n- **Title.** Body with neither a placeholder nor a link.\n'
    change crates/sysknife-x/src/lib.rs
    commit "fix: production change"
    run_check main pr
    expect_rc 1
    expect_out 'changelog.d/no-pr.md'
    expect_out '({pr})'
}

case_check_refuses_a_heading_inside_an_entry() {
    make_check_fixture "$scratch/c-heading"
    fragment heading.md $'Fixed\n\n### Fixed\n\n- **Title.** ({pr}) Body.\n'
    change crates/sysknife-x/src/lib.rs
    commit "fix: production change"
    run_check main pr
    expect_rc 1
    expect_out 'changelog.d/heading.md'
    expect_out 'heading'
}

case_check_refuses_a_bad_fragment_even_when_none_is_required() {
    make_check_fixture "$scratch/c-bad-unneeded"
    fragment bad-section.md $'Bugfix\n\n- **Title.** ({pr}) Body.\n'
    change tests/e2e/story.sh
    commit "test: a tests-only change that adds a bad fragment"
    run_check main pr
    expect_rc 1
    expect_out 'changelog.d/bad-section.md'
}

case_check_refuses_one_bad_fragment_beside_a_good_one() {
    make_check_fixture "$scratch/c-one-bad"
    fragment good.md "$valid_fragment"
    fragment bad-section.md $'Bugfix\n\n- **Title.** ({pr}) Body.\n'
    change crates/sysknife-x/src/lib.rs
    commit "fix: production change"
    run_check main pr
    expect_rc 1
    expect_out 'changelog.d/bad-section.md'
}

# ---------------------------------------------------------------------------
# The check: a check that cannot ask must not pass
# ---------------------------------------------------------------------------

case_check_exits_2_on_an_unresolvable_ref() {
    make_check_fixture "$scratch/c-bad-ref"
    change crates/sysknife-x/src/lib.rs
    fragment fix-thing.md "$valid_fragment"
    commit "fix: production change"
    run_check no-such-ref pr
    expect_rc 2
    expect_out 'no-such-ref'
}

case_check_exits_2_on_the_wrong_number_of_arguments() {
    make_check_fixture "$scratch/c-usage"
    run_check main
    expect_rc 2
    expect_out 'usage'
}

case_check_exits_2_when_the_histories_share_no_base() {
    make_check_fixture "$scratch/c-no-base"
    local empty_tree lone
    empty_tree="$(git -C "$fx" hash-object -t tree -w /dev/null)" || fail "cannot write an empty tree"
    lone="$(git -C "$fx" commit-tree -m "an unrelated root" "$empty_tree")" || fail "cannot write a root commit"
    run_check main "$lone"
    expect_rc 2
}

case_check_exits_2_when_the_fragment_parser_is_missing() {
    make_check_fixture "$scratch/c-no-parser"
    change crates/sysknife-x/src/lib.rs
    fragment fix-thing.md "$valid_fragment"
    commit "fix: production change"
    rm "$fx/scripts/release_versions.py"
    run_check main pr
    expect_rc 2
}

case_check_passes_a_range_that_changes_nothing_and_says_so() {
    make_check_fixture "$scratch/c-unchanged"
    run_check main pr
    expect_rc 0
    expect_out 'changes no file'
}

# ---------------------------------------------------------------------------
# Fixtures for the release assembly
# ---------------------------------------------------------------------------

values="$(python3 "$repo_root/scripts/release_versions.py" values)" || fail "cannot read the release versions"
current_version="$(sed -n '1p' <<<"$values")"
target_version="$(python3 - "$current_version" <<'PY'
import sys

major, minor, patch = map(int, sys.argv[1].split("."))
print(f"{major}.{minor}.{patch + 1}")
PY
)" || fail "cannot derive the target version"
[ -n "$current_version" ] && [ -n "$target_version" ] || fail "no release version to bump from"

# The same stand-in for `cargo metadata --offline` as release-version-bump.test.sh:
# it refreshes the workspace members in each lockfile to the manifests' versions.
mkdir -p "$scratch/bin-ok" "$scratch/bin-fail"
cat >"$scratch/bin-ok/cargo" <<'SH'
#!/usr/bin/env python3
import json
import re
import sys
from pathlib import Path

root = Path.cwd()
config = json.loads((root / "release-versions.json").read_text())
args = sys.argv[1:]
manifest_path = Path(args[args.index("--manifest-path") + 1]) if "--manifest-path" in args else root / "Cargo.toml"
members = {}
for rel in config["cargo_manifests"]:
    manifest = (root / rel).read_text()
    name = re.search(r'^name = "([^"]+)"', manifest, re.M).group(1)
    version = re.search(r'^version = "([^"]+)"', manifest, re.M).group(1)
    members[name] = version

lock = (root / manifest_path).parent / "Cargo.lock"
text = lock.read_text()
changed = set()

def update(match):
    body = match.group(1)
    name = re.search(r'^name = "([^"]+)"$', body, re.M)
    version = re.search(r'^version = "([^"]+)"$', body, re.M)
    source = re.search(r'^source\s*=', body, re.M)
    if name and version and not source and name.group(1) in members:
        body = re.sub(r'^version = "[^"]+"$', f'version = "{members[name.group(1)]}"', body, count=1, flags=re.M)
        changed.add(name.group(1))
    return "[[package]]\n" + body

text = re.sub(r'^\[\[package\]\]\s*\n(.*?)(?=^\[\[package\]\]\s*$|\Z)', update, text, flags=re.M | re.S)
# A dependent lockfile (fuzz/) holds only the release crates it builds against.
expected = set(members) if lock == root / "Cargo.lock" else changed
if not changed or changed != expected:
    raise SystemExit(f"fake Cargo refreshed {sorted(changed)} in {lock}, expected {sorted(expected)}")
lock.write_text(text)
SH
cat >"$scratch/bin-fail/cargo" <<'SH'
#!/usr/bin/env sh
printf 'simulated offline lockfile refresh failure\n' >&2
exit 1
SH
chmod +x "$scratch/bin-ok/cargo" "$scratch/bin-fail/cargo"

make_bump_fixture() {
    fx="$1"
    local path sites
    local -a paths=(scripts/bump_version.sh scripts/check_release_versions.sh scripts/release_versions.py
        scripts/check_changelog_fragment.sh release-versions.json changelog.d/README.md)
    mkdir -p "$fx"
    sites="$(python3 "$repo_root/scripts/release_versions.py" sites)" || fail "cannot list the version sites"
    while IFS= read -r path; do
        [ -n "$path" ] && paths+=("$path")
    done <<<"$sites"
    for path in "${paths[@]}"; do
        mkdir -p "$fx/$(dirname "$path")"
        cp "$repo_root/$path" "$fx/$path" || fail "cannot copy $path into the fixture"
    done
    git -C "$fx" init -q -b main || fail "git init failed"
    git -C "$fx" config user.name "Fragment fixture"
    git -C "$fx" config user.email "fragment-fixture@example.invalid"
    git -C "$fx" config commit.gpgsign false
}

# set_unreleased BODY: replace everything between `## [Unreleased]` and the
# first release heading with BODY, then commit the baseline. A blank line
# stands before and after it, as in CHANGELOG.md.
set_unreleased() {
    python3 - "$fx/CHANGELOG.md" "$1" <<'PY' || fail "cannot reset the Unreleased section"
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
body = sys.argv[2].strip("\n")
text = path.read_text()
head = "## [Unreleased]"
release = re.search(r'^## \[[0-9]', text, re.M)
if text.count(head) != 1 or not release:
    raise SystemExit("fixture could not find the Unreleased section")
start = text.index(head) + len(head)
path.write_text(text[:start] + "\n\n" + (body + "\n\n" if body else "") + text[release.start():])
PY
    g add .
    g commit -q -m "fixture baseline (#1)"
}

# add_fragment NAME CONTENT SUBJECT: commit changelog.d/NAME under SUBJECT.
add_fragment() {
    printf '%s' "$2" >"$fx/changelog.d/$1"
    g add "changelog.d/$1"
    g commit -q -m "$3"
}

run_bump() {
    rc=0
    out="$(cd "$fx" && PATH="$1:$PATH" bash scripts/bump_version.sh "$target_version" --date 2026-10-22 2>&1)" || rc=$?
}

# section_of FILE HEADING: the body of the CHANGELOG section whose heading starts with HEADING.
section_of() {
    python3 - "$1" "$2" <<'PY'
import re
import sys

text = open(sys.argv[1], encoding="utf-8").read()
start = text.index(sys.argv[2])
rest = text[start:].split("\n", 1)[1]
following = re.search(r'^## \[', rest, re.M)
print((rest[: following.start()] if following else rest).strip("\n"))
PY
}

pull() {
    printf 'https://github.com/lacs-project/sysknife/pull/%s' "$1"
}

hand_written="$(printf '\n\n### Added\n\n- **Hand-written entry.** ([#100](%s)) It was already in [Unreleased].\n\n' "$(pull 100)")"

# Three fragments in two sections, plus one that needs no entry. The file names
# sort in the opposite order to the pull request numbers, and so does the commit
# order, so only the number can put them right.
fixture_with_fragments() {
    make_bump_fixture "$scratch/b-${FUNCNAME[1]}"
    set_unreleased "$hand_written"
    add_fragment aa-fix.md $'Fixed\n\n- **First.** ({pr}) First body.\n' 'fix: first thing (#110)'
    add_fragment zz-fix.md $'Fixed\n\n- **Second.** ({pr}) Second body\n  continues here.\n' 'fix: second thing (#105)'
    add_fragment mm-add.md $'Added\n\n- **Third.** ({pr}) Third body.\n' 'feat: third thing (#120)'
    add_fragment nn-none.md $'Changed\n\nnone: tests only\n' 'test: more cases (#130)'
}

expect_bump_ok() {
    expect_rc 0
    expect_out "All release versions match $target_version"
}

# ---------------------------------------------------------------------------
# The assembly
# ---------------------------------------------------------------------------

case_fold_puts_three_fragments_under_two_headings_in_pr_order() {
    fixture_with_fragments
    run_bump "$scratch/bin-ok"
    expect_bump_ok
    local got want
    got="$(section_of "$fx/CHANGELOG.md" "## [$target_version]")" || fail "no [$target_version] section"
    want="### Added

- **Hand-written entry.** ([#100]($(pull 100))) It was already in [Unreleased].
- **Third.** ([#120]($(pull 120))) Third body.

### Fixed

- **Second.** ([#105]($(pull 105))) Second body
  continues here.
- **First.** ([#110]($(pull 110))) First body."
    [ "$got" = "$want" ] || fail "release section differs.
--- got
$got
--- want
$want"
    local unreleased
    unreleased="$(section_of "$fx/CHANGELOG.md" "## [Unreleased]")" || fail "no Unreleased section"
    [ -z "$unreleased" ] || fail "Unreleased was not emptied: $unreleased"
}

case_fold_removes_every_fragment_file_but_the_readme() {
    fixture_with_fragments
    run_bump "$scratch/bin-ok"
    expect_bump_ok
    local left
    left="$(ls "$fx/changelog.d")" || fail "cannot list changelog.d"
    [ "$left" = "README.md" ] || fail "fragments left behind: $left"
}

case_fold_drops_a_none_fragment_without_writing_it() {
    fixture_with_fragments
    run_bump "$scratch/bin-ok"
    expect_bump_ok
    local got
    got="$(section_of "$fx/CHANGELOG.md" "## [$target_version]")" || fail "no [$target_version] section"
    if grep -Fq 'tests only' <<<"$got"; then fail "a none: fragment reached the changelog: $got"; fi
    if grep -Fq '### Changed' <<<"$got"; then fail "a none: fragment opened a heading: $got"; fi
    [ ! -e "$fx/changelog.d/nn-none.md" ] || fail "the none: fragment was not removed"
}

case_fold_inserts_a_new_heading_in_house_order() {
    make_bump_fixture "$scratch/b-${FUNCNAME[0]}"
    set_unreleased "$(printf '\n\n### Fixed\n\n- **Old fix.** ([#50](%s)) Older body.\n\n' "$(pull 50)")"
    add_fragment s.md $'Security\n\n- **Sec.** ({pr}) Body.\n' 'fix: sec (#202)'
    add_fragment a.md $'Added\n\n- **Add.** ({pr}) Body.\n' 'feat: add (#201)'
    add_fragment c.md $'Changed\n\n- **Chg.** ({pr}) Body.\n' 'feat: chg (#203)'
    run_bump "$scratch/bin-ok"
    expect_bump_ok
    local got headings
    got="$(section_of "$fx/CHANGELOG.md" "## [$target_version]")" || fail "no [$target_version] section"
    headings="$(grep '^### ' <<<"$got")" || fail "no headings in: $got"
    [ "$headings" = $'### Added\n### Changed\n### Fixed\n### Security' ] || fail "headings out of order: $headings"
}

case_failure_after_the_fold_leaves_fragments_and_changelog_untouched() {
    fixture_with_fragments
    local hash_before ls_before status_before
    hash_before="$(sha256sum <"$fx/CHANGELOG.md")"
    ls_before="$(ls "$fx/changelog.d")"
    status_before="$(git -C "$fx" status --porcelain)"
    run_bump "$scratch/bin-fail"
    [ "$rc" != 0 ] || fail "a failed lockfile refresh unexpectedly succeeded: $out"
    # The fold runs first, so this failure comes after it.
    expect_out 'folded 3 fragment(s)'
    expect_out 'simulated offline lockfile refresh failure'
    [ "$(sha256sum <"$fx/CHANGELOG.md")" = "$hash_before" ] || fail "CHANGELOG.md changed"
    [ "$(ls "$fx/changelog.d")" = "$ls_before" ] || fail "the fragments changed: $(ls "$fx/changelog.d")"
    [ "$(git -C "$fx" status --porcelain)" = "$status_before" ] || fail "the tree changed"
}

# ---------------------------------------------------------------------------
# The assembly: where {pr} comes from
# ---------------------------------------------------------------------------

single_fragment_fixture() {
    make_bump_fixture "$scratch/b-${FUNCNAME[1]}"
    set_unreleased $'\n\n'
}

case_pr_number_comes_from_a_squash_subject() {
    single_fragment_fixture
    # A backfill commit names two pull requests, and the last is the one that merged it.
    add_fragment thing.md $'Fixed\n\n- **Thing.** ({pr}) Body.\n' 'fix: thing (#12) (#321)'
    run_bump "$scratch/bin-ok"
    expect_bump_ok
    expect_out_file "- **Thing.** ([#321]($(pull 321))) Body."
}

case_pr_number_comes_from_a_merge_commit_subject() {
    single_fragment_fixture
    g checkout -q -b side
    add_fragment thing.md $'Fixed\n\n- **Thing.** ({pr}) Body.\n' 'feat: add the thing'
    g checkout -q main
    g merge -q --no-ff -m 'Merge pull request #322 from someone/side' side
    run_bump "$scratch/bin-ok"
    expect_bump_ok
    expect_out_file "- **Thing.** ([#322]($(pull 322))) Body."
}

case_an_unknown_pr_number_stops_and_names_the_fragment() {
    single_fragment_fixture
    add_fragment thing.md $'Fixed\n\n- **Thing.** ({pr}) Body.\n' 'feat: add the thing'
    local hash_before
    hash_before="$(sha256sum <"$fx/CHANGELOG.md")"
    run_bump "$scratch/bin-ok"
    [ "$rc" != 0 ] || fail "a fragment with no pull request number unexpectedly folded: $out"
    expect_out 'changelog.d/thing.md'
    [ "$(sha256sum <"$fx/CHANGELOG.md")" = "$hash_before" ] || fail "CHANGELOG.md changed"
    [ -e "$fx/changelog.d/thing.md" ] || fail "the fragment was removed"
    [ -z "$(git -C "$fx" status --porcelain)" ] || fail "the tree changed"
}

case_a_literal_link_is_kept_as_written() {
    single_fragment_fixture
    add_fragment linked.md "$(printf 'Fixed\n\n- **Linked.** ([#400](%s)) Body.\n' "$(pull 400)")" 'feat: add the thing'
    run_bump "$scratch/bin-ok"
    expect_bump_ok
    expect_out_file "- **Linked.** ([#400]($(pull 400))) Body."
}

case_an_uncommitted_fragment_stops_the_bump_and_names_it() {
    single_fragment_fixture
    printf '%s' $'Fixed\n\n- **Loose.** ({pr}) Body.\n' >"$fx/changelog.d/loose.md"
    local hash_before
    hash_before="$(sha256sum <"$fx/CHANGELOG.md")"
    run_bump "$scratch/bin-ok"
    [ "$rc" != 0 ] || fail "an uncommitted fragment unexpectedly folded: $out"
    expect_out 'changelog.d/loose.md'
    expect_out 'not committed'
    [ "$(sha256sum <"$fx/CHANGELOG.md")" = "$hash_before" ] || fail "CHANGELOG.md changed"
    [ -e "$fx/changelog.d/loose.md" ] || fail "the fragment was removed"
}

case_a_bump_with_no_fragment_rolls_unreleased_as_before() {
    make_bump_fixture "$scratch/b-${FUNCNAME[0]}"
    set_unreleased "$hand_written"
    run_bump "$scratch/bin-ok"
    expect_bump_ok
    local got
    got="$(section_of "$fx/CHANGELOG.md" "## [$target_version]")" || fail "no [$target_version] section"
    [ "$got" = "$(printf '### Added\n\n- **Hand-written entry.** ([#100](%s)) It was already in [Unreleased].' "$(pull 100)")" ] \
        || fail "the release section changed: $got"
    [ -e "$fx/changelog.d/README.md" ] || fail "the README was removed"
}

# expect_out_file LINE: the release section holds LINE exactly.
expect_out_file() {
    local got
    got="$(section_of "$fx/CHANGELOG.md" "## [$target_version]")" || fail "no [$target_version] section"
    grep -Fxq -- "$1" <<<"$got" || fail "the release section lacks the line '$1': $got"
}

# ---------------------------------------------------------------------------
# Run every case
# ---------------------------------------------------------------------------

if ! case_list="$(compgen -A function case_)"; then
    fail "no case_ function is defined, so nothing would run"
fi

ran=0
failed=0
while IFS= read -r name; do
    ran=$((ran + 1))
    log="$scratch/$name.log"
    if ("$name") >"$log" 2>&1; then
        printf 'ok   %s\n' "${name#case_}"
    else
        printf 'FAIL %s\n' "${name#case_}"
        sed 's/^/     /' "$log"
        failed=$((failed + 1))
    fi
done <<<"$case_list"

# A floor, so a refactor that stops defining cases cannot report success.
[ "$ran" -ge 35 ] || { printf 'changelog-fragments: only %s cases ran; expected at least 35\n' "$ran" >&2; exit 1; }

if [ "$failed" -ne 0 ]; then
    printf 'changelog-fragments: %s of %s cases failed\n' "$failed" "$ran" >&2
    exit 1
fi
printf 'changelog-fragments: all %s cases passed.\n' "$ran"
