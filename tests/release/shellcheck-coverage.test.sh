#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo_root"

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

scripts/shellcheck-files.sh >"$tmp/scanned"
mapfile -d '' scanned <"$tmp/scanned"
((${#scanned[@]} > 150)) || fail "shellcheck scan covers only ${#scanned[@]} files"

declare -A scanned_set=()
for file in "${scanned[@]}"; do
    scanned_set["$file"]=1
done

missing=()
tracked_shell=0
git ls-files -z >"$tmp/tracked"
while IFS= read -r -d '' file; do
    [[ -f "$file" ]] || continue
    first=''
    IFS= read -r first <"$file" || true
    is_shell=false
    if [[ "$file" == *.sh ]]; then
        is_shell=true
    elif [[ "$first" =~ ^#![[:space:]]*(.*/)?(env([[:space:]]+-[^[:space:]]+)*[[:space:]]+)?(sh|bash|dash)([[:space:]]|$) ]]; then
        is_shell=true
    fi
    "$is_shell" || continue
    tracked_shell=$((tracked_shell + 1))
    [[ -n "${scanned_set[$file]:-}" ]] || missing+=("$file")
done <"$tmp/tracked"

((tracked_shell > 150)) || fail "tracked shell-file floor collapsed to $tracked_shell"
((${#missing[@]} == 0)) || fail "tracked shell files missing from ShellCheck scan: ${missing[*]}"
[[ -n "${scanned_set[.githooks/pre-commit]:-}" ]] || fail '.githooks/pre-commit is not ShellCheck-covered'
[[ -n "${scanned_set[.githooks/pre-push]:-}" ]] || fail '.githooks/pre-push is not ShellCheck-covered'

fixture_root="tests/release/fixtures/shellcheck-shebangs"
scripts/shellcheck-files.sh "$fixture_root" >"$tmp/fixture-scan" || fail 'shebang fixture root could not be scanned'
mapfile -d '' fixture_scanned <"$tmp/fixture-scan"
expected_fixture_files=(
    "$fixture_root/bash-options"
    "$fixture_root/dash"
    "$fixture_root/env-S-bash"
    "$fixture_root/env-bash"
    "$fixture_root/env-sh"
    "$fixture_root/sh-options"
    "$fixture_root/sh-plain"
)
expected_fixture_list="$(printf '%s\n' "${expected_fixture_files[@]}" | LC_ALL=C sort)"
actual_fixture_list="$(printf '%s\n' "${fixture_scanned[@]}" | LC_ALL=C sort)"
[[ "$actual_fixture_list" == "$expected_fixture_list" ]] ||
    fail "shebang fixture scan mismatch: $(printf '%s ' "${fixture_scanned[@]}")"

scripts/shellcheck-files.sh --print-roots >"$tmp/roots"
mapfile -d '' roots <"$tmp/roots"
((${#roots[@]} > 0)) || fail 'shellcheck-files.sh --print-roots produced no roots'

python3 -c 'import yaml' 2>/dev/null || fail 'PyYAML is required to read .github/workflows/e2e.yml'

# The scan only counts if the linter that CI runs uses it. Read e2e.yml as
# YAML, so a root named only in a comment, a narrowed scan, a swallowed
# ShellCheck exit or a skipped job does not pass for coverage.
check_e2e() {
    python3 - "$1" "${roots[@]}" <<'PYTHON'
import sys

import yaml

path, roots = sys.argv[1], sys.argv[2:]
SCAN = 'scripts/shellcheck-files.sh >"$file_list"'
LINT = 'shellcheck --severity=warning "${files[@]}"'
problems = []
try:
    with open(path, encoding="utf-8") as handle:
        doc = yaml.safe_load(handle) or {}
except (OSError, yaml.YAMLError) as error:
    print(f"cannot read {path}: {error}")
    sys.exit(1)

# PyYAML reads a bare `on:` key as the boolean True.
on = doc.get("on", doc.get(True)) or {}
for event in ("push", "pull_request"):
    paths = (on.get(event) or {}).get("paths") or []
    for root in roots:
        if f"{root}/**" not in paths:
            problems.append(f"{event}.paths lacks {root}/**")

if "defaults" in doc:
    problems.append("workflow sets defaults:")

job = (doc.get("jobs") or {}).get("scripts-lint") or {}
if not job:
    problems.append("job scripts-lint is missing")
for key in ("if", "continue-on-error", "defaults"):
    if key in job:
        problems.append(f"job scripts-lint sets {key}:")

expected_run = [
    'file_list="$(mktemp)"',
    "trap 'rm -f \"$file_list\"' EXIT",
    SCAN,
    "mapfile -d '' files <\"$file_list\"",
    LINT,
]
linting = []
for step in job.get("steps") or []:
    lines = [line.strip() for line in str(step.get("run") or "").splitlines()]
    if SCAN in lines and LINT in lines:
        linting.append(step)
if len(linting) != 1:
    problems.append(f"expected one step running {SCAN!r} and {LINT!r} as whole lines, found {len(linting)}")
for step in linting:
    for key in ("if", "continue-on-error", "shell"):
        if key in step:
            problems.append(f"ShellCheck step sets {key}:")
    if str(step.get("run") or "").splitlines() != expected_run:
        problems.append("ShellCheck step run does not match expected lines")

for problem in problems:
    print(problem)
sys.exit(1 if problems else 0)
PYTHON
}

if ! e2e_problems="$(check_e2e .github/workflows/e2e.yml)"; then
    fail "e2e.yml does not lint the scan: ${e2e_problems//$'\n'/; }"
fi

# Same for ci-local.sh: whole, uncommented lines, so a comment holding the old
# call next to a narrowed one does not satisfy the check.
grep -Fxq '    scripts/shellcheck-files.sh >"$file_list" || exit 1' scripts/ci-local.sh ||
    fail 'ci-local shellcheck must use scripts/shellcheck-files.sh with no arguments'
grep -Fxq '    shellcheck --severity=warning "${files[@]}"' scripts/ci-local.sh ||
    fail 'ci-local shellcheck must fail on warnings'
if grep -Fq -- "-name '*.sh'" scripts/ci-local.sh; then
    fail "ci-local shellcheck must not maintain its own '*.sh' find"
fi

# Prove the reader refuses: a copy whose ShellCheck exit is swallowed.
sed 's/shellcheck --severity=warning "\${files\[@\]}"$/& || true/' .github/workflows/e2e.yml >"$tmp/e2e-swallowed.yml"
cmp -s .github/workflows/e2e.yml "$tmp/e2e-swallowed.yml" && fail 'self-check mutation did not change e2e.yml'
if check_e2e "$tmp/e2e-swallowed.yml" >/dev/null; then
    fail 'e2e.yml check accepted a ShellCheck step ending in || true'
fi

e2e_failures=()
assert_e2e_rejects() {
    local mutated="$tmp/e2e-$1.yml" sed_expr="$2" desc="$3" out=""
    if ! sed "$sed_expr" .github/workflows/e2e.yml >"$mutated"; then
        e2e_failures+=("self-check mutation failed for $desc")
    elif cmp -s .github/workflows/e2e.yml "$mutated"; then
        e2e_failures+=("self-check mutation did not change e2e.yml for $desc")
    elif out="$(check_e2e "$mutated")"; then
        e2e_failures+=("e2e.yml check accepted $desc")
    elif [[ -z "$out" || "$out" == "cannot read "* ]]; then
        e2e_failures+=("self-check produced invalid YAML for $desc: ${out//$'\n'/; }")
    fi
}

assert_e2e_rejects workflow-defaults $'s/^jobs:$/defaults:\\\n  run:\\\n    shell: true {0}\\\n&/' 'workflow-level defaults'
assert_e2e_rejects job-defaults $'s/^  scripts-lint:$/&\\\n    defaults:\\\n      run:\\\n        shell: true {0}/' 'job-level defaults on scripts-lint'
assert_e2e_rejects exit-before-lint $'s/^          mapfile -d \'\' files <"[$]file_list"$/&\\\n          exit 0/' 'a ShellCheck step exiting 0 before lint'
assert_e2e_rejects step-shell $'s/^      - name: ShellCheck maintained scripts$/&\\\n        shell: true {0}/' 'a ShellCheck step setting shell:'

if ((${#e2e_failures[@]} > 0)); then
    printf -v e2e_summary '; %s' "${e2e_failures[@]}"
    fail "${e2e_summary#; }"
fi

if scripts/shellcheck-files.sh "$tmp/missing-root" >"$tmp/out" 2>"$tmp/err"; then
    fail 'missing search root was accepted'
fi
grep -Fq 'missing search root:' "$tmp/err" || fail 'missing-root failure did not name the missing root'

mkdir "$tmp/empty-root"
if scripts/shellcheck-files.sh "$tmp/empty-root" >"$tmp/out" 2>"$tmp/err"; then
    fail 'empty search root was accepted'
fi
grep -Fq 'no shell files found' "$tmp/err" || fail 'empty-root failure did not explain the zero-file scan'

printf 'ok: ShellCheck covers %d tracked shell files and refuses missing/empty roots\n' "$tracked_shell"
