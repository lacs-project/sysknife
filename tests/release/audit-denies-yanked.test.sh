#!/usr/bin/env bash
# The yanked-crate guard (lacs-project/sysknife#524): every `cargo audit` call
# must run with `--deny yanked`.
#
# A yank is not an advisory. Plain `cargo audit` warns about a yanked crate in
# Cargo.lock and exits 0, so the lockfile can name a release that a fresh
# resolve cannot select. `cargo audit --deny yanked` fails on it, but it asks the
# crates.io index, and these cases run offline. So they do not look for a yanked
# crate: they pin that scripts/check_audit_denies_yanked.sh refuses a call site
# that drops the flag. Each case builds a small fixture tree shaped like the real
# workflows and scripts/ci-local.sh and breaks one thing in it. The guard runs on
# the real tree as its own step in the docs-and-hygiene job.
#
# Each case runs in a subshell and ends the subshell itself through `fail`.
# `set -e` is off inside an `if` condition, so a bare failing command in a case
# would otherwise let the case go on and pass.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

fail() {
    printf 'assertion failed: %s\n' "$*" >&2
    exit 1
}

# One variable per case: the fixture root.
fx=""

# make_fixture ROOT: a tree with the three files the guard must read, each in the
# shape of the real one and each holding one call that denies yanked crates. The
# cases break one thing in it. The fixture is small on purpose: the real files
# hold comments and labels that name the command, and a case about a flag must
# not turn red because of one about a label.
make_fixture() {
    fx="$1"
    mkdir -p "$fx/.github/workflows" "$fx/scripts"
    printf 'jobs:\n  security-audit:\n    steps:\n      - name: Audit dependencies\n        run: cargo audit --deny yanked\n' \
        >"$fx/.github/workflows/ci.yml"
    printf 'jobs:\n  cargo-audit:\n    steps:\n      - name: Audit daily\n        run: cargo audit --deny yanked\n' \
        >"$fx/.github/workflows/cargo-audit.yml"
    cat >"$fx/scripts/ci-local.sh" <<'EOF'
run_security_group() {
    run_step 'security: cargo audit' cargo audit --deny yanked
}
EOF
}

# edit FILE SED_PROGRAM: change a fixture file, and fail when the edit changed
# nothing, because a case that breaks nothing proves nothing.
edit() {
    local before
    before="$(cat "$fx/$1")"
    sed -i -e "$2" "$fx/$1" || fail "sed failed on $1"
    [ "$before" != "$(cat "$fx/$1")" ] || fail "the edit changed nothing in $1"
}

# put FILE: replace the fixture file with stdin.
put() {
    mkdir -p "$fx/$(dirname "$1")"
    cat >"$fx/$1"
}

# call_in_ci ARGS: ci.yml with one step that runs `cargo audit ARGS`.
call_in_ci() {
    printf 'jobs:\n  security-audit:\n    steps:\n      - run: cargo audit %s\n' "$1" | put .github/workflows/ci.yml
}

# ci_with JOB_LINES STEP_LINES: ci.yml whose security-audit job runs the audit
# with the flag, plus extra keys on the job (four spaces) or on the step (eight).
ci_with() {
    printf 'jobs:\n  security-audit:\n%s    steps:\n      - run: cargo audit --deny yanked\n%s' "$1" "$2" |
        put .github/workflows/ci.yml
}

run_check() {
    rc=0
    out="$(bash "$repo_root/scripts/check_audit_denies_yanked.sh" "$@" 2>&1)" || rc=$?
}

expect_rc() {
    [ "$rc" = "$1" ] || fail "expected exit $1, got $rc: $out"
}

expect_out() {
    grep -Fq -- "$1" <<<"$out" || fail "output lacks '$1': $out"
}

# ---------------------------------------------------------------------------
# The three call sites the issue names, and any other workflow
# ---------------------------------------------------------------------------

case_check_passes_when_every_call_denies_yanked() {
    make_fixture "$scratch/c-pass"
    run_check "$fx"
    expect_rc 0
    expect_out 'every cargo audit call denies yanked crates'
}

case_check_refuses_the_required_job_when_it_drops_the_flag() {
    make_fixture "$scratch/c-ci"
    edit .github/workflows/ci.yml 's/ --deny yanked$//'
    run_check "$fx"
    expect_rc 1
    expect_out '.github/workflows/ci.yml:'
    expect_out 'add --deny yanked'
}

case_check_refuses_the_daily_run_when_it_drops_the_flag() {
    make_fixture "$scratch/c-daily"
    edit .github/workflows/cargo-audit.yml 's/ --deny yanked$//'
    run_check "$fx"
    expect_rc 1
    expect_out '.github/workflows/cargo-audit.yml:'
}

case_check_refuses_ci_local_when_it_drops_the_flag() {
    make_fixture "$scratch/c-local"
    edit scripts/ci-local.sh 's/ cargo audit --deny yanked$/ cargo audit/'
    run_check "$fx"
    expect_rc 1
    expect_out 'scripts/ci-local.sh:'
}

case_check_refuses_an_audit_step_in_a_workflow_nobody_listed() {
    make_fixture "$scratch/c-new-workflow"
    printf 'jobs:\n  audit:\n    steps:\n      - run: cargo audit\n' | put .github/workflows/new-audit.yml
    run_check "$fx"
    expect_rc 1
    expect_out '.github/workflows/new-audit.yml:'
}

case_check_names_every_file_that_drops_the_flag() {
    make_fixture "$scratch/c-both"
    edit .github/workflows/ci.yml 's/ --deny yanked$//'
    edit scripts/ci-local.sh 's/ cargo audit --deny yanked$/ cargo audit/'
    run_check "$fx"
    expect_rc 1
    expect_out '.github/workflows/ci.yml:'
    expect_out 'scripts/ci-local.sh:'
}

case_check_names_the_line_where_the_call_starts() {
    make_fixture "$scratch/c-line"
    printf '# one\n# two\n# three\n' | cat - "$fx/.github/workflows/cargo-audit.yml" >"$fx/joined"
    mv "$fx/joined" "$fx/.github/workflows/cargo-audit.yml"
    edit .github/workflows/cargo-audit.yml 's/ --deny yanked$//'
    run_check "$fx"
    expect_rc 1
    expect_out '.github/workflows/cargo-audit.yml:8:'
}

case_check_refuses_a_later_call_after_a_good_one() {
    make_fixture "$scratch/c-second"
    printf '      - run: cargo audit\n' >>"$fx/.github/workflows/cargo-audit.yml"
    run_check "$fx"
    expect_rc 1
    expect_out '.github/workflows/cargo-audit.yml:'
}

# ---------------------------------------------------------------------------
# What counts as the flag
# ---------------------------------------------------------------------------

case_check_accepts_the_short_form() {
    make_fixture "$scratch/c-short"
    call_in_ci '-D yanked'
    run_check "$fx"
    expect_rc 0
}

case_check_accepts_the_equals_form() {
    make_fixture "$scratch/c-equals"
    call_in_ci '--deny=yanked'
    run_check "$fx"
    expect_rc 0
}

case_check_accepts_the_flag_before_another_argument() {
    make_fixture "$scratch/c-after"
    call_in_ci '--deny yanked --json'
    run_check "$fx"
    expect_rc 0
}

case_check_refuses_a_different_deny_value() {
    make_fixture "$scratch/c-other-deny"
    call_in_ci '--deny unmaintained'
    run_check "$fx"
    expect_rc 1
    expect_out '.github/workflows/ci.yml:'
}

case_check_refuses_a_value_that_only_starts_with_yanked() {
    make_fixture "$scratch/c-prefix"
    call_in_ci '--deny yanked-crates'
    run_check "$fx"
    expect_rc 1
}

case_check_refuses_a_call_whose_failure_is_ignored() {
    make_fixture "$scratch/c-ignored"
    call_in_ci '--deny yanked || true'
    run_check "$fx"
    expect_rc 1
}

case_check_does_not_count_the_flag_in_a_comment() {
    make_fixture "$scratch/c-comment"
    call_in_ci '# --deny yanked'
    run_check "$fx"
    expect_rc 1
}

case_check_accepts_the_equals_short_form() {
    make_fixture "$scratch/c-short-equals"
    call_in_ci '-D=yanked'
    run_check "$fx"
    expect_rc 0
}

case_check_refuses_no_yanked_beside_the_flag() {
    make_fixture "$scratch/c-no-yanked"
    call_in_ci '--deny yanked --no-yanked'
    run_check "$fx"
    expect_rc 1
}

case_check_does_not_count_a_flag_after_a_semicolon() {
    make_fixture "$scratch/c-semicolon"
    call_in_ci '; echo --deny yanked'
    run_check "$fx"
    expect_rc 1
}

case_check_refuses_a_second_plain_call_on_the_same_line() {
    make_fixture "$scratch/c-same-line"
    call_in_ci '--deny yanked && cargo audit'
    run_check "$fx"
    expect_rc 1
}

case_check_accepts_a_call_followed_by_another_command() {
    make_fixture "$scratch/c-then"
    call_in_ci '--deny yanked && echo audited'
    run_check "$fx"
    expect_rc 0
}

case_check_reads_a_workflow_with_the_yaml_extension() {
    make_fixture "$scratch/c-yaml"
    printf 'jobs:\n  audit:\n    steps:\n      - run: cargo audit\n' | put .github/workflows/new-audit.yaml
    run_check "$fx"
    expect_rc 1
    expect_out '.github/workflows/new-audit.yaml:'
}

# The label names the command, and in ci-local.sh it names it twice: once on the
# step, and once in the message for a missing cargo-audit. Neither is a call, and
# a flag written inside one is not the call's flag.
case_check_reads_quoted_text_as_text() {
    make_fixture "$scratch/c-label"
    edit scripts/ci-local.sh "s/run_step 'security: cargo audit' cargo audit --deny yanked/run_step 'security: cargo audit --deny yanked' cargo audit/"
    run_check "$fx"
    expect_rc 1
    expect_out 'scripts/ci-local.sh:'
    make_fixture "$scratch/c-skipped"
    printf "record_missing_ci_tool cargo-audit 'security: cargo audit -- SKIPPED (not found)'\n" >>"$fx/scripts/ci-local.sh"
    run_check "$fx"
    expect_rc 0
}

case_check_does_not_read_a_step_name_as_a_call() {
    make_fixture "$scratch/c-step-name"
    printf '      - name: Run cargo audit on every push\n' >>"$fx/.github/workflows/cargo-audit.yml"
    run_check "$fx"
    expect_rc 0
}

case_check_joins_a_continued_line() {
    make_fixture "$scratch/c-continued"
    cat >"$fx/scripts/ci-local.sh" <<'EOF'
run_security_group() {
    run_step 'security: cargo audit' cargo audit \
        --deny yanked
}
EOF
    run_check "$fx"
    expect_rc 0
}

# ---------------------------------------------------------------------------
# A call that never runs, or cannot fail, is no guard
# ---------------------------------------------------------------------------

case_check_refuses_an_audit_job_that_is_skipped() {
    make_fixture "$scratch/c-job-if"
    ci_with '    if: false
' ''
    run_check "$fx"
    expect_rc 1
    expect_out 'the job is skipped by if'
}

case_check_refuses_an_audit_step_that_is_skipped() {
    make_fixture "$scratch/c-step-if"
    ci_with '' '        if: false
'
    run_check "$fx"
    expect_rc 1
    expect_out 'the step is skipped by if'
}

# shellcheck disable=SC2016 # the expression is YAML text, not shell
case_check_refuses_a_skip_written_as_an_expression() {
    make_fixture "$scratch/c-if-expression"
    ci_with '' '        if: ${{ false }}
'
    run_check "$fx"
    expect_rc 1
}

case_check_refuses_an_audit_job_that_cannot_fail() {
    make_fixture "$scratch/c-job-continue"
    ci_with '    continue-on-error: true
' ''
    run_check "$fx"
    expect_rc 1
    expect_out 'the job sets continue-on-error'
}

case_check_refuses_an_audit_step_that_cannot_fail() {
    make_fixture "$scratch/c-step-continue"
    ci_with '' '        continue-on-error: true
'
    run_check "$fx"
    expect_rc 1
    expect_out 'the step sets continue-on-error'
}

# shellcheck disable=SC2016 # the expression is YAML text, not shell
case_check_accepts_an_audit_that_says_it_is_unconditional() {
    make_fixture "$scratch/c-explicit"
    ci_with '    if: true
    continue-on-error: false
' '        if: ${{ true }}
        continue-on-error: false
'
    run_check "$fx"
    expect_rc 0
}

case_check_refuses_a_ci_workflow_whose_security_audit_job_is_gone() {
    make_fixture "$scratch/c-renamed-job"
    edit .github/workflows/ci.yml 's/security-audit:/audit:/'
    run_check "$fx"
    expect_rc 1
    expect_out 'the security-audit job holds no cargo audit step'
}

# ---------------------------------------------------------------------------
# A check that could not look must not report that it found nothing
# ---------------------------------------------------------------------------

case_check_refuses_a_required_file_that_holds_no_call() {
    make_fixture "$scratch/c-no-call"
    printf 'jobs:\n  test:\n    steps:\n      - run: cargo test --workspace\n' | put .github/workflows/cargo-audit.yml
    run_check "$fx"
    expect_rc 1
    expect_out '.github/workflows/cargo-audit.yml: no cargo audit call found'
}

case_check_exits_2_when_a_required_file_is_missing() {
    make_fixture "$scratch/c-missing"
    rm "$fx/scripts/ci-local.sh"
    run_check "$fx"
    expect_rc 2
    expect_out 'cannot read scripts/ci-local.sh'
    ! grep -Fq 'every cargo audit call denies yanked crates' <<<"$out" || fail "it reported success: $out"
}

case_check_exits_2_when_a_workflow_does_not_parse() {
    make_fixture "$scratch/c-bad-yaml"
    printf 'jobs: [unclosed\n' | put .github/workflows/broken.yml
    run_check "$fx"
    expect_rc 2
    expect_out 'cannot parse .github/workflows/broken.yml'
}

case_check_exits_2_when_the_root_is_not_a_directory() {
    run_check "$scratch/does-not-exist"
    expect_rc 2
    expect_out 'is not a directory'
}

case_check_exits_2_on_the_wrong_number_of_arguments() {
    run_check one two
    expect_rc 2
    expect_out 'usage:'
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
[ "$ran" -ge 30 ] || { printf 'audit-denies-yanked: only %s cases ran; expected at least 30\n' "$ran" >&2; exit 1; }

if [ "$failed" -ne 0 ]; then
    printf 'audit-denies-yanked: %s of %s cases failed\n' "$failed" "$ran" >&2
    exit 1
fi
printf 'audit-denies-yanked: all %s cases passed.\n' "$ran"
