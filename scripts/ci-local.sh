#!/usr/bin/env bash
set -euo pipefail

# ci-local.sh — mirror the runnable jobs from .github/workflows/ci.yml on a
# contributor's machine, so failures are caught before pushing (and before
# spending GitHub Actions minutes). See docs/developer-guide.md, "Running CI
# locally", for the full write-up.

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Host port for the throwaway postgres-contract container. Deliberately not
# postgres's own default (5432) so a developer's already-running local
# Postgres server, if any, is never shadowed or port-conflicted.
readonly POSTGRES_HOST_PORT=5433
readonly POSTGRES_CONTAINER_NAME="sysknife-ci-local-postgres"
# Health-check budget: 30 retries * 1s = 30s, generous for a cold
# `postgres:17-alpine` pull + start on a typical dev machine.
readonly POSTGRES_HEALTH_RETRIES=30
readonly POSTGRES_HEALTH_INTERVAL_SECS=1

mode="full"
run_postgres=true
allow_missing_tools=false

usage() {
    cat <<'EOF'
Usage: scripts/ci-local.sh [--fast] [--no-postgres] [--allow-missing-tools] [--install-hooks] [--help]

Mirror the runnable jobs from .github/workflows/ci.yml locally so failures
are caught before pushing (and before spending GitHub Actions minutes).

  --fast           Rust fmt/clippy/nextest + frontend tsc/vitest only (the
                    same subset the pre-push hook runs)
  --no-postgres    Skip the required postgres-contract job even when a
                    container runtime or SYSKNIFE_TEST_POSTGRES_URL is present
  --allow-missing-tools
                   Allow CI-required helper tools to be absent without making
                   the local result incomplete; skipped tools are still listed
  --install-hooks  Set git core.hooksPath to .githooks (enables the pre-push
                    gate: scripts/ci-local.sh --fast) and exit -- does not
                    run any checks
  --help           Show this help and exit

Groups (default, full run): rust, frontend, hygiene, security,
postgres-contract (required in CI; a local skip leaves validation incomplete).

Environment:
  SYSKNIFE_BASE_REF  the ref the changelog fragment check diffs HEAD against
                     (default origin/main)

For a full Docker-based replay of the exact GitHub Actions workflow (all
jobs, exact runner image), see https://github.com/nektos/act instead.
EOF
}

while (($# > 0)); do
    case "$1" in
        --fast) mode="fast" ;;
        --no-postgres) run_postgres=false ;;
        --allow-missing-tools) allow_missing_tools=true ;;
        --install-hooks)
            git -C "$repo_root" config core.hooksPath .githooks
            printf 'ci-local: git core.hooksPath set to .githooks (pre-push gate enabled)\n'
            printf 'ci-local: disable with: git config --unset core.hooksPath\n'
            exit 0
            ;;
        --help | -h)
            usage
            exit 0
            ;;
        *)
            printf 'ci-local: unknown flag: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
    shift
done

cd "$repo_root"

# ---------------------------------------------------------------------------
# Result tracking
# ---------------------------------------------------------------------------

RESULTS=()
hard_failures=0
required_skips=()

have() { command -v "$1" >/dev/null 2>&1; }

mark_required_skip() {
    local reason="$1" existing
    for existing in "${required_skips[@]}"; do
        [[ "$existing" == "$reason" ]] && return 0
    done
    required_skips+=("$reason")
}

record_missing_ci_tool() {
    local tool="$1" label="$2"
    record WARN "$label"
    if [[ "$allow_missing_tools" != true ]]; then
        mark_required_skip "missing-tool:${tool}"
    fi
}

is_root() {
    [[ "$(id -u)" -eq 0 ]]
}

privileged_ci_shell_tests() {
    bash "$repo_root/scripts/check_test_reachability.sh" --list-privileged
}

# Record one outcome. status is one of PASS / FAIL / WARN / SKIP; only FAIL
# counts toward the exit code.
record() {
    local status="$1" label="$2"
    RESULTS+=("${status}  ${label}")
    if [[ "$status" == "FAIL" ]]; then
        hard_failures=$((hard_failures + 1))
    fi
}

# Run a step, print its heading, and record PASS/FAIL. Always returns 0 so a
# bare call never trips `set -e` -- every check runs even after an earlier one
# fails, and the aggregate result is decided at the end from $hard_failures.
run_step() {
    local label="$1"
    shift
    printf '\n==> %s\n' "$label"
    if "$@"; then
        record PASS "$label"
    else
        record FAIL "$label"
    fi
    return 0
}

# ---------------------------------------------------------------------------
# Tool detection
# ---------------------------------------------------------------------------

printf 'ci-local: detecting tools...\n'
tools=(cargo cargo-nextest cargo-audit node npm markdownlint-cli2 markdown-link-check yamllint shellcheck)
for t in "${tools[@]}"; do
    if have "$t"; then
        printf '  [x] %s\n' "$t"
    else
        printf '  [ ] %s (not found)\n' "$t"
    fi
done

missing_required=()
have cargo || missing_required+=(cargo)
have node || missing_required+=(node)

if ((${#missing_required[@]} > 0)); then
    printf '\nci-local: FATAL missing required tool(s): %s\n' "${missing_required[*]}" >&2
    printf 'Install cargo: https://rustup.rs\n' >&2
    printf 'Install node:  https://nodejs.org\n' >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# rust
# ---------------------------------------------------------------------------

run_cargo_doc() {
    RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --workspace --locked
}

run_rust_group() {
    printf '\n### rust\n'
    run_step 'rust: cargo fmt --all --check' cargo fmt --all --check
    run_step 'rust: cargo clippy --workspace --all-features --all-targets --locked -- -D warnings' \
        cargo clippy --workspace --all-features --all-targets --locked -- -D warnings

    if [[ "$mode" == "full" ]]; then
        run_step 'rust: cargo doc (RUSTDOCFLAGS=-D warnings)' run_cargo_doc
    fi

    if have cargo-nextest; then
        # Through test_baseline.sh, which runs the same command and additionally
        # holds tests/evidence/workspace-tests.json to the suite's real size.
        # Published test counts derive from that artifact, so the check belongs
        # where the number is actually known.
        run_step 'rust: cargo nextest run --workspace --locked (+ test baseline)' \
            bash "$repo_root/scripts/test_baseline.sh"
    else
        record_missing_ci_tool cargo-nextest 'rust: cargo nextest run -- SKIPPED (cargo-nextest not found; install: cargo install cargo-nextest --locked)'
    fi
}

# ---------------------------------------------------------------------------
# frontend (apps/sysknife-shell)
# ---------------------------------------------------------------------------

frontend_install() (
    cd "$repo_root/apps/sysknife-shell" || exit 1
    # Lockfile only. A fallback to `npm install` resolved whatever the registry
    # served that day when the lockfile disagreed with package.json, which is
    # the case CI's `npm ci` exists to refuse, so the mirror of CI refuses it too.
    npm ci
)

frontend_audit() (
    cd "$repo_root/apps/sysknife-shell" || exit 1
    npm audit --omit=dev --audit-level=high
)

frontend_tsc() (
    cd "$repo_root/apps/sysknife-shell" || exit 1
    ./node_modules/.bin/tsc --noEmit
)

frontend_vitest() (
    # Via test_baseline.sh --frontend for the same reason as the Rust suite: the
    # published frontend test count derives from the recorded baseline.
    bash "$repo_root/scripts/test_baseline.sh" --frontend
)

run_frontend_group() {
    printf '\n### frontend (apps/sysknife-shell)\n'

    if ! have npm; then
        record WARN 'frontend: npm ci -- SKIPPED (npm not found; install: https://nodejs.org)'
        return
    fi

    printf '\n==> frontend: npm ci\n'
    if frontend_install; then
        record PASS 'frontend: npm ci'
    else
        record FAIL 'frontend: npm ci'
        record SKIP 'frontend: npm audit / tsc / vitest -- SKIPPED (dependency install failed)'
        return
    fi

    # Not a pull-request gate in CI any more: it gated every PR on the
    # availability of registry.npmjs.org (#367) and now runs against main in
    # .github/workflows/npm-audit.yml. It still runs here so an advisory is
    # visible before push, but as a WARN, because failing a pre-push run on
    # something CI will not fail the pull request on is the mirror drifting the
    # other way.
    printf '\n==> %s\n' 'frontend: npm audit --omit=dev --audit-level=high (advisory)'
    if frontend_audit; then
        record PASS 'frontend: npm audit --omit=dev --audit-level=high'
    else
        record WARN 'frontend: npm audit --omit=dev --audit-level=high -- advisory or registry unreachable; not a PR gate (see npm-audit.yml)'
    fi

    run_step 'frontend: tsc --noEmit' frontend_tsc
    run_step 'frontend: vitest run (+ test baseline)' frontend_vitest
}

# ---------------------------------------------------------------------------
# hygiene
# ---------------------------------------------------------------------------

hygiene_markdownlint() (
    cd "$repo_root" || exit 1
    markdownlint-cli2 \
        README.md \
        CONTRIBUTING.md \
        SECURITY.md \
        CODE_OF_CONDUCT.md \
        ROADMAP.md \
        docs/architecture.md \
        docs/developer-guide.md \
        docs/adr/*.md
)

hygiene_markdown_link_check() (
    cd "$repo_root" || exit 1
    file_list="$(mktemp)"
    trap 'rm -f "$file_list"' EXIT
    scripts/markdown-link-files.sh > "$file_list" || exit 1
    count=0
    while IFS= read -r -d '' f; do
        markdown-link-check --config .markdown-link-check-internal.json "$f" || exit 1
        count=$((count + 1))
    done < "$file_list"
    [[ "$count" -gt 0 ]] || { printf 'markdown-link-files: no files checked\n' >&2; exit 1; }
    scripts/markdown-link-files.sh --external > "$file_list" || exit 1
    count=0
    while IFS= read -r -d '' f; do
        markdown-link-check --config .markdown-link-check.json "$f" || exit 1
        count=$((count + 1))
    done < "$file_list"
    [[ "$count" -gt 0 ]] || { printf 'markdown-link-files: no files checked\n' >&2; exit 1; }
)

hygiene_yamllint() (
    cd "$repo_root" || exit 1
    bash scripts/lint-github-yaml.sh
)

# Same scan as e2e.yml's "ShellCheck maintained scripts" step -- kept here too
# since every script this task adds/touches must stay shellcheck-clean.
hygiene_shellcheck() (
    cd "$repo_root" || exit 1
    file_list="$(mktemp)"
    trap 'rm -f "$file_list"' EXIT
    scripts/shellcheck-files.sh >"$file_list" || exit 1
    mapfile -d '' files <"$file_list"
    shellcheck --severity=warning "${files[@]}"
)

run_shell_tests() {
    # No deliberate exclusions: every release/e2e *.test.sh is a local fixture
    # or guard, not a live VM story. Privileged workflow invocations are derived
    # from the same YAML parser used by check_test_reachability.sh.
    local test relative_path count=0 privileged_tests=""

    if ! privileged_tests="$(privileged_ci_shell_tests)"; then
        record FAIL 'hygiene: could not derive privileged CI shell tests'
        privileged_tests=""
    fi

    for test in "$repo_root"/tests/release/*.test.sh "$repo_root"/tests/e2e/*.test.sh; do
        [[ -f "$test" ]] || continue
        count=$((count + 1))
        relative_path="${test#"$repo_root/"}"
        run_step "hygiene: ${relative_path}" bash "$test"

        if ! is_root && grep -Fxq -- "$relative_path" <<< "$privileged_tests"; then
            record SKIP "hygiene: ${relative_path} privileged assertions -- SKIPPED (local user is not root)"
            mark_required_skip "root-required:${relative_path}"
        fi
    done

    if ((count == 0)); then
        record FAIL 'hygiene: no release/e2e shell tests discovered'
    fi
}

run_hygiene_group() {
    printf '\n### hygiene\n'
    run_step 'hygiene: firewall backend reporter fixtures' python3 "$repo_root/tests/test_firewall_state.py"
    run_step 'hygiene: check_repo_completeness.sh' bash "$repo_root/scripts/check_repo_completeness.sh"
    run_step 'hygiene: check_test_reachability.sh' bash "$repo_root/scripts/check_test_reachability.sh"
    run_step 'hygiene: check_release_versions.sh' bash "$repo_root/scripts/check_release_versions.sh"
    run_step 'hygiene: check_audit_denies_yanked.sh' bash "$repo_root/scripts/check_audit_denies_yanked.sh"
    # The pull-request-only check in CI, against the ref a pull request would
    # target. It exits 2 and fails here when that ref does not resolve.
    local base_ref="${SYSKNIFE_BASE_REF:-origin/main}"
    run_step "hygiene: check_changelog_fragment.sh (${base_ref}...HEAD)" \
        bash "$repo_root/scripts/check_changelog_fragment.sh" "$base_ref" HEAD
    run_step 'hygiene: verify-action-pins.sh' bash "$repo_root/scripts/verify-action-pins.sh" "$repo_root"
    run_step 'hygiene: npm test --prefix packages/setup' npm test --prefix "$repo_root/packages/setup"
    run_shell_tests

    if have markdownlint-cli2; then
        run_step 'hygiene: markdownlint-cli2' hygiene_markdownlint
    else
        record_missing_ci_tool markdownlint-cli2 'hygiene: markdownlint-cli2 -- SKIPPED (not found; install: npm ci --prefix tools/ci-node, then put tools/ci-node/node_modules/.bin on PATH)'
    fi

    if have markdown-link-check; then
        run_step 'hygiene: markdown-link-check' hygiene_markdown_link_check
    else
        record_missing_ci_tool markdown-link-check 'hygiene: markdown-link-check -- SKIPPED (not found; install: npm ci --prefix tools/ci-node, then put tools/ci-node/node_modules/.bin on PATH)'
    fi

    if have yamllint; then
        run_step 'hygiene: yamllint' hygiene_yamllint
    else
        record_missing_ci_tool yamllint 'hygiene: yamllint -- SKIPPED (not found; install: pip install --require-hashes -r tools/ci-python/requirements.txt)'
    fi

    if have shellcheck; then
        run_step 'hygiene: shellcheck (tests/e2e tests/release scripts assets/demo)' hygiene_shellcheck
    else
        record_missing_ci_tool shellcheck 'hygiene: shellcheck -- SKIPPED (not found; install: sudo apt-get install shellcheck)'
    fi
}

# ---------------------------------------------------------------------------
# security
# ---------------------------------------------------------------------------

run_security_group() {
    printf '\n### security\n'
    if have cargo-audit; then
        # No advisory is ignored, exactly as .github/workflows/ci.yml runs it.
        # This carried --ignore RUSTSEC-2026-0097 long after CI dropped it. The
        # crate it covered (rand 0.7.3) had already left the lockfile, and CI's
        # own comment spells out why the flag then had to go: "an --ignore for a
        # crate that is no longer built does not protect anything, it only arms a
        # silent re-acceptance if a future bump drags the crate back in." That is
        # precisely what this file was doing -- arming that re-acceptance inside
        # the tool contributors run to find out whether CI will pass.
        #
        # --deny yanked is the same flag as in CI: a yanked crate in Cargo.lock is
        # only a warning to plain cargo audit (lacs-project/sysknife#524).
        run_step 'security: cargo audit' cargo audit --deny yanked
    else
        record_missing_ci_tool cargo-audit 'security: cargo audit -- SKIPPED (cargo-audit not found; install: cargo install cargo-audit --locked)'
    fi
}

# ---------------------------------------------------------------------------
# postgres-contract (required in CI)
# ---------------------------------------------------------------------------

run_postgres_contract_group() {
    printf '\n### postgres-contract (required in CI)\n'
    local label="postgres-contract: live Postgres contract (store + CLI anchor exit code)"

    if [[ "$run_postgres" != true ]]; then
        record SKIP "${label} (--no-postgres)"
        required_skips+=(postgres-contract)
        return
    fi

    if [[ -n "${SYSKNIFE_TEST_POSTGRES_URL:-}" ]]; then
        SYSKNIFE_REQUIRE_POSTGRES=1 \
            run_step "postgres-contract: cargo test -p sysknife-daemon --test postgres_store --locked -- --include-ignored" \
            cargo test -p sysknife-daemon --test postgres_store --locked -- --include-ignored
        SYSKNIFE_REQUIRE_POSTGRES=1 \
            run_step "postgres-contract: cargo test -p sysknife-cli --test cli_smoke --locked audit_verify_exits_with_code_1_when_anchor_is_truncated -- --ignored --exact" \
            cargo test -p sysknife-cli --test cli_smoke --locked \
            audit_verify_exits_with_code_1_when_anchor_is_truncated -- --ignored --exact
        SYSKNIFE_REQUIRE_POSTGRES=1 \
            run_step "postgres-contract: cargo test -p sysknife-cli --test cli_smoke --locked postgres_backend_checkpoint_anchors_and_verify_reports_truncation -- --ignored --exact" \
            cargo test -p sysknife-cli --test cli_smoke --locked \
            postgres_backend_checkpoint_anchors_and_verify_reports_truncation -- --ignored --exact
        return
    fi

    local runtime=""
    if have podman; then
        runtime="podman"
    elif have docker; then
        runtime="docker"
    fi

    if [[ -z "$runtime" ]]; then
        record SKIP "${label} (no SYSKNIFE_TEST_POSTGRES_URL and no docker/podman found)"
        required_skips+=(postgres-contract)
        return
    fi

    printf '\n==> postgres-contract: starting postgres:17-alpine via %s\n' "$runtime"
    "$runtime" rm -f "$POSTGRES_CONTAINER_NAME" >/dev/null 2>&1 || true

    if ! "$runtime" run -d --rm \
        --name "$POSTGRES_CONTAINER_NAME" \
        -e POSTGRES_USER=sysknife \
        -e POSTGRES_PASSWORD=sysknife \
        -e POSTGRES_DB=sysknife_test \
        -p "127.0.0.1:${POSTGRES_HOST_PORT}:5432" \
        postgres:17-alpine >/dev/null; then
        record FAIL "${label} (failed to start postgres:17-alpine via ${runtime})"
        return
    fi

    local tries=0
    until "$runtime" exec "$POSTGRES_CONTAINER_NAME" pg_isready -U sysknife -d sysknife_test >/dev/null 2>&1; do
        tries=$((tries + 1))
        if ((tries > POSTGRES_HEALTH_RETRIES)); then
            record FAIL "${label} (postgres container did not become healthy in time)"
            "$runtime" rm -f "$POSTGRES_CONTAINER_NAME" >/dev/null 2>&1 || true
            return
        fi
        sleep "$POSTGRES_HEALTH_INTERVAL_SECS"
    done

    local container_url="postgres://sysknife:sysknife@127.0.0.1:${POSTGRES_HOST_PORT}/sysknife_test?sslmode=disable"
    SYSKNIFE_TEST_POSTGRES_URL="$container_url" \
    SYSKNIFE_REQUIRE_POSTGRES=1 \
        run_step "postgres-contract: cargo test -p sysknife-daemon --test postgres_store --locked -- --include-ignored" \
        cargo test -p sysknife-daemon --test postgres_store --locked -- --include-ignored
    SYSKNIFE_TEST_POSTGRES_URL="$container_url" \
    SYSKNIFE_REQUIRE_POSTGRES=1 \
        run_step "postgres-contract: cargo test -p sysknife-cli --test cli_smoke --locked audit_verify_exits_with_code_1_when_anchor_is_truncated -- --ignored --exact" \
        cargo test -p sysknife-cli --test cli_smoke --locked \
        audit_verify_exits_with_code_1_when_anchor_is_truncated -- --ignored --exact
    SYSKNIFE_TEST_POSTGRES_URL="$container_url" \
    SYSKNIFE_REQUIRE_POSTGRES=1 \
        run_step "postgres-contract: cargo test -p sysknife-cli --test cli_smoke --locked postgres_backend_checkpoint_anchors_and_verify_reports_truncation -- --ignored --exact" \
        cargo test -p sysknife-cli --test cli_smoke --locked \
        postgres_backend_checkpoint_anchors_and_verify_reports_truncation -- --ignored --exact

    "$runtime" rm -f "$POSTGRES_CONTAINER_NAME" >/dev/null 2>&1 || true
}

# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

run_rust_group
run_frontend_group

if [[ "$mode" == "full" ]]; then
    run_hygiene_group
    run_security_group
    run_postgres_contract_group
fi

print_summary() {
printf '\n=========================================\n'
printf ' ci-local summary (%s run)\n' "$mode"
printf '=========================================\n'
for r in "${RESULTS[@]}"; do
    printf '%s\n' "$r"
done
printf '=========================================\n'

if ((hard_failures > 0)); then
    printf 'ci-local: FAIL (%d failing check(s))\n' "$hard_failures"
fi

if ((${#required_skips[@]} > 0)); then
    printf 'WARNING: REQUIRED CI check(s) did not run: %s\n' "${required_skips[*]}"
    for r in "${required_skips[@]}"; do
        case "$r" in
            postgres-contract)
                printf 'To run postgres-contract, set SYSKNIFE_TEST_POSTGRES_URL or install podman, then rerun without --no-postgres.\n'
                ;;
            missing-tool:*)
                printf 'Install %s, or rerun with --allow-missing-tools only when you intentionally accept that CI gap.\n' "${r#missing-tool:}"
                ;;
            root-required:*)
                printf 'CI runs %s with root privileges; this local run did not exercise that privileged assertion.\n' "${r#root-required:}"
                ;;
        esac
    done
    printf 'ci-local: INCOMPLETE (required checks skipped)\n'
elif ((hard_failures == 0)); then
    printf 'ci-local: PASS\n'
fi
}

validation_succeeded() {
    ((hard_failures == 0 && ${#required_skips[@]} == 0))
}

print_summary
validation_succeeded
