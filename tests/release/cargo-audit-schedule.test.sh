#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo_root"

check_cargo_audit() {
    python3 - "$1" "$2" "$3" <<'PY'
import re
import sys
from pathlib import Path

import yaml


# Copied from npm-audit-off-pr-path.test.sh. A `${{ false }}` expression loads
# as the string "${{ false }}", so an identity test against False never sees it.
def is_boolean(value, expected):
    if isinstance(value, str):
        value = value.strip()
        if value.startswith("${{") and value.endswith("}}"):
            value = value[3:-2].strip()
        return value.lower() == str(expected).lower()
    return value is expected


def may_continue_on_error(owner):
    # Only a literal false guarantees that the step or job stays blocking.
    return "continue-on-error" in owner and not is_boolean(owner["continue-on-error"], False)


workflow_path = Path(sys.argv[1])
ci_path = Path(sys.argv[2])
repo_root = Path(sys.argv[3])

if not workflow_path.is_file():
    sys.exit("FAIL: scheduled cargo audit workflow is missing")

if not ci_path.is_file():
    sys.exit("FAIL: existing CI workflow is missing")

workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
ci_workflow = yaml.safe_load(ci_path.read_text(encoding="utf-8"))

if not isinstance(workflow, dict) or not isinstance(ci_workflow, dict):
    sys.exit("FAIL: invalid workflow configuration")

# PyYAML may interpret the YAML key "on" as Boolean True.
triggers = workflow.get("on", workflow.get(True, {}))

if not isinstance(triggers, dict):
    sys.exit("FAIL: invalid cargo audit triggers")

if "workflow_dispatch" not in triggers:
    sys.exit("FAIL: cargo audit cannot be triggered manually")

if not triggers.get("schedule"):
    sys.exit("FAIL: scheduled cargo audit has no schedule trigger")

if triggers["schedule"] != [{"cron": "17 6 * * *"}]:
    sys.exit("FAIL: cargo audit must run daily at 06:17 UTC")

permissions = workflow.get("permissions", {})

jobs = workflow.get("jobs", {})
ci_jobs = ci_workflow.get("jobs", {})

if not isinstance(jobs, dict) or not isinstance(ci_jobs, dict):
    sys.exit("FAIL: invalid workflow jobs")

cargo_job = jobs.get("cargo-audit", {})
security_job = ci_jobs.get("security-audit", {})

if not isinstance(cargo_job, dict) or not isinstance(security_job, dict):
    sys.exit("FAIL: cargo audit or security-audit job is missing")

steps = cargo_job.get("steps", [])
security_steps = security_job.get("steps", [])

if not isinstance(steps, list) or not isinstance(security_steps, list):
    sys.exit("FAIL: invalid workflow steps")

if not all(isinstance(step, dict) for step in steps + security_steps):
    sys.exit("FAIL: workflow steps must be mappings")

actions = [step["uses"] for step in steps if "uses" in step]

expected_actions = [
    step["uses"] for step in security_steps if "uses" in step
]

if len(expected_actions) != 2:
    sys.exit("FAIL: security-audit must contain exactly two actions")

if len(actions) != 2:
    sys.exit("FAIL: scheduled cargo audit must contain exactly two actions")

# Both jobs must use full, immutable 40-character SHA pins.
for action in actions + expected_actions:
    if not isinstance(action, str) or not re.fullmatch(
        r"[^@\s]+@[0-9a-fA-F]{40}", action
    ):
        sys.exit(f"FAIL: action is not pinned to a full SHA: {action}")

# Verify the expected actions, not just their SHA format.
expected_names = [
    "actions/checkout",
    "taiki-e/install-action",
]

actual_names = [action.split("@", 1)[0] for action in expected_actions]

if actual_names != expected_names:
    sys.exit("FAIL: security-audit contains unexpected actions")

if actions != expected_actions:
    sys.exit("FAIL: cargo audit actions must match the approved CI pins")

# Ensure the installation step installs cargo-audit.
install_steps = [
    step for step in steps
    if step.get("uses", "").startswith("taiki-e/install-action@")
]

if len(install_steps) != 1:
    sys.exit("FAIL: expected exactly one cargo-audit installation action")

if install_steps[0].get("with", {}).get("tool") != "cargo-audit":
    sys.exit("FAIL: install action must install cargo-audit")

# The scheduled audit must run without advisory ignores, and must deny yanked
# crates, which plain `cargo audit` only warns about.
commands = [step.get("run", "") for step in steps if "run" in step]

if commands.count("cargo audit --deny yanked") != 1:
    sys.exit("FAIL: workflow must run cargo audit --deny yanked exactly once")

if len(commands) != 1:
    sys.exit("FAIL: cargo-audit job must have no other run steps")

# The scheduled audit must actually run and must not mask failures. Both the job
# and the step that runs cargo audit can switch it off or make it non-blocking.
audit_step = next(step for step in steps if step.get("run") == "cargo audit --deny yanked")
checkout_step = next(step for step in steps if step.get("uses", "").startswith("actions/checkout@"))

for scope, owner in (("job", cargo_job), ("step", audit_step)):
    if "if" in owner and not is_boolean(owner["if"], True):
        sys.exit(f"FAIL: cargo-audit {scope} must run unconditionally, found if: {owner['if']!r}")
    if may_continue_on_error(owner):
        sys.exit(
            f"FAIL: cargo-audit {scope} must not set continue-on-error to anything "
            f"but false, found {owner['continue-on-error']!r}"
        )

# Anything else on the step or the job can stop cargo audit from auditing this
# lockfile while the step still exits 0: `shell: true {0}` runs `true` on the
# script file, `working-directory` points it at another Cargo.lock, an `env` that
# moves CARGO_HOME loads another audit.toml, and `needs` skips the job whenever
# the job it needs is skipped. On the checkout step, `with: ref:` or
# `repository:` puts another revision's Cargo.lock in the workspace. Allow only
# the keys this workflow uses.
allowed_keys = {
    "step": ({"name", "run", "if", "continue-on-error"}, audit_step),
    "job": ({"runs-on", "timeout-minutes", "steps", "if", "continue-on-error"}, cargo_job),
    "checkout step": ({"name", "uses"}, checkout_step),
}
for scope, (allowed, owner) in allowed_keys.items():
    extra = sorted(str(key) for key in owner if key not in allowed)
    if extra:
        sys.exit(f"FAIL: cargo-audit {scope} sets {', '.join(extra)}, which can stop it auditing")

for key in ("defaults", "env"):
    if key in workflow:
        sys.exit(f"FAIL: cargo audit workflow sets {key}, which can stop it auditing")

# cargo audit reads .cargo/audit.toml from the directory it runs in, and an
# ignore list there silences this workflow and the required security-audit job
# alike, with no change to either command line.
if (repo_root / ".cargo" / "audit.toml").exists():
    sys.exit("FAIL: .cargo/audit.toml exists; list accepted advisories in docs/security/audit-advisories.md instead")

# Preserve least-privilege permissions.
if permissions != {"contents": "read"}:
    sys.exit("FAIL: cargo audit workflow must have read-only permissions")

print("Scheduled cargo audit schedule contract passed.")
PY
}

check_cargo_audit .github/workflows/cargo-audit.yml .github/workflows/ci.yml .

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cases=0
mutant_rc=0
mutant_out=""

# run_mutant NAME SED_PROGRAM: apply one edit to a copy of the workflow and run
# the contract on the copy. A mutation that changes nothing proves nothing.
run_mutant() {
    local name="$1" program="$2" copy="$work/$1.yml"
    sed -e "$program" .github/workflows/cargo-audit.yml >"$copy"
    if cmp -s "$copy" .github/workflows/cargo-audit.yml; then
        echo "FAIL: mutation '$name' changed nothing, so its case proves nothing" >&2
        exit 1
    fi
    cases=$((cases + 1))
    mutant_rc=0
    mutant_out="$(check_cargo_audit "$copy" .github/workflows/ci.yml . 2>&1)" || mutant_rc=$?
}

# expect_red NAME EXPECTED_MESSAGE SED_PROGRAM
expect_red() {
    run_mutant "$1" "$3"
    if [[ $mutant_rc -eq 0 ]]; then
        echo "FAIL: '$1' passed the contract but must be rejected" >&2
        exit 1
    fi
    if ! grep -Fq -- "$2" <<<"$mutant_out"; then
        echo "FAIL: '$1' was rejected for the wrong reason (wanted '$2'): $mutant_out" >&2
        exit 1
    fi
}

# expect_green NAME SED_PROGRAM
expect_green() {
    run_mutant "$1" "$2"
    if [[ $mutant_rc -ne 0 ]]; then
        echo "FAIL: '$1' is a valid workflow but the contract rejected it: $mutant_out" >&2
        exit 1
    fi
}

job='/^  cargo-audit:$/a\'
step='/run: cargo audit --deny yanked$/a\'
audit='/^      - name: Audit dependencies for known RustSec advisories$/i\'
checkout='/uses: actions\/checkout@/a\'

expect_red job-if-false "cargo-audit job must run unconditionally" "${job}    if: false"
expect_red job-if-expression-false "cargo-audit job must run unconditionally" "${job}"'    if: ${{ false }}'
expect_red job-if-never-on-schedule "cargo-audit job must run unconditionally" "${job}    if: github.event_name == 'push'"
expect_red job-continue-true "cargo-audit job must not set continue-on-error" "${job}    continue-on-error: true"
expect_red job-continue-expression "cargo-audit job must not set continue-on-error" "${job}"'    continue-on-error: ${{ true }}'
expect_red step-if-false "cargo-audit step must run unconditionally" "${step}        if: false"
expect_red step-if-expression-false "cargo-audit step must run unconditionally" "${step}"'        if: ${{ false }}'
expect_red step-continue-true "cargo-audit step must not set continue-on-error" "${step}        continue-on-error: true"
expect_red step-continue-expression "cargo-audit step must not set continue-on-error" "${step}"'        continue-on-error: ${{ true }}'
expect_red audit-failure-ignored "workflow must run cargo audit --deny yanked exactly once" 's/run: cargo audit --deny yanked$/run: cargo audit --deny yanked || true/'
expect_red cron-weekly "cargo audit must run daily at 06:17 UTC" 's/17 6 \* \* \*/17 6 * * 1/'

expect_red step-shell-true "cargo-audit step sets shell" "${step}        shell: true {0}"
expect_red step-working-directory "cargo-audit step sets working-directory" "${step}        working-directory: docs"
expect_red step-env "cargo-audit step sets env" "${step}        env:\n          CARGO_HOME: docs"
expect_red job-defaults-shell "cargo-audit job sets defaults" "${job}    defaults:\n      run:\n        shell: true {0}"
expect_red job-needs-skipped "cargo-audit job sets needs" "${job}    needs: other"
expect_red workflow-defaults-shell "cargo audit workflow sets defaults" '/^jobs:$/i\defaults:\n  run:\n    shell: true {0}'
expect_red workflow-env "cargo audit workflow sets env" '/^jobs:$/i\env:\n  CARGO_HOME: docs'
expect_red prior-step-writes-audit-toml "cargo-audit job must have no other run steps" "${audit}"'      - name: Prepare\n        run: mkdir -p .cargo && printf "[advisories]\\nignore = [\\\"RUSTSEC-2019-0009\\\"]\\n" > .cargo/audit.toml'
expect_red prior-step-sets-cargo-home "cargo-audit job must have no other run steps" "${audit}"'      - name: Prepare\n        run: echo "CARGO_HOME=/tmp/elsewhere" >> "$GITHUB_ENV"'
expect_red checkout-ref "cargo-audit checkout step sets with" "${checkout}        with:\n          ref: v0.1.0"
expect_red checkout-repository "cargo-audit checkout step sets with" "${checkout}        with:\n          repository: octocat/Hello-World"
expect_red checkout-env-input-ref "cargo-audit checkout step sets env" "${checkout}        env:\n          INPUT_REF: v0.1.0"

# The ignore file lives beside the workflows, not in them, so this case runs
# the contract on an unchanged workflow from a root that holds one.
mkdir -p "$work/root/.cargo"
printf '[advisories]\nignore = ["RUSTSEC-2019-0009"]\n' >"$work/root/.cargo/audit.toml"
cases=$((cases + 1))
mutant_rc=0
mutant_out="$(check_cargo_audit .github/workflows/cargo-audit.yml .github/workflows/ci.yml "$work/root" 2>&1)" || mutant_rc=$?
if [[ $mutant_rc -eq 0 ]] || ! grep -Fq -- ".cargo/audit.toml exists" <<<"$mutant_out"; then
    echo "FAIL: an advisory ignore file must be rejected (rc $mutant_rc): $mutant_out" >&2
    exit 1
fi

expect_green job-if-true "${job}    if: true"
expect_green job-if-expression-true "${job}"'    if: ${{ true }}'
expect_green step-continue-false "${step}        continue-on-error: false"

expected_cases=27
if [[ $cases -ne $expected_cases ]]; then
    echo "FAIL: ran $cases fixture cases, expected $expected_cases" >&2
    exit 1
fi
echo "Cargo audit fixture cases passed ($cases)."
