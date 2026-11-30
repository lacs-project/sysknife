#!/usr/bin/env bash
# ci-merge-group.test.sh — ci.yml must be ready to run under a merge queue.
#
# A merge queue builds each queued pull request on a temporary branch
# (`gh-readonly-queue/main/pr-N-<sha>`) and fires the `merge_group` event there.
# The branch ruleset requires seven contexts, all reported by ci.yml. A workflow
# that has no `merge_group` trigger reports none of them, so the queue waits for
# contexts that never arrive and times the entry out. Four more ways to break the
# queue sit inside ci.yml itself:
#
#   * A required job disappears or is renamed. The queue waits for its context.
#   * A step reads `github.event.pull_request.*` on a run where that payload is
#     absent. `merge_group` carries no pull request, so the expression is empty
#     and the step fails or compares against nothing. Reads under an
#     `if: github.event_name == 'pull_request'` guard on the step or its job are
#     fine: `dco` and `dependency-review` report `skipped` in the queue, and the
#     queue accepts a skipped context (lacs-project/sysknife#875).
#   * `cancel-in-progress` cancels a queue run. A cancelled check leaves the
#     queue and the pull request goes back to the start.
#   * The workflow stops parsing, or has no jobs. A read that finds nothing must
#     fail and not report a clean pass over nothing.
#
# The fixtures below build each failure from the real file and require the check
# to refuse it. Host-side only: needs python3 with PyYAML, no network.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ci="$repo_root/.github/workflows/ci.yml"
[ -f "$ci" ] || { printf 'ci-merge-group: %s is missing\n' "$ci" >&2; exit 1; }
python3 -c 'import yaml' 2>/dev/null || {
    printf 'ci-merge-group: PyYAML is required; install yamllint with python3 -m pip install yamllint==1.38.0\n' >&2
    exit 1
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# The contexts ruleset 26109445 requires, as the jobs that report them.
required='docs-and-hygiene rust frontend security-audit postgres-contract dependency-review dco'

# check_ci FILE: exit 0 when FILE is ready for a merge queue, 1 with one FAIL
# line per problem otherwise.
check_ci() {
    python3 - "$1" "$required" <<'PYTHON'
import json
import sys

import yaml

path, required = sys.argv[1], sys.argv[2].split()
failures = []
try:
    with open(path, encoding="utf-8") as handle:
        doc = yaml.safe_load(handle) or {}
except (OSError, yaml.YAMLError) as error:
    print(f"FAIL  cannot read {path}: {error}", file=sys.stderr)
    sys.exit(1)

# PyYAML reads a bare `on:` key as the boolean True.
on = doc.get("on", doc.get(True))
events = {on} if isinstance(on, str) else set(on) if isinstance(on, (list, dict)) else set()
jobs = doc.get("jobs") or {}
if not isinstance(jobs, dict) or not jobs:
    print("FAIL  no jobs found; the read is broken or the workflow was emptied", file=sys.stderr)
    sys.exit(1)

if "merge_group" not in events:
    failures.append("ci.yml has no merge_group trigger, so a queue entry reports none of the required contexts")

for name in required:
    if name not in jobs:
        failures.append(f"required job '{name}' is missing; the queue would wait for a context that never reports")

GUARD = "github.event_name == 'pull_request'"
READ = "github.event.pull_request"


def guarded(owner):
    return GUARD in str(owner.get("if", ""))


def blob(owner, skip):
    return json.dumps({k: v for k, v in owner.items() if k not in skip}, default=str)


top = blob(doc, {"jobs", "on", True, "concurrency"})
if READ in top:
    failures.append("a workflow-level key reads github.event.pull_request, which is empty in a merge_group run")

for job_id, job in jobs.items():
    if not isinstance(job, dict):
        continue
    job_guard = guarded(job)
    if READ in blob(job, {"steps", "if"}) and not job_guard:
        failures.append(f"job '{job_id}' reads github.event.pull_request outside a pull_request guard")
    for index, step in enumerate(job.get("steps") or [], 1):
        if not isinstance(step, dict):
            continue
        if READ in blob(step, {"if"}) and not (job_guard or guarded(step)):
            label = step.get("name", "unnamed")
            failures.append(
                f"job '{job_id}' step {index} ('{label}') reads github.event.pull_request with no pull_request guard"
            )

cancel = (doc.get("concurrency") or {}).get("cancel-in-progress") if isinstance(doc.get("concurrency"), dict) else None
if cancel is True or (isinstance(cancel, str) and cancel.strip().lower() == "true"):
    failures.append("concurrency cancel-in-progress is always true, so a newer queue entry cancels an older one")
elif isinstance(cancel, str) and GUARD not in cancel:
    failures.append(f"concurrency cancel-in-progress ({cancel}) is not limited to pull_request runs")

for failure in failures:
    print(f"FAIL  {failure}", file=sys.stderr)
sys.exit(1 if failures else 0)
PYTHON
}

fail_count=0
checks=0
note() { printf 'ci-merge-group: %s\n' "$1" >&2; fail_count=$((fail_count + 1)); }

# mutate NAME PYTHON_BODY: write a copy of ci.yml with the body applied to the
# parsed document `doc`, and print its path.
mutate() {
    local out="$work/$1.yml"
    python3 - "$ci" "$out" "$2" <<'PYTHON'
import sys

import yaml

src, dst, body = sys.argv[1:4]
with open(src, encoding="utf-8") as handle:
    doc = yaml.safe_load(handle)
exec(body, {"doc": doc})
with open(dst, "w", encoding="utf-8") as handle:
    yaml.safe_dump(doc, handle, sort_keys=False)
PYTHON
    printf '%s\n' "$out"
}

# expect_refusal NAME FILE PATTERN: the check must exit 1 and name PATTERN.
expect_refusal() {
    local name="$1" file="$2" pattern="$3" out rc=0
    checks=$((checks + 1))
    out="$(check_ci "$file" 2>&1)" || rc=$?
    if [ "$rc" -eq 0 ]; then
        note "$name: the check passed a workflow it should refuse"
    elif ! grep -qF -- "$pattern" <<<"$out"; then
        note "$name: refused, but without '$pattern': $out"
    else
        printf 'ok   %s\n' "$name"
    fi
}

# The real file first: it passes, and the mutants of it do not.
checks=$((checks + 1))
if real="$(check_ci "$ci" 2>&1)"; then
    printf 'ok   ci.yml is ready for a merge queue\n'
else
    note "ci.yml is not ready for a merge queue: $real"
fi

expect_refusal "no merge_group trigger" \
    "$(mutate no-trigger 'on = doc.get("on", doc.get(True)); on.pop("merge_group", None)')" \
    "no merge_group trigger"
expect_refusal "a required job is missing" \
    "$(mutate no-rust 'doc["jobs"].pop("rust")')" \
    "required job 'rust' is missing"
expect_refusal "an unguarded read of the pull request payload" \
    "$(mutate unguarded-read 'doc["jobs"]["rust"]["steps"].append({"name": "Read the base", "run": "echo ${{ github.event.pull_request.base.sha }}"})')" \
    "reads github.event.pull_request with no pull_request guard"
expect_refusal "an unguarded read in a job-level key" \
    "$(mutate unguarded-env 'doc["jobs"]["rust"]["env"] = {"BASE": "${{ github.event.pull_request.base.sha }}"}')" \
    "outside a pull_request guard"
expect_refusal "cancel-in-progress always true" \
    "$(mutate cancel-all 'doc["concurrency"]["cancel-in-progress"] = True')" \
    "cancel-in-progress is always true"
expect_refusal "cancel-in-progress not limited to pull requests" \
    "$(mutate cancel-expr 'doc["concurrency"]["cancel-in-progress"] = "${{ github.ref != '"'"'refs/heads/main'"'"' }}"')" \
    "not limited to pull_request runs"
expect_refusal "a workflow with no jobs" \
    "$(mutate no-jobs 'doc["jobs"] = {}')" \
    "no jobs found"

printf '%s\n' 'name: broken
on: [push
jobs: {' >"$work/unparsable.yml"
expect_refusal "a workflow that does not parse" "$work/unparsable.yml" "cannot read"

if [ "$fail_count" -ne 0 ]; then
    printf 'ci-merge-group: %s of %s checks failed.\n' "$fail_count" "$checks" >&2
    exit 1
fi
printf 'ci-merge-group: all %s checks passed.\n' "$checks"
