#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo_root"

python3 - <<'PY'
from pathlib import Path
import os
import subprocess
import sys
import tempfile

try:
    import yaml
except ImportError:
    sys.exit("release main guard: PyYAML is required")

release_path = Path(".github/workflows/release.yml")
ci_path = Path(".github/workflows/ci.yml")
release = yaml.safe_load(release_path.read_text(encoding="utf-8"))
ci = yaml.safe_load(ci_path.read_text(encoding="utf-8"))
jobs = release.get("jobs", {})
preflight = jobs.get("preflight", {})
steps = preflight.get("steps", [])

if len(steps) < 3 or steps[0].get("name") != "Checkout":
    sys.exit("release main guard: preflight must check out the tagged commit first")
if steps[0].get("with", {}).get("fetch-depth") != 0:
    sys.exit("release main guard: checkout must fetch full history for ancestry checks")

guard = steps[1]
if guard.get("name") != "Require tag commit on main":
    sys.exit("release main guard: ancestry check must be the first step after checkout")

ci_guard = next(
    (step for step in steps if step.get("name") == "Require successful CI on tagged commit"),
    None,
)
if ci_guard is None:
    sys.exit("release main guard: preflight must require a successful CI run")
if ci_guard.get("run", "").strip() != "bash scripts/check_release_ci.sh":
    sys.exit(
        "release main guard: the CI step must run exactly 'bash scripts/check_release_ci.sh'; "
        f"found {ci_guard.get('run', '')!r}"
    )

# A guard that is skipped, or allowed to fail, guards nothing. Refuse the key
# itself: `continue-on-error: ${{ true }}` is a string, not True.
for where, block in (
    ("preflight job", preflight),
    ("ancestry step", guard),
    ("CI step", ci_guard),
):
    for key in ("if", "continue-on-error"):
        if key in block:
            sys.exit(f"release main guard: {where} must not set {key!r}")

# Every preflight step must block the release if it fails.
for step in steps:
    if "continue-on-error" in step:
        sys.exit(
            f"release main guard: preflight step {step.get('name')!r} "
            "must not set 'continue-on-error'"
        )

# Run the ancestry step itself: a tagged commit added to main after checkout
# must pass (the step has to fetch), and a commit off main must be refused
# with an error naming it.
git_env = {
    **os.environ,
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.test",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.test",
}


def git(cwd, *args):
    return subprocess.run(
        ["git", *args], cwd=cwd, env=git_env, check=True,
        capture_output=True, text=True,
    ).stdout.strip()


with tempfile.TemporaryDirectory() as tmp:
    origin, seed, checkout = (Path(tmp) / name for name in ("origin.git", "seed", "checkout"))
    git(tmp, "init", "-q", "--bare", "-b", "main", str(origin))
    git(tmp, "clone", "-q", str(origin), str(seed))
    git(seed, "commit", "-q", "--allow-empty", "-m", "base")
    git(seed, "push", "-q", "origin", "HEAD:main")
    git(tmp, "clone", "-q", str(origin), str(checkout))
    git(seed, "commit", "-q", "--allow-empty", "-m", "merged after checkout")
    git(seed, "push", "-q", "origin", "HEAD:main")
    on_main = git(seed, "rev-parse", "HEAD")
    git(checkout, "commit", "-q", "--allow-empty", "-m", "never merged")
    off_main = git(checkout, "rev-parse", "HEAD")

    def ancestry_step(sha):
        return subprocess.run(
            ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", guard.get("run", "")],
            cwd=checkout, env={**git_env, "GITHUB_SHA": sha},
            capture_output=True, text=True,
        )

    accepted = ancestry_step(on_main)
    if accepted.returncode != 0:
        sys.exit(
            "release main guard: ancestry step refused a commit on main "
            f"(rc={accepted.returncode}): {accepted.stdout}{accepted.stderr}"
        )
    refused = ancestry_step(off_main)
    if refused.returncode == 0:
        sys.exit("release main guard: ancestry step accepted a commit that is not on main")
    if "::error::" not in refused.stdout or off_main not in refused.stdout:
        sys.exit(
            "release main guard: ancestry refusal must be a ::error:: naming the commit; "
            f"got {refused.stdout!r}"
        )

permissions = preflight.get("permissions", {})
if permissions.get("checks") != "read" or permissions.get("actions") != "read":
    sys.exit("release main guard: preflight needs read-only checks and actions permissions")


# Preflight only stops a release if every other job waits for it, and a
# status function in a job's `if:` runs the job after preflight has failed.
def needs_of(name):
    needs = jobs.get(name, {}).get("needs", [])
    return [needs] if isinstance(needs, str) else list(needs)


def reaches_preflight(name, seen=()):
    if name in seen:
        return False
    return any(
        dep == "preflight" or reaches_preflight(dep, seen + (name,))
        for dep in needs_of(name)
    )


if len(jobs) < 2:
    sys.exit("release main guard: release.yml has no jobs after preflight; the graph check would be vacuous")
for name, job in jobs.items():
    if name == "preflight":
        continue
    if not reaches_preflight(name):
        sys.exit(f"release main guard: job {name!r} does not wait for preflight")
    condition = str(job.get("if", ""))
    for status_function in ("always()", "failure()", "cancelled()"):
        if status_function in condition:
            sys.exit(
                f"release main guard: job {name!r} uses {status_function} and would run "
                "after a failed preflight"
            )

ci_runs = [
    step.get("run", "")
    for job in ci.get("jobs", {}).values()
    for step in job.get("steps", [])
]
for test_path in (
    "bash tests/release/release-main-guard.test.sh",
    "bash tests/release/check-release-ci.test.sh",
):
    if test_path not in ci_runs:
        sys.exit(f"release main guard: CI does not invoke {test_path}")

print("release main guard contract passed")
PY
