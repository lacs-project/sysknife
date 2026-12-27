#!/usr/bin/env bash
# release-cut.test.sh — the manual release path.
#
# release-cut.yml releases from the Actions page. It must not publish anything a
# hand-pushed tag would not, so this runs the step scripts of release-cut.yml and
# release.yml against a throwaway origin and a stub gh:
#   * inputs are checked and reach scripts only through the environment
#   * the commit is on main, holds the version, has CI and has no unfolded change
#   * the tag is annotated, never moved, and kept on a re-run
#   * release.yml is started once: not while it runs or after it succeeded
#   * release.yml refuses a dispatch from anything but a version tag
#
# Host-side only: needs git, jq and PyYAML, no network.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo_root"

command -v jq >/dev/null || {
    printf 'release-cut: jq is required\n' >&2
    exit 1
}

python3 - <<'PY'
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("release-cut: PyYAML is required")

ROOT = Path.cwd()
CUT = ROOT / ".github/workflows/release-cut.yml"
RELEASE = ROOT / ".github/workflows/release.yml"
if not CUT.is_file():
    sys.exit("release-cut: .github/workflows/release-cut.yml is missing")
cut = yaml.safe_load(CUT.read_text(encoding="utf-8"))
release = yaml.safe_load(RELEASE.read_text(encoding="utf-8"))


def fail(message):
    sys.exit(f"release-cut: {message}")


def check(condition, message):
    if not condition:
        fail(message)


def step(workflow, job, name):
    steps = workflow["jobs"].get(job, {}).get("steps", [])
    matches = [s for s in steps if s.get("name") == name]
    check(len(matches) == 1, f"job {job!r} must have exactly one step named {name!r}")
    return matches[0]


def step_index(workflow, job, name):
    return workflow["jobs"][job]["steps"].index(step(workflow, job, name))


def written(path):
    """What a step wrote there, or "" when it wrote nothing."""
    return path.read_text(encoding="utf-8") if path.is_file() else ""


def expect_env(found, expected, where):
    check(found.get("env") == expected, f"{where}: env must be {expected}, found {found.get('env')}")


# ── Shape ────────────────────────────────────────────────────────────────────

# PyYAML reads a bare `on:` key as the boolean True.
triggers = cut.get("on", cut.get(True))
check(set(triggers) == {"workflow_dispatch"}, "release-cut.yml must run only on workflow_dispatch")
inputs = triggers["workflow_dispatch"]["inputs"]
check(set(inputs) == {"version", "sha"}, f"inputs must be version and sha, found {sorted(inputs)}")
check(all(spec.get("required") is True for spec in inputs.values()), "both inputs must be required")

check(cut.get("permissions") == {"contents": "read"}, "workflow permissions must be contents: read")
expected_jobs = {
    "gate": {"actions": "read", "checks": "read", "contents": "read"},
    "tag": {"contents": "write"},
    "publish": {"actions": "write"},
}
check(set(cut["jobs"]) == set(expected_jobs), f"jobs must be {sorted(expected_jobs)}")
for name, permissions in expected_jobs.items():
    job = cut["jobs"][name]
    check(job.get("permissions") == permissions,
          f"job {name!r} permissions must be {permissions}, found {job.get('permissions')}")
    # A gate that is skipped or allowed to fail stops nothing.
    for owner in [job] + job["steps"]:
        for key in ("if", "continue-on-error"):
            check(key not in owner, f"job {name!r} must not use {key!r}")
check(cut["jobs"]["tag"].get("needs") == "gate", "the tag job must need the gate job")
check(cut["jobs"]["publish"].get("needs") == "tag", "the publish job must need the tag job")
check(cut.get("concurrency", {}).get("cancel-in-progress") is False,
      "a release must never be cancelled by a second one")

# An expression inside a script is pasted in before the shell parses it, and a
# branch name or an input can hold shell syntax.
for label, workflow in (("release-cut.yml", cut), ("release.yml", release)):
    for job_name, job in workflow["jobs"].items():
        for s in job.get("steps", []):
            check("${{" not in s.get("run", ""),
                  f"{label} job {job_name!r} step {s.get('name')!r} puts an expression in its script")

# ── A throwaway origin ───────────────────────────────────────────────────────

tmp = Path(tempfile.mkdtemp(prefix="release-cut-"))
base_env = {
    "PATH": os.environ["PATH"],
    "HOME": str(tmp),
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
}
fixture_env = {
    **base_env,
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.test",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.test",
}


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, env=fixture_env, check=True,
                          capture_output=True, text=True).stdout.strip()


def run_step(found, cwd, env):
    # GitHub's default shell for a `run:` step is `bash -e`, without pipefail.
    return subprocess.run(["bash", "--noprofile", "--norc", "-e", "-c", found["run"]],
                          cwd=cwd, env={**base_env, **env}, capture_output=True, text=True)


def expect_ok(result, what):
    check(result.returncode == 0, f"{what}: rc={result.returncode}\n{result.stdout}{result.stderr}")


def expect_refusal(result, what, needle):
    check(result.returncode != 0, f"{what}: was accepted\n{result.stdout}{result.stderr}")
    check(needle in result.stdout + result.stderr,
          f"{what}: refusal does not mention {needle!r}\n{result.stdout}{result.stderr}")


origin, seed = tmp / "origin.git", tmp / "seed"
git(tmp, "init", "-q", "--bare", "-b", "main", str(origin))
git(tmp, "clone", "-q", str(origin), str(seed))
git(seed, "commit", "-q", "--allow-empty", "-m", "release: v1.2.3")
git(seed, "push", "-q", "origin", "HEAD:main")
release_sha = git(seed, "rev-parse", "HEAD")


def clone(name):
    path = tmp / name
    git(tmp, "clone", "-q", str(origin), str(path))
    return path


try:
    # ── Inputs ───────────────────────────────────────────────────────────────
    validate = step(cut, "gate", "Require main, a version and a full commit SHA")
    check(step_index(cut, "gate", validate["name"]) == 0, "inputs must be checked first")
    expect_env(validate, {"VERSION": "${{ inputs.version }}", "RELEASE_SHA": "${{ inputs.sha }}"},
               "input check")
    good = {"VERSION": "1.2.3", "RELEASE_SHA": release_sha, "GITHUB_REF": "refs/heads/main"}
    expect_ok(run_step(validate, tmp, good), "a valid request")
    pwned = tmp / "pwned"
    for key, value in (
        ("VERSION", ""), ("VERSION", "v1.2.3"), ("VERSION", "1.2"), ("VERSION", "1.2.3-rc1"),
        ("VERSION", "1.2.3\nextra"), ("VERSION", f"1.2.3; touch {pwned}"),
        ("VERSION", f"$(touch {pwned})"),
        ("RELEASE_SHA", release_sha[:12]), ("RELEASE_SHA", "main"),
        ("RELEASE_SHA", release_sha.upper()), ("RELEASE_SHA", release_sha + "0"),
        ("GITHUB_REF", "refs/heads/topic"), ("GITHUB_REF", "refs/tags/v1.2.3"),
    ):
        expect_refusal(run_step(validate, tmp, {**good, key: value}),
                       f"{key}={value!r}", "::error::")
    check(not pwned.exists(), "an input was executed")

    # ── The commit is on main, before any script from it runs ────────────────
    on_main = step(cut, "gate", "Require the commit on main")
    expect_env(on_main, {"RELEASE_SHA": "${{ inputs.sha }}"}, "ancestry check")
    for s in cut["jobs"]["gate"]["steps"][: step_index(cut, "gate", on_main["name"])]:
        run = s.get("run", "")
        check("scripts/" not in run and "tests/" not in run,
              f"step {s.get('name')!r} runs repository code before the commit is proven on main")
    checkout = clone("gate")
    git(seed, "commit", "-q", "--allow-empty", "-m", "merged after the checkout")
    git(seed, "push", "-q", "origin", "HEAD:main")
    later_sha = git(seed, "rev-parse", "HEAD")
    git(checkout, "commit", "-q", "--allow-empty", "-m", "never merged")
    off_main = git(checkout, "rev-parse", "HEAD")
    expect_refusal(run_step(on_main, checkout, {"RELEASE_SHA": off_main}), "a commit off main", off_main)
    check(git(checkout, "rev-parse", "HEAD") == off_main, "a refused commit was checked out")
    expect_refusal(run_step(on_main, checkout, {"RELEASE_SHA": "0" * 40}), "an unknown commit", "0" * 40)
    expect_ok(run_step(on_main, checkout, {"RELEASE_SHA": later_sha}), "a commit merged after checkout")
    expect_ok(run_step(on_main, checkout, {"RELEASE_SHA": release_sha}), "a commit on main")
    check(git(checkout, "rev-parse", "HEAD") == release_sha, "the gate must check out the release commit")

    # ── CI is looked up for the released commit ──────────────────────────────
    ci_step = step(cut, "gate", "Require successful CI on the commit")
    expect_env(ci_step, {"GH_TOKEN": "${{ github.token }}", "REPO": "${{ github.repository }}",
                         "RELEASE_SHA": "${{ inputs.sha }}"}, "CI check")
    ci_dir = tmp / "ci"
    (ci_dir / "scripts").mkdir(parents=True)
    (ci_dir / "scripts/check_release_ci.sh").write_text(
        'printf "%s" "$GITHUB_SHA" > seen-sha\nexit "${STUB_RC:-0}"\n', encoding="utf-8")
    # GITHUB_SHA on a dispatch is the tip of main, not the commit being released.
    dispatch = {"RELEASE_SHA": release_sha, "GITHUB_SHA": later_sha}
    expect_ok(run_step(ci_step, ci_dir, dispatch), "CI check")
    check(written(ci_dir / "seen-sha") == release_sha,
          "CI was looked up for the dispatching commit instead of the released one")
    check(run_step(ci_step, ci_dir, {**dispatch, "STUB_RC": "1"}).returncode != 0,
          "a failed CI lookup did not stop the release")

    # ── The tree holds the version and every change is in its notes ──────────
    tree = step(cut, "gate", "Require the tree to hold this version")
    expect_env(tree, {"VERSION": "${{ inputs.version }}"}, "version check")
    changelog = ("# Changelog\n\n## [Unreleased]\n\n## [1.2.3] — 2026-01-02\n\n### Fixed\n\n"
                 "- **The first fix.**\n\n## [1.2.2] — 2026-01-01\n\n- an older entry\n")

    def tree_fixture(name, text=changelog, fragment=None, version_rc=0):
        path = tmp / name
        (path / "scripts").mkdir(parents=True)
        (path / "changelog.d").mkdir()
        (path / "changelog.d/README.md").write_text("format\n", encoding="utf-8")
        shutil.copy(ROOT / "scripts/release_versions.py", path / "scripts/release_versions.py")
        shutil.copy(ROOT / "release-versions.json", path / "release-versions.json")
        (path / "scripts/check_release_versions.sh").write_text(
            f'printf "%s" "$1" > checked-version\nexit {version_rc}\n', encoding="utf-8")
        (path / "CHANGELOG.md").write_text(text, encoding="utf-8")
        if fragment:
            (path / "changelog.d" / fragment).write_text("Fixed\n\n- x ({pr})\n", encoding="utf-8")
        return path

    def run_tree(path, version="1.2.3"):
        return run_step(tree, path, {"VERSION": version, "RUNNER_TEMP": str(path),
                                     "GITHUB_STEP_SUMMARY": str(path / "summary")})

    ready = tree_fixture("ready")
    expect_ok(run_tree(ready), "a release commit")
    check(written(ready / "checked-version") == "1.2.3", "the version sites were not checked")
    summary = written(ready / "summary")
    check("The first fix." in summary, "the run summary must show the release notes")
    check("an older entry" not in summary, "the notes run into the previous release")
    check(run_tree(tree_fixture("sites", version_rc=1)).returncode != 0,
          "a version mismatch did not stop the release")
    expect_refusal(run_tree(tree_fixture("fragment", fragment="late-change.md")),
                   "a fragment left in the tree", "late-change.md")
    late = changelog.replace("## [Unreleased]\n", "## [Unreleased]\n\n- a late entry\n")
    expect_refusal(run_tree(tree_fixture("unreleased", text=late)),
                   "an entry still under Unreleased", "Unreleased")
    expect_refusal(run_tree(tree_fixture("absent"), "9.9.9"), "a version with no section", "9.9.9")
    empty = "## [Unreleased]\n\n## [1.2.3] — 2026-01-02\n\n## [1.2.2] — 2026-01-01\n\n- old\n"
    expect_refusal(run_tree(tree_fixture("empty", text=empty)), "an empty section", "empty")

    # ── release.yml at that commit can be started ────────────────────────────
    dispatchable = step(cut, "gate", "Require a release.yml that can be dispatched")
    check(step_index(cut, "gate", dispatchable["name"])
          < step_index(cut, "gate", "Require the tree to hold this version"),
          "an older commit must be refused before its scripts are asked for checks they lack")
    for name, text, accepted in (
        ("new", RELEASE.read_text(encoding="utf-8"), True),
        ("old", RELEASE.read_text(encoding="utf-8").replace("  workflow_dispatch:\n", "", 1), False),
    ):
        path = tmp / f"dispatch-{name}" / ".github/workflows"
        path.mkdir(parents=True)
        (path / "release.yml").write_text(text, encoding="utf-8")
        result = run_step(dispatchable, path.parents[1], {"RELEASE_SHA": release_sha})
        if accepted:
            expect_ok(result, "release.yml with workflow_dispatch")
        else:
            expect_refusal(result, "release.yml without workflow_dispatch", "workflow_dispatch")

    # ── The tag ──────────────────────────────────────────────────────────────
    tag_step = step(cut, "tag", "Create and push the annotated tag")
    expect_env(tag_step, {"VERSION": "${{ inputs.version }}", "RELEASE_SHA": "${{ inputs.sha }}"},
               "tag step")

    def run_tag(name, version="1.2.3", sha=release_sha):
        return run_step(tag_step, clone(name), {"VERSION": version, "RELEASE_SHA": sha})

    def tag_object(tag):
        return git(origin, "rev-parse", f"refs/tags/{tag}")

    expect_ok(run_tag("tag-1"), "first tag")
    check(git(origin, "cat-file", "-t", "refs/tags/v1.2.3") == "tag", "the tag must be annotated")
    check(git(origin, "rev-parse", "v1.2.3^{commit}") == release_sha, "the tag names the wrong commit")
    body = git(origin, "cat-file", "-p", "refs/tags/v1.2.3")
    check("\nSysKnife v1.2.3" in body, "the tag message must match the hand-made tags")
    first = tag_object("v1.2.3")
    expect_ok(run_tag("tag-2"), "a re-run")
    check(tag_object("v1.2.3") == first, "a re-run replaced the tag")
    expect_refusal(run_tag("tag-3", sha=later_sha), "a tag on another commit", "already exists")
    check(tag_object("v1.2.3") == first, "a published tag was moved")
    git(seed, "fetch", "-q", "origin")
    git(seed, "tag", "-a", "v2.0.0", "-m", "made by hand", release_sha)
    git(seed, "push", "-q", "origin", "refs/tags/v2.0.0")
    by_hand = tag_object("v2.0.0")
    expect_ok(run_tag("tag-4", version="2.0.0"), "a hand-pushed annotated tag")
    check(tag_object("v2.0.0") == by_hand, "a hand-pushed tag was replaced")
    git(seed, "tag", "v3.0.0", release_sha)
    git(seed, "push", "-q", "origin", "refs/tags/v3.0.0")
    expect_refusal(run_tag("tag-5", version="3.0.0"), "a lightweight tag", "annotated")
    check(git(origin, "cat-file", "-t", "refs/tags/v3.0.0") == "commit", "a lightweight tag was replaced")
    hook = origin / "hooks/pre-receive"
    hook.write_text("#!/bin/sh\necho refused-by-origin >&2\nexit 1\n", encoding="utf-8")
    hook.chmod(0o755)
    expect_refusal(run_tag("tag-6", version="4.0.0"), "a rejected push", "refused-by-origin")
    hook.unlink()

    # ── Starting release.yml ─────────────────────────────────────────────────
    stub_dir = tmp / "bin"
    stub_dir.mkdir()
    (stub_dir / "gh").write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, shutil, subprocess, sys\n"
        "args = sys.argv[1:]\n"
        "with open(os.environ['GH_LOG'], 'a') as log:\n"
        "    log.write(json.dumps(args) + '\\n')\n"
        "if args[0] == 'api':\n"
        "    if os.environ.get('GH_API_FAIL'):\n"
        "        sys.exit('HTTP 502')\n"
        "    jq = args[args.index('--jq') + 1]\n"
        "    subprocess.run(['jq', '-r', jq], input=os.environ['GH_RUNS'], text=True, check=True)\n"
        "elif args[:2] == ['workflow', 'run']:\n"
        "    print('https://github.com/o/r/actions/runs/2')\n"
        "elif args[:2] == ['release', 'edit']:\n"
        "    shutil.copy(args[args.index('--notes-file') + 1], os.environ['GH_NOTES_COPY'])\n"
        "else:\n"
        "    sys.exit('unexpected gh call')\n",
        encoding="utf-8")
    (stub_dir / "gh").chmod(0o755)
    stub_path = f"{stub_dir}{os.pathsep}{os.environ['PATH']}"

    publish = step(cut, "publish", "Start release.yml on the tag")
    expect_env(publish, {"GH_TOKEN": "${{ github.token }}", "REPO": "${{ github.repository }}",
                         "VERSION": "${{ inputs.version }}", "ACTOR": "${{ github.actor }}"},
               "publish step")

    def run_publish(name, runs, **extra):
        log = tmp / f"gh-{name}.log"
        log.write_text("", encoding="utf-8")
        payload = {"workflow_runs": [
            {"status": status, "conclusion": conclusion, "html_url": f"https://example.test/{i}"}
            for i, (status, conclusion) in enumerate(runs)]}
        result = run_step(publish, tmp, {
            "PATH": stub_path, "GH_LOG": str(log), "GH_RUNS": json.dumps(payload),
            "GH_TOKEN": "t", "REPO": "o/r", "VERSION": "1.2.3", "ACTOR": "alice",
            "GITHUB_STEP_SUMMARY": str(tmp / f"summary-{name}"), **extra})
        calls = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        return result, calls, [c for c in calls if c[:2] == ["workflow", "run"]]

    start = ["workflow", "run", "release.yml", "--repo", "o/r", "--ref", "v1.2.3",
             "-f", "requested_by=alice"]
    for name, runs in (("none", []), ("failed", [("completed", "failure")]),
                       ("cancelled", [("completed", "cancelled"), ("completed", "failure")])):
        result, calls, started = run_publish(name, runs)
        expect_ok(result, f"runs: {name}")
        check(started == [start], f"runs {name}: release.yml must be started once on the tag, got {started}")
        check(calls[0][:2] == ["api", "repos/o/r/actions/workflows/release.yml/runs?branch=v1.2.3&per_page=100"],
              f"the runs of this tag must be looked up first, got {calls[0]}")
        check("https://github.com/o/r/actions/runs/2" in written(tmp / f"summary-{name}"),
              "the run summary must link the started run")
    for name, runs in (("running", [("in_progress", None)]), ("queued", [("queued", None)]),
                       ("waiting", [("completed", "failure"), ("waiting", None)]),
                       ("done", [("completed", "failure"), ("completed", "success")])):
        result, _, started = run_publish(name, runs)
        expect_ok(result, f"runs: {name}")
        check(started == [], f"runs {name}: a second release.yml run was started")
    result, _, started = run_publish("api-down", [], GH_API_FAIL="1")
    check(result.returncode != 0 and started == [],
          "release.yml was started although the existing runs could not be read")

    # ── release.yml ──────────────────────────────────────────────────────────
    triggers = release.get("on", release.get(True))
    check(triggers.get("push") == {"tags": ["v[0-9]+.[0-9]+.[0-9]+"]},
          "a hand-pushed version tag must still start release.yml")
    check(set(triggers.get("workflow_dispatch", {}).get("inputs", {})) == {"requested_by"},
          "release.yml must accept a dispatch with the requested_by input")
    check(release["concurrency"] == {"group": "release-${{ github.ref }}", "cancel-in-progress": False},
          "a pushed and a dispatched run of one tag must share a concurrency group")

    tag_ref = step(release, "preflight", "Require a version tag ref")
    for ref in ("refs/tags/v1.2.3", "refs/tags/v10.20.30"):
        expect_ok(run_step(tag_ref, tmp, {"GITHUB_REF": ref}), ref)
    for ref in ("refs/heads/main", "refs/heads/v1.2.3", "refs/tags/v1.2.3-rc1", "refs/tags/1.2.3"):
        expect_refusal(run_step(tag_ref, tmp, {"GITHUB_REF": ref}), ref, "::error::")

    notes = step(release, "release", "Use the CHANGELOG section as the release notes")
    check(notes.get("if") == "github.event_name == 'workflow_dispatch'",
          "a hand-pushed tag keeps the generated notes")
    check(step_index(release, "release", notes["name"])
          > step_index(release, "release", "Upload release assets"),
          "the assets must be uploaded before the notes are replaced")
    notes_dir = tree_fixture("notes")
    log = tmp / "gh-notes.log"
    expect_ok(run_step(notes, notes_dir, {
        "PATH": stub_path, "GH_LOG": str(log), "GH_NOTES_COPY": str(tmp / "published-notes"),
        "GH_TOKEN": "t", "REPO": "o/r", "VERSION": "v1.2.3", "RUNNER_TEMP": str(notes_dir)}),
        "release notes")
    published = written(tmp / "published-notes")
    check(published == "### Fixed\n\n- **The first fix.**\n",
          f"the release notes must be exactly the CHANGELOG section, got {published!r}")
    check(json.loads(written(log).splitlines()[0])[:5] == ["release", "edit", "v1.2.3", "--repo", "o/r"],
          "the notes must go to this tag's release")

    checklist = step(release, "post-release-checklist", "Open the checklist issue")
    check(checklist["env"].get("ACTOR") == "${{ inputs.requested_by || github.actor }}",
          "the checklist must go to the person who asked, not to github-actions[bot]")
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("release-cut contract passed.")
PY
