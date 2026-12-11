#!/usr/bin/env bash
#
# check_audit_denies_yanked.sh — every `cargo audit` call must also deny yanked
# crates.
#
# Usage: scripts/check_audit_denies_yanked.sh [ROOT]
#
# A yank is not an advisory. Plain `cargo audit` prints `Warning: yanked` for a
# yanked crate in Cargo.lock and exits 0, so a pull request that pins one passes
# every check (lacs-project/sysknife#524). `cargo audit --deny yanked` turns that
# warning into a failure, and it is the whole guard: cargo-audit asks the
# crates.io index, which a test cannot do offline. What can be checked offline,
# and what this script checks, is that no call site loses the flag.
#
# A call site is a command `cargo audit` in any of:
#
#   .github/workflows/*.yml     every workflow, so a new audit step is covered
#   scripts/ci-local.sh         the local mirror of the required checks
#
# and each of these must hold at least one, so moving the audit out of the file
# does not read as a clean pass:
#
#   .github/workflows/ci.yml            the required `security-audit` job
#   .github/workflows/cargo-audit.yml   the daily run on main
#   scripts/ci-local.sh
#
# A call site passes when its own command carries `--deny yanked`,
# `--deny=yanked`, `-D yanked` or `-D=yanked`, does not carry `--no-yanked`, and
# is not followed by `||`, which would swallow the failure. A line is split at
# `;`, `&&`, `||`, `|` and `&` first, so `cargo audit ; echo --deny yanked` and a
# second plain `cargo audit` on the same line are each judged alone. Before the
# call is read, a backslash continuation is joined to its line, and quoted
# strings and `#` comments are dropped, so the flag in a step label or a comment
# does not count. A YAML `name:` line is prose and is not a call, whatever it
# says. A call that spreads its
# arguments over a YAML folded scalar is read as having none and is refused:
# keep the command on one line.
#
# A call that never runs is no guard, so each workflow is also parsed as YAML
# (PyYAML, as the other guards use). For every step that runs `cargo audit`, its
# job and the step itself must not set an `if` that is not literally true or a
# `continue-on-error` that is not literally false, and the `security-audit` job in
# ci.yml must hold such a step. What the script does not check: that the job is
# the required status check on main (a branch-protection setting), that the
# runner has the network cargo-audit needs, or anything inside a script a step
# calls.
#
# Exit codes:
#   0  every call site denies yanked crates
#   1  refused: a call site lacks the flag, or a file that must hold one holds none
#   2  could not check: a file that must exist is missing or unreadable, a
#      workflow does not parse or PyYAML is missing, or ROOT is not a directory. A check that could not look must not report that it
#      found nothing.
#
# The `docs-and-hygiene` job in .github/workflows/ci.yml and scripts/ci-local.sh
# run this; tests/release/audit-denies-yanked.test.sh pins the behaviour.
set -euo pipefail

if [ "$#" -gt 1 ]; then
    printf 'usage: %s [ROOT]\n' "${0##*/}" >&2
    exit 2
fi
root="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
if [ ! -d "$root" ]; then
    printf 'audit-denies-yanked: %s is not a directory; nothing was checked\n' "$root" >&2
    exit 2
fi

required=(
    .github/workflows/ci.yml
    .github/workflows/cargo-audit.yml
    scripts/ci-local.sh
)

# One line per call site: LINE, then ok or bad. LINE is where the command starts.
scan() {
    awk '
    function logical(s) {
        gsub(/\047[^\047]*\047/, "", s)
        gsub(/"[^"]*"/, "", s)
        sub(/(^|[ \t])#.*/, "", s)
        return s
    }
    function command(seg, sep, start,    rest) {
        if (!match(seg, /(^|[^[:alnum:]_.\/-])cargo[ \t]+audit([ \t]|$)/)) return
        rest = substr(seg, RSTART + RLENGTH - 1)
        if (rest ~ /(^|[ \t])(--deny|-D)([ \t]+|=)yanked([ \t;|&]|$)/ \
            && rest !~ /(^|[ \t])--no-yanked([ \t]|$)/ && sep != "||") {
            print start, "ok"
        } else {
            print start, "bad"
        }
    }
    function judge(text, start,    seg, sep) {
        if (text ~ /^[ \t-]*name:/) return
        while (text != "") {
            if (match(text, /\|\||&&|;|\||&/)) {
                seg = substr(text, 1, RSTART - 1)
                sep = substr(text, RSTART, RLENGTH)
                text = substr(text, RSTART + RLENGTH)
            } else {
                seg = text
                sep = ""
                text = ""
            }
            command(seg, sep, start)
        }
    }
    {
        if (pending == "") start = NR
        line = $0
        if (line ~ /\\$/) {
            sub(/\\$/, " ", line)
            pending = pending line
            next
        }
        judge(logical(pending line), start)
        pending = ""
    }
    END { if (pending != "") judge(logical(pending), start) }
    ' "$1"
}

# The YAML half: a call that is refused to run is no guard. For every step that
# runs `cargo audit`, neither its job nor the step may carry an `if` that is not
# literally true, or a `continue-on-error` that is not literally false, and the
# `security-audit` job in ci.yml must hold such a step. Exit 0 clean, 1 refused,
# 2 when PyYAML is missing or the file does not parse.
gate() {
    python3 - "$root" "$1" <<'PY'
import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    print("audit-denies-yanked: PyYAML is required; install yamllint with python3 -m pip install yamllint==1.38.0", file=sys.stderr)
    sys.exit(2)

root, rel = Path(sys.argv[1]), sys.argv[2]
CALL = re.compile(r"(^|[^\w./-])cargo\s+audit(\s|$)")


# `${{ false }}` loads as the string "${{ false }}", so an identity test against
# False never sees it.
def is_boolean(value, expected):
    if isinstance(value, str):
        value = value.strip()
        if value.startswith("${{") and value.endswith("}}"):
            value = value[3:-2].strip()
        return value.lower() == str(expected).lower()
    return value is expected


def runs_audit(text):
    for line in text.splitlines():
        line = re.sub(r"'[^']*'|\"[^\"]*\"", "", line)
        line = re.sub(r"(^|\s)#.*", "", line)
        if CALL.search(line):
            return True
    return False


try:
    doc = yaml.safe_load((root / rel).read_text(encoding="utf-8"))
except (OSError, yaml.YAMLError) as error:
    print(f"audit-denies-yanked: cannot parse {rel}: {error}", file=sys.stderr)
    sys.exit(2)

jobs = doc.get("jobs") if isinstance(doc, dict) else None
problems = []
audit_jobs = set()
for job_id, job in (jobs.items() if isinstance(jobs, dict) else []):
    if not isinstance(job, dict) or not isinstance(job.get("steps"), list):
        continue
    for number, step in enumerate(job["steps"], start=1):
        if not isinstance(step, dict) or not isinstance(step.get("run"), str) or not runs_audit(step["run"]):
            continue
        audit_jobs.add(job_id)
        where = f"{rel}: job {job_id}, step {number}"
        for scope, owner in (("job", job), ("step", step)):
            if "if" in owner and not is_boolean(owner["if"], True):
                problems.append(f"{where}: the {scope} is skipped by if: {owner['if']!r}; the audit must run unconditionally")
            if "continue-on-error" in owner and not is_boolean(owner["continue-on-error"], False):
                problems.append(f"{where}: the {scope} sets continue-on-error: {owner['continue-on-error']!r}; the audit must block")

if rel == ".github/workflows/ci.yml" and "security-audit" not in audit_jobs:
    problems.append(f"{rel}: the security-audit job holds no cargo audit step")

for problem in problems:
    print(problem, file=sys.stderr)
sys.exit(1 if problems else 0)
PY
}

files=()
shopt -s nullglob
for path in "$root"/.github/workflows/*.yml "$root"/.github/workflows/*.yaml; do
    files+=("${path#"$root/"}")
done
shopt -u nullglob
files+=(scripts/ci-local.sh)

refused=0
unreadable=0

for rel in "${required[@]}"; do
    if [ ! -r "$root/$rel" ]; then
        printf 'audit-denies-yanked: cannot read %s; nothing was checked there\n' "$rel" >&2
        unreadable=1
    fi
done

for rel in "${files[@]}"; do
    [ -r "$root/$rel" ] || continue
    if ! sites="$(scan "$root/$rel")"; then
        printf 'audit-denies-yanked: could not read %s; nothing was checked there\n' "$rel" >&2
        unreadable=1
        continue
    fi
    case "$rel" in
        .github/workflows/*)
            gate_rc=0
            gate "$rel" || gate_rc=$?
            case "$gate_rc" in
                0) ;;
                1) refused=1 ;;
                *) unreadable=1 ;;
            esac
            ;;
    esac
    count=0
    while read -r line verdict; do
        [ -n "$line" ] || continue
        count=$((count + 1))
        if [ "$verdict" = bad ]; then
            printf '%s:%s: cargo audit does not deny yanked crates; add --deny yanked\n' "$rel" "$line" >&2
            refused=1
        fi
    done <<<"$sites"
    for need in "${required[@]}"; do
        if [ "$rel" = "$need" ] && [ "$count" -eq 0 ]; then
            printf '%s: no cargo audit call found; this file must run one with --deny yanked\n' "$rel" >&2
            refused=1
        fi
    done
done

if [ "$unreadable" -ne 0 ]; then
    exit 2
fi
if [ "$refused" -ne 0 ]; then
    cat >&2 <<'EOF'

A yanked crate in Cargo.lock is a warning to plain `cargo audit` and no failure.
Run it as

    cargo audit --deny yanked

When the guard then names a crate, move it to a release that is not yanked:

    cargo update -p <crate>

docs/developer-guide.md has the details.
EOF
    exit 1
fi
printf 'audit-denies-yanked: every cargo audit call denies yanked crates\n'
